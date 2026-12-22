"""The command line: read what was typed, run it, and choose the exit code.

weakestlink [PATH]               scan one project
weakestlink explain ID [PATH]    explain one flaw in plain words
weakestlink projects FOLDER      scan every project in a folder
"""

import argparse
import json
import sys
import traceback
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

from rich.console import Console
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn

from weakestlink.json_report import to_json
from weakestlink.models import RankedFinding
from weakestlink.osv import OSVError
from weakestlink.policy import RULES, PolicyError, parse_rules
from weakestlink.projects import find_projects, print_projects
from weakestlink.report import print_explanation, print_report
from weakestlink.requirements import ProjectError
from weakestlink.scan import STEPS, ScanOptions, ScanResult, scan
from weakestlink.words import printable

EXIT_OK = 0
EXIT_VULNERABLE = 1
EXIT_INCOMPLETE = 2

SCAN_ERRORS = (ProjectError, PolicyError, OSVError)


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    commands = {"explain": explain_command, "projects": projects_command}
    try:
        if argv and argv[0] in commands:
            return commands[argv[0]](argv[1:])
        return scan_command(argv)
    except OSVError as error:
        return _fail(f"could not check the vulnerability database: {error}")
    except (ProjectError, PolicyError) as error:
        return _fail(str(error))
    except KeyboardInterrupt:
        return _fail("stopped")
    except Exception:  # noqa: BLE001
        # Python would exit with 1, which here means that vulnerabilities were found.
        traceback.print_exc()
        return _fail("something went wrong inside Weakest Link, so nothing was decided")


# The three commands


def scan_command(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="weakestlink",
        description="Find which lines to change to clear a Python project's known "
        "vulnerabilities, and test the change by scanning again.",
        epilog="Other commands: 'weakestlink explain ID' explains one flaw in plain words, and "
        "'weakestlink projects FOLDER' scans every project in a folder. "
        "Exit codes: 0 nothing that fails the scan, 1 vulnerabilities found, 2 the scan could "
        "not check everything.",
    )
    _add_scan_options(parser)
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--details", action="store_true", help="show every flaw, with all facts")
    output.add_argument("--json", action="store_true", help="print the full result as JSON")
    parser.add_argument(
        "--fail-on",
        action="append",
        metavar="RULE",
        help=f"what makes the scan fail, instead of any finding: {', '.join(RULES)}. "
        "Repeat it to combine rules",
    )
    args = parser.parse_args(argv)
    rules = parse_rules(args.fail_on or [])

    result = _scan_with_progress(_options(args))
    if rules:
        result.policy.fail_on = rules
    if args.json:
        print(json.dumps(to_json(result), indent=2))
    else:
        print_report(_console(), result, args.details)
    return _exit_code(result)


def explain_command(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="weakestlink explain",
        description="Explain one flaw in your project in plain words.",
    )
    parser.add_argument("what", help="an id such as CVE-2019-10906, or a package name")
    _add_scan_options(parser)
    args = parser.parse_args(argv)

    result = _scan_with_progress(_options(args))
    item = find_item(result.ranked, args.what)
    if item is None:
        return _fail(f"this project has no open vulnerability that matches {args.what}")
    print_explanation(_console(), result, item)
    return EXIT_OK


def projects_command(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="weakestlink projects",
        description="Scan every Python project in a folder and list what to upgrade first.",
    )
    parser.add_argument("folder", type=Path, help="the folder that holds your projects")
    args = parser.parse_args(argv)
    if not args.folder.is_dir():
        raise ProjectError(f"there is no folder at {args.folder}")
    folder = args.folder.resolve()
    paths = find_projects(folder)
    if not paths:
        raise ProjectError(f"no Python projects were found in {args.folder}")

    results: dict[str, ScanResult] = {}
    failures: dict[str, str] = {}
    with _progress(STEPS * len(paths)) as on_step:
        for path in paths:
            name = path.relative_to(folder).as_posix()
            try:
                # One broken project shouldn't hide the results of the others.
                results[name] = scan(
                    ScanOptions(path), lambda step, n=name: on_step(f"{n}: {step}")
                )
            except SCAN_ERRORS as error:
                failures[name] = str(error)
    print_projects(_console(), results, failures)
    codes = [_exit_code(result) for result in results.values()]
    if EXIT_VULNERABLE in codes:
        return EXIT_VULNERABLE
    return EXIT_INCOMPLETE if failures or EXIT_INCOMPLETE in codes else EXIT_OK


# Helpers


def find_item(ranked: list[RankedFinding], wanted: str) -> RankedFinding | None:
    """Return the most urgent finding with this id or in this package."""
    for item in ranked:
        names = {name.lower() for name in (*item.finding.ids, item.finding.package.name)}
        if wanted.lower() in names:
            return item
    return None


def _exit_code(result: ScanResult) -> int:
    if result.policy.fails(result.ranked):
        return EXIT_VULNERABLE
    # A scan that skipped something must never look like a clean one.
    return EXIT_OK if result.complete else EXIT_INCOMPLETE


def _add_scan_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "path",
        nargs="?",
        type=Path,
        default=Path("."),
        help="project folder, requirements file or pyproject.toml (default: current folder)",
    )
    parser.add_argument(
        "--source", type=Path, help="folder with the project's code, if it isn't beside the file"
    )
    parser.add_argument(
        "--fresh",
        action="store_true",
        help="check only what pip would install today, and not what is installed",
    )
    parser.add_argument(
        "--python", metavar="VERSION", help="Python version that the project uses, such as 3.11"
    )
    parser.add_argument(
        "--allow-source",
        action="store_true",
        help="also accept source packages, folders and git links, which can run code. "
        "Only for projects you trust",
    )


def _options(args: argparse.Namespace) -> ScanOptions:
    if args.source and not args.source.is_dir():
        raise ProjectError(f"there is no folder at {args.source}")
    parts = (args.python or "3.0").split(".")
    if len(parts) not in (2, 3) or not all(part.isdigit() for part in parts):
        raise ProjectError(f"{args.python} isn't a Python version. Write it like 3.11")
    return ScanOptions(args.path, args.source, args.allow_source, args.python, args.fresh)


def _scan_with_progress(options: ScanOptions) -> ScanResult:
    with _progress(STEPS) as on_step:
        return scan(options, on_step)


@contextmanager
def _progress(steps: int) -> Iterator[Callable[[str], None]]:
    """Show a moving bar when a person is watching, and nothing otherwise."""
    # Progress goes to stderr so that it never ends up in saved or piped results.
    console = Console(stderr=True)
    with Progress(
        SpinnerColumn(),
        BarColumn(bar_width=20),
        TextColumn("{task.description}", markup=False),
        console=console,
        transient=True,
        disable=not console.is_terminal,
    ) as progress:
        task = progress.add_task("Starting", total=steps, completed=-1)

        def on_step(description: str) -> None:
            progress.update(task, advance=1, description=printable(description))

        yield on_step


def _console() -> Console:
    return Console(highlight=False, markup=False)


def _fail(message: str) -> int:
    lines = [printable(line) for line in message.splitlines()]
    print("error: " + "\n".join(lines), file=sys.stderr)
    return EXIT_INCOMPLETE
