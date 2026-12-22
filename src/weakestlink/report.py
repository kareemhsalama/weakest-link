"""Print the result of a scan for a person to read.

The plan comes first, because the question people have is what to do. Everything else is there to
back it up.
"""

import os
import platform
import re
import shlex
import sys
from pathlib import Path

from rich.console import Console
from rich.padding import Padding
from rich.table import Table
from rich.text import Text

from weakestlink.models import Problem, RankedFinding
from weakestlink.plan import Edit, FixPlan, PythonLimit
from weakestlink.scan import ScanResult
from weakestlink.words import (
    RATINGS,
    WEAKNESSES,
    count,
    describe_usage,
    join,
    percent,
    printable,
    reasons,
    sentence,
    short_python,
    what_could_happen,
)

RATING_STYLES = ("cyan", "yellow", "red", "bold red")
MOST_NAMED = 3  # how many packages to name in a sentence
MOST_URGENT = 3  # how many packages to show without --details
FLAWS = ("vulnerability", "vulnerabilities")


def print_report(console: Console, result: ScanResult, details: bool = False) -> None:
    """Print one project's result."""
    _print_malware(console, result)
    _print_verdict(console, result)
    if result.plan:
        _print_plan(console, result, result.plan)
    if result.ranked:
        if details:
            _print_all(console, result)
        else:
            _print_most_urgent(console, result)
    _print_unchecked(console, result.problems)
    _print_accepted(console, result)
    for rule in result.undecided_rules:
        text = f"\nThe rule {rule} couldn't be decided, so this scan doesn't count as passed."
        console.print(Text(text, style="bold yellow"))
    for warning in result.warnings:
        console.print(Text(f"\nWarning: {printable(warning)}", style="yellow"))
    for note in result.notes:
        console.print(Text(f"\nNote: {printable(note)}", style="dim"))


# The parts of the report, in the order they appear


def _print_malware(console: Console, result: ScanResult) -> None:
    for item in result.ranked:
        if not item.finding.malicious:
            continue
        package = item.finding.package
        console.print(Text(f"STOP: {package.name} ({package.version}) is malicious.", "bold red"))
        console.print(
            "Remove it from your project. If it was ever installed, treat that computer as "
            "compromised: change the passwords and keys that were on it. Upgrading isn't enough.\n"
        )


def _print_verdict(console: Console, result: ScanResult) -> None:
    ranked, total = result.ranked, len({package.name for package in result.packages})
    if ranked:
        affected = len({item.finding.package.name for item in ranked})
        verdict = f"{count(len(ranked), *FLAWS)} in {affected} of {count(total, 'package')}."
    elif result.problems:
        verdict = "No known vulnerabilities found, but not everything could be checked."
    elif result.accepted:
        verdict = f"No open vulnerabilities in {count(total, 'package')}."
    elif total:
        verdict = f"No known vulnerabilities found in {count(total, 'package')}."
    else:
        verdict = f"{result.project.path.name} doesn't list any packages, so nothing was checked."
    if result.accepted:
        verdict += f" {len(result.accepted)} accepted for now."
    console.print(Text(verdict, style="bold"))
    if ranked:
        console.print(_attack_summary(ranked))
    console.print(Text(_what_was_checked(result), style="dim"))
    if result.skipped:
        advice = "Give the name of a requirements file to scan it."
        console.print(Text(f"Not checked: {join(result.skipped)}. {advice}", style="yellow"))


def _attack_summary(ranked: list[RankedFinding]) -> str:
    if any(item.known_exploited is None for item in ranked):
        return "The list of known attacks couldn't be checked."
    attacked = sum(bool(item.known_exploited) for item in ranked)
    if attacked:
        verb = "is" if attacked == 1 else "are"
        return f"{attacked} of them {verb} already used by attackers, so act on this soon."
    return "None of them are on the list of flaws known to be used by attackers."


def _what_was_checked(result: ScanResult) -> str:
    """Say what the result is about, so that "nothing found" can't mislead."""
    file = result.project.path.name
    python = short_python(result.python or platform.python_version())
    text = f"Checked for Python {python}: "
    if result.environment:
        text += (
            f"the versions installed in {result.environment.name}, and those that pip would "
            f"install today from {file}."
        )
        if number := result.only_in_file:
            verb = "is" if number == 1 else "are"
            text += f" {number} of the flaws {verb} only in what {file} asks for."
    else:
        text += (
            f"the versions that pip would install today from {file}. What you have installed may "
            "be older."
        )
    if result.python is None:
        text += " If your project uses another Python version, add --python 3.X."
    return text


def _print_plan(console: Console, result: ScanResult, plan: FixPlan) -> None:
    file = result.project.path
    console.print()
    if any(item.finding.malicious for item in result.ranked):
        console.print(Text("Deal with the malicious package above first.", style="bold red"))
    if not plan.edits and plan.before == 0 and result.environment:
        console.print(Text(f"What to do: update what is installed. {file.name} is fine.", "bold"))
        _print_install(console, result)
        console.print("Tested: a fresh install has 0 known vulnerabilities.")
        return
    if not plan.edits:
        console.print(Text("What to do: no upgrade fixes this yet.", style="bold"))
        _print_remaining(console, plan)
        return

    cleared = plan.before - len(plan.remaining)
    lines = "this line" if len(plan.edits) == 1 else f"these {len(plan.edits)} lines"
    if not plan.remaining:
        goal = "it goes" if plan.before == 1 else f"all {plan.before} go"
        title = f"What to do: change {lines} and {goal} away."
    else:
        title = f"What to do: change {lines} to clear {cleared} of {plan.before}."
    console.print(Text(title, style="bold"))
    console.print(f"\n1. Edit and save {'this line' if len(plan.edits) == 1 else 'these lines'}:")
    for edit in plan.edits:
        _print_edit(console, edit, file)
    _print_install(console, result, "2. ")
    if result.project.uses_hashes:
        console.print("This file lists hashes, so remake it with the tool that wrote it.")
    if result.environment and (other := len(result.ranked) - plan.before) > 0:
        console.print(f"That also clears {other} more, found only in what is installed now.")
    left = count(len(plan.remaining), "known vulnerability", "known vulnerabilities")
    console.print(f"Tested: these changes were made on a copy and scanned again. {left} left.")
    edited = {edit.before.text for edit in plan.edits if edit.before}
    if any(problem.subject not in edited for problem in result.problems):
        console.print("That doesn't cover everything listed under Not fully checked, below.")
    console.print(Text(_what_was_not_tested(plan.edits), style="yellow"))
    _print_remaining(console, plan)


def _what_was_not_tested(edits: list[Edit]) -> str:
    text = (
        "Not tested: whether your own code works with them. Run your app and its tests afterwards."
    )
    jumps = [edit.name for edit in edits if edit.is_big_jump]
    if jumps:
        which = join(jumps) if len(jumps) <= MOST_NAMED else "the packages marked as a big jump"
        text += f" Read the release notes of {which} first. Such a jump often changes how a package is used."
    return text


def _print_edit(console: Console, edit: Edit, file: Path) -> None:
    table = Table.grid(padding=(0, 1))
    if edit.before:
        place = edit.before.file.name
        if edit.before.file != file:
            place = f"{edit.before.file.parent.name}/{place}"
        where = f"{place}, line {edit.before.line}"
        table.add_row(Text("-", "red"), Text(printable(edit.before.text), "red"))
    else:
        where = f"{file.name}, new line"
    table.add_row(Text("+", "green"), Text(printable(edit.after), "green"))
    effects = []
    if edit.clears:
        effects.append(f"clears {edit.clears}")
    elif edit.clears == 0:
        effects.append("needed so that the new versions fit together")
    if edit.is_big_jump:
        effects.append(f"big jump from {edit.old_version}")
    effect = ", ".join(effects)
    console.print()
    console.print(Text(f"   {where}" + (f" ({effect})" if effect else ""), style="dim"))
    console.print(Padding(table, (0, 0, 0, 3)))


def _print_install(console: Console, result: ScanResult, number: str = "") -> None:
    """Say how to install the new versions into the project's own virtual environment.

    pip installs into whichever environment is turned on. That is often the one that this tool
    runs in, so the command names the right one whenever it is known.
    """
    environment = result.own_environment
    if environment is None:
        intro = (
            "Turn on your project's own virtual environment, not the one that Weakest Link runs "
            "in. Then install the new versions:"
        )
    elif environment.resolve() == Path(sys.prefix).resolve():
        intro = (
            "Weakest Link runs in this project's environment, and the new versions could break "
            "it. Install Weakest Link somewhere else first, for example with pipx. Then install "
            "the new versions:"
        )
    else:
        intro = "Install the new versions:"
    console.print(f"\n{number}{intro}")
    command = install_command(result.project.path, environment)
    console.print(Text(f"   {command}\n", style="cyan"), soft_wrap=True)


def install_command(file: Path, environment: Path | None) -> str:
    """Return the command that installs what a project's file asks for."""
    target = _local_path(file.parent if file.name == "pyproject.toml" else file)
    if file.name != "pyproject.toml":
        target = f"-r {target}"
    if environment is None:
        python = "python"
    else:
        windows = environment / "Scripts" / "python.exe"
        python = _local_path(windows if windows.exists() else environment / "bin" / "python")
        if not any(environment.glob("[Ll]ib/**/site-packages/pip")):
            # Environments made by uv have no pip of their own.
            return f"uv pip install --python {python} --upgrade {target}"
    # "eager" also updates the packages that your packages need.
    return f"{python} -m pip install --upgrade --upgrade-strategy eager {target}"


def _local_path(path: Path) -> str:
    """Write a path so that pip can't take it for the name of a package on PyPI."""
    relative = os.path.relpath(path)
    if relative.startswith(".."):
        return shlex.quote(str(path.absolute()))  # easier to read than a chain of dots
    return shlex.quote(relative if relative.startswith(".") else f"./{relative}")


def _print_remaining(console: Console, plan: FixPlan) -> None:
    if not plan.remaining:
        return
    for limit in plan.python_limits:
        text = (
            f"An older Python is in the way: {limit.name} {limit.version} would clear "
            f"{limit.clears} more, but it needs {_describe_python(limit)}."
        )
        console.print(Text(text, style="yellow"))
    limited = {limit.name for limit in plan.python_limits}
    names = sorted({finding.package.name for finding in plan.remaining} - limited)
    if names:
        console.print(
            f"No newer version that fits your project clears what is left in {join(names)}. Scan "
            "again from time to time, or accept the risk for now in weakestlink.toml."
        )


def _describe_python(limit: PythonLimit) -> str:
    lowest = re.fullmatch(r">=\s*(\d+\.\d+)(\.0)?", limit.needs)
    return f"Python {lowest.group(1)} or later" if lowest else f"Python {limit.needs}"


def _print_most_urgent(console: Console, result: ScanResult) -> None:
    """Show the worst flaw of the most urgent packages, by what it could lead to."""
    console.print(Text("\nMost urgent", style="bold"))
    packages: dict[str, list[RankedFinding]] = {}
    for item in result.ranked:
        packages.setdefault(item.finding.package.name, []).append(item)
    for position, (name, items) in enumerate(list(packages.items())[:MOST_URGENT], start=1):
        flaws = count(len(items), *FLAWS)
        console.print(Text(f"{position}. {name} {items[0].finding.package.version}, {flaws}"))
        console.print(_rows([("What could happen", what_could_happen(items[0]))]))
    first = next(iter(packages))
    path = _local_path(result.project.path)
    console.print("\nTo have the first one explained in plain words, run:")
    console.print(Text(f"   weakestlink explain {first} {path}", style="cyan"), soft_wrap=True)
    console.print(Text("For every flaw, with ids, scores and links, add --details.", style="dim"))


def _print_all(console: Console, result: ScanResult) -> None:
    """Print every flaw under the package it is in."""
    groups: dict[str, list[tuple[int, RankedFinding]]] = {}
    for position, item in enumerate(result.ranked, start=1):
        groups.setdefault(item.finding.package.name, []).append((position, item))
    for name, items in groups.items():
        first = items[0][1]
        package = first.finding.package
        kind = "listed by your project" if package.direct else "brought in by another package"
        console.print(Text(f"\n{name} {package.version}", style="bold"))
        console.print(f"   {count(len(items), *FLAWS)}, {kind}")
        console.print(Text(f"   {sentence(describe_usage(first.usage))}"))
        for position, item in items:
            finding = item.finding
            score = "not rated"
            if finding.severity is not None:
                score = f"{finding.severity} of 10  {finding.vector}"
            console.print(Text(f"\n   {position}. {printable(finding.summary)}"))
            rows = [
                ("What could happen", what_could_happen(item)),
                ("First fixed in", finding.fixed_in or "no fixed version listed"),
                ("Why it's ranked here", "; ".join(reasons(item))),
                ("Severity score", score),
                ("Ids", ", ".join((finding.id, *finding.aliases))),
                ("Read more", finding.link),
            ]
            console.print(_rows(rows, indent=6))


def _print_unchecked(console: Console, problems: list[Problem]) -> None:
    if not problems:
        return
    console.print(Text("\nNot fully checked", style="bold yellow"))
    for problem in problems:
        console.print(Text(f"   {printable(problem.subject)}"))
        console.print(Padding(Text(printable(problem.reason), style="dim"), (0, 0, 0, 6)))


def _print_accepted(console: Console, result: ScanResult) -> None:
    if not result.accepted and not result.accepted_unchecked:
        return
    console.print(Text("\nAccepted for now", style="bold"))
    for finding, risk in result.accepted:
        text = f"{finding.package.name} {risk.subject}, until {risk.until}: {risk.reason}"
        console.print(Padding(Text(printable(text)), (0, 0, 0, 3)))
    for problem, risk in result.accepted_unchecked:
        text = f"{problem.subject}, not checked, until {risk.until}: {risk.reason}"
        console.print(Padding(Text(printable(text)), (0, 0, 0, 3)))


# Explaining one flaw


def print_explanation(console: Console, result: ScanResult, item: RankedFinding) -> None:
    """Explain one flaw to someone who is new to security."""
    finding = item.finding
    package = finding.package

    def section(title: str, *paragraphs: str) -> None:
        console.print(Text(f"\n{title}", style="bold"))
        for paragraph in paragraphs:
            console.print(Padding(Text(printable(paragraph)), (0, 0, 0, 3)))

    console.print(Text(f"{package.name}: {printable(finding.summary)}", style="bold"))
    source = "Your project lists it itself."
    if not package.direct:
        source = "Your project doesn't list it. Another package that you use needs it."
    about = f" It describes itself as: {package.about}" if package.about else ""
    section(
        "What is this package?",
        f"{package.name} is code that someone else wrote and your project relies on, which is "
        f"called a dependency.{about}",
        source,
    )
    kinds = [WEAKNESSES[name] for name in finding.weaknesses if name in WEAKNESSES]
    source_text = [f"In the words of the database: {finding.description}"]
    section("What is wrong with it?", *kinds, *(source_text if finding.description else []))
    section("What could happen?", what_could_happen(item))
    section("Does it affect you?", *_how_it_affects(item))
    section("What should you do?", *_steps_for(result, item))
    section("Where can you read more?", finding.link)
    others = [
        other
        for other in result.ranked
        if other.finding.package.name == package.name and other is not item
    ]
    if others:
        section(
            f"What else is wrong with {package.name}?",
            f"It has {count(len(others), 'other known flaw')}. Put an id in place of the name to "
            "have that one explained:",
            *(f"{other.finding.id}: {other.finding.summary}" for other in others),
        )


def _how_it_affects(item: RankedFinding) -> list[str]:
    lines = [
        sentence(describe_usage(item.usage)),
        (
            "A flaw in a package doesn't always put your program at risk. It depends on which parts of "
            "the package you use."
        ),
    ]
    if item.known_exploited:
        lines.append("Attackers are already using this flaw, so don't wait.")
    elif item.likelihood is not None:
        lines.append(
            f"The estimated chance of anyone attacking it in the next 30 days is "
            f"{percent(item.likelihood)}. That is for all programs that use it, not only yours."
        )
    return lines


def _steps_for(result: ScanResult, item: RankedFinding) -> list[str]:
    if item.finding.malicious:
        return ["Remove the package, and change the passwords and keys on that computer."]
    plan = result.plan
    still_there = plan is None or any(
        not finding.ids.isdisjoint(item.finding.ids) for finding in plan.remaining
    )
    if still_there:
        return ["No version that fits your project fixes this yet. Scan again from time to time."]
    folder = result.project.path.parent
    if not plan.edits:
        return [f"Update what is installed. Run weakestlink {folder} for the command."]
    lines = [
        f"In {edit.before.file.name}, line {edit.before.line}: change {edit.before.text} "
        f"to {edit.after}"
        if edit.before
        else f"In {result.project.path.name}: add {edit.after}"
        for edit in plan.edits
    ]
    intro = "This is part of the plan for the whole project, which was tested together:"
    return [intro, *lines, f"Run weakestlink {folder} for the command that installs them."]


def _rows(rows: list[tuple[str, str]], indent: int = 3) -> Padding:
    """Lay out labels and values in two columns."""
    table = Table.grid(padding=(0, 2))
    table.add_column(no_wrap=True, style="dim")
    table.add_column(overflow="fold")
    for label, value in rows:
        text = Text(printable(value))
        if label == "What could happen":
            for word, style in zip(RATINGS, RATING_STYLES, strict=True):
                text.highlight_regex(rf"\b{word}\.", style)
        table.add_row(label, text)
    return Padding(table, (0, 0, 0, indent))
