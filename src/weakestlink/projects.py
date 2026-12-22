"""Find every project in a folder, and combine their fix plans into one list of upgrades."""

import os
from dataclasses import dataclass, field
from pathlib import Path

from rich.console import Console
from rich.padding import Padding
from rich.text import Text

from weakestlink.plan import Edit
from weakestlink.rank import sort_key
from weakestlink.requirements import tomllib
from weakestlink.scan import ScanResult
from weakestlink.words import count, printable

MAX_DEPTH = 3  # how many folders down to look for projects
SKIPPED_FOLDERS = {"__pycache__", "node_modules", "site-packages"}


@dataclass
class Upgrade:
    """One package to upgrade, and every project that needs it."""

    name: str
    edits: list[tuple[str, Edit]] = field(default_factory=list)  # each with its project's name
    urgency: tuple = ()

    @property
    def clears(self) -> int:
        return sum(edit.clears or 0 for _, edit in self.edits)


def find_projects(folder: Path) -> list[Path]:
    """Return the project folders inside a folder. A project inside a project isn't listed."""
    found = []
    for current, subfolders, _ in os.walk(folder):
        path = Path(current)
        depth = len(path.relative_to(folder).parts)
        if path != folder and _is_project(path):
            found.append(path)
            subfolders.clear()
            continue
        subfolders[:] = [
            name
            for name in sorted(subfolders)
            if depth < MAX_DEPTH and not name.startswith(".") and name not in SKIPPED_FOLDERS
        ]
    return found


def _is_project(path: Path) -> bool:
    if (path / "pyvenv.cfg").exists():
        return False
    if (path / "requirements.txt").is_file():
        return True
    try:
        # Some pyproject.toml files only hold settings for tools.
        return "project" in tomllib.loads((path / "pyproject.toml").read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        return False


def combine(results: dict[str, ScanResult]) -> list[Upgrade]:
    """Merge the plans of several projects, most urgent upgrade first.

    An upgrade is as urgent as the worst flaw in any project that needs it.
    """
    upgrades: dict[str, Upgrade] = {}
    for project, result in results.items():
        if result.plan is None:
            continue
        for position, edit in enumerate(result.plan.edits):
            upgrade = upgrades.setdefault(edit.name, Upgrade(edit.name))
            upgrade.edits.append((project, edit))
            # Edits are already in order of urgency, so this only has to break ties.
            urgency = (sort_key(result.ranked[0]), position)
            own = [i for i in result.ranked if i.finding.package.name == edit.name]
            if own:
                urgency = (sort_key(own[0]), position)
            upgrade.urgency = min(upgrade.urgency or urgency, urgency)
    return sorted(upgrades.values(), key=lambda upgrade: upgrade.urgency)


def print_projects(
    console: Console, results: dict[str, ScanResult], failures: dict[str, str]
) -> None:
    """Print one list of upgrades for all projects, then how each project is doing."""
    total = sum(len(result.ranked) for result in results.values())
    console.print(
        Text(
            f"{count(total, 'vulnerability', 'vulnerabilities')} in "
            f"{count(len(results), 'project')}.",
            style="bold",
        )
    )
    upgrades = combine(results)
    if upgrades:
        console.print(Text("\nWhat to upgrade first", style="bold"))
    for position, upgrade in enumerate(upgrades, start=1):
        where = count(len(upgrade.edits), "project")
        effect = f", clears {upgrade.clears}" if upgrade.clears else ""
        console.print(Text(f"{position}. {upgrade.name} in {where}{effect}"))
        for project, edit in upgrade.edits:
            before = edit.before.text if edit.before else "(new line)"
            text = f"{project}: {before} -> {edit.after}"
            console.print(Padding(Text(printable(text), style="dim"), (0, 0, 0, 3)))

    console.print(Text("\nProjects", style="bold"))
    for project, result in results.items():
        plan = result.plan
        if not result.ranked:
            state = "nothing found"
        elif plan and not plan.edits and plan.before == 0:
            state = f"{len(result.ranked)} found, and reinstalling clears them"
        else:
            state = f"{len(result.ranked)} found, {len(plan.remaining)} left after the upgrades"
        if result.problems:
            state += f", {count(len(result.problems), 'package')} not fully checked"
        console.print(Text(f"   {printable(project)}: {state}"))
    for project, reason in failures.items():
        console.print(Text(f"   {printable(project)}: not scanned. {printable(reason)}", "yellow"))
    console.print(
        Text("\nRun weakestlink on one project to see its plan and how to apply it.", style="dim")
    )
