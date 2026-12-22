"""Run a whole scan, one step after another.

This is the best place to start reading the code. Every other file handles one of these steps.
"""

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

import requests

from weakestlink.http import new_session
from weakestlink.imports import find_imports, find_project_root
from weakestlink.installed import environment_python, find_environment, read_installed
from weakestlink.models import Finding, Package, Problem, RankedFinding
from weakestlink.osv import VulnerabilityDatabase
from weakestlink.plan import FixPlan, Planner
from weakestlink.policy import AcceptedRisk, Policy, read_policy
from weakestlink.pypi import fetch_listing
from weakestlink.rank import UsageFinder, rank
from weakestlink.requirements import ProjectError, ProjectFile, read_project
from weakestlink.resolve import Resolution, Resolver
from weakestlink.signals import fetch_signals
from weakestlink.suspicious import check_names

STEPS = 5  # how many times scan() calls on_step


@dataclass(frozen=True)
class ScanOptions:
    path: Path
    source: Path | None = None  # where the project's code is, if not beside the file
    allow_source: bool = False
    python: str | None = None
    fresh: bool = False  # ignore what is installed


@dataclass
class ScanResult:
    """Everything a report needs."""

    project: ProjectFile
    root: Path
    environment: Path | None  # the virtual environment whose versions were checked too, if any
    own_environment: Path | None  # the project's virtual environment, even if it wasn't checked
    packages: list[Package]
    policy: Policy
    ranked: list[RankedFinding] = field(default_factory=list)
    only_in_file: int = 0  # findings in what the file asks for, but not in what is installed
    accepted: list[tuple[Finding, AcceptedRisk]] = field(default_factory=list)
    accepted_unchecked: list[tuple[Problem, AcceptedRisk]] = field(default_factory=list)
    plan: FixPlan | None = None
    problems: list[Problem] = field(default_factory=list)  # packages that weren't fully checked
    undecided: set[str] = field(default_factory=set)  # rules that lacked the facts they need
    warnings: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def undecided_rules(self) -> list[str]:
        """The project's own rules that couldn't be decided, so this scan can't pass."""
        return [rule for rule in self.policy.fail_on if rule in self.undecided]

    @property
    def complete(self) -> bool:
        return not self.problems and not self.undecided_rules


def scan(options: ScanOptions, on_step: Callable[[str], None] = lambda step: None) -> ScanResult:
    """Scan one project. on_step is called with a description as each step starts."""
    # 1. Find out which packages the project asks for, and at which versions.
    on_step("Working out package versions")
    file = locate(options.path)
    root = options.source or (options.path if options.path.is_dir() else find_project_root(file))
    root = root.resolve()
    own_environment = find_environment(root)
    environment = None if options.fresh else own_environment
    python = options.python or (environment_python(environment) if environment else None)
    project = read_project(file, options.allow_source, python)
    policy = read_policy([file.resolve().parent, root])
    resolver = Resolver(project, options.allow_source, None if options.allow_source else python)
    resolution = resolver.resolve(project.lines)

    result = ScanResult(project, root, environment, own_environment, resolution.packages, policy)
    result.warnings += project.warnings
    result.notes += project.notes
    result.problems += project.problems
    installed = _read_environment(result, environment, python) if environment else []
    result.problems += _still_unchecked(resolution, project, installed)
    if installed:
        # Both matter: one is running now, and the other is what the next install brings.
        result.packages = _both(resolution.packages, installed)

    with new_session() as session:
        # 2. Look every package up in the vulnerability database.
        on_step(f"Looking up {len(result.packages)} packages")
        database = VulnerabilityDatabase(session)
        findings = database.find(installed or result.packages)
        if installed:
            known = {i for finding in findings for i in finding.ids}
            others = [package for package in result.packages if package not in installed]
            extra = [f for f in database.find(others) if f.ids.isdisjoint(known)]
            findings += extra
        findings += _check_removed(result, session, database, resolution)
        today = date.today()
        active = policy.flaws(today)
        result.warnings += policy.warnings(findings, result.problems, today)
        _accept_unchecked(result, today)
        open_findings = []
        for finding in findings:
            risk = next((active[i] for i in sorted(finding.ids) if i in active), None)
            # Malware is never a risk to live with.
            if risk and not finding.malicious:
                result.accepted.append((finding, risk))
            else:
                open_findings.append(finding)
        if installed:
            result.only_in_file = sum(finding in extra for finding in open_findings)

        # 3. Decide which flaws matter most.
        on_step("Checking for known attacks and how your code uses each package")
        if open_findings:
            signals = fetch_signals(session, open_findings)
            result.warnings += signals.warnings
            result.undecided = signals.undecided
            imports = find_imports(root)
            if imports.unreadable:
                names = ", ".join(imports.unreadable)
                result.warnings.append(f"could not read these files for imports: {names}")
            finder = UsageFinder(session, imports, result.packages)
            usage = finder.find({finding.package.name for finding in open_findings})
            result.ranked = rank(open_findings, signals, usage)

        # 4. Look for names that may be a mistake or a trap.
        on_step("Checking for suspicious package names")
        if project.uses_other_index:
            result.notes.append(
                "Package names weren't checked for typing mistakes, because this project "
                "doesn't download only from PyPI."
            )
        else:
            result.warnings += check_names(session, [line.name for line in project.lines])

        # 5. Work out which lines to change, and prove that it helps.
        on_step("Testing a fix plan")
        if result.ranked:
            urgency: dict[str, int] = {}
            for position, item in enumerate(result.ranked):
                urgency.setdefault(item.finding.package.name, position)
            planner = Planner(session, resolver, database, frozenset(active))
            result.plan = planner.plan(project.lines, resolution.packages, urgency)
    return result


def locate(path: Path) -> Path:
    """Find the file that lists a project's packages, or explain what is missing."""
    if path.is_file():
        return path
    if not path.is_dir():
        raise ProjectError(f"there is nothing at {path}. Check the spelling.")
    for name in ("requirements.txt", "pyproject.toml"):
        if (path / name).is_file():
            return path / name
    if (path / "requirements" / "base.txt").is_file():
        return path / "requirements" / "base.txt"
    if (path / "package.json").is_file():
        raise ProjectError(
            f"{path} looks like a JavaScript project. Only Python projects are supported."
        )
    raise ProjectError(
        f"{path} has no requirements.txt or pyproject.toml. One of those files lists the "
        "packages that a Python project needs. If you have installed them already, turn on the "
        "project's own virtual environment, and this command makes the list:\n"
        "  python -m pip freeze > requirements.txt"
    )


def _read_environment(result: ScanResult, environment: Path, python: str | None) -> list[Package]:
    """Return what is really installed, if the virtual environment has all of the project."""
    installed, missing = read_installed(environment, result.project.lines, python)
    if missing:
        result.notes.append(
            f"The virtual environment in {environment.name} doesn't have "
            f"{', '.join(missing)}, so it wasn't used."
        )
    if missing or not installed:
        result.environment = None
        return []
    return installed


def _both(fresh: list[Package], installed: list[Package]) -> list[Package]:
    """Combine two sets of packages. A package at two versions appears twice, installed last."""
    return sorted(
        [package for package in fresh if package not in installed] + installed,
        key=lambda package: package.name,
    )


def _still_unchecked(
    resolution: Resolution, project: ProjectFile, installed: list[Package]
) -> list[Problem]:
    """Leave out what pip couldn't find if a version that fits is installed and was checked."""
    versions = {package.name: package.version for package in installed}
    covered = {
        line.text
        for line in project.lines
        if line.name in versions and line.requirement.specifier.contains(versions[line.name], True)
    }
    return [problem for problem in resolution.problems if problem.subject not in covered]


def _accept_unchecked(result: ScanResult, today: date) -> None:
    """Set aside the problems with packages that the project accepts unchecked."""
    accepted = result.policy.unchecked_packages(today)
    result.accepted_unchecked = [
        (problem, accepted[problem.package])
        for problem in result.problems
        if problem.package in accepted
    ]
    result.problems = [p for p in result.problems if p.package not in accepted]


def _check_removed(
    result: ScanResult,
    session: requests.Session,
    database: VulnerabilityDatabase,
    resolution: Resolution,
) -> list[Finding]:
    """Check whether a package that pip couldn't find was removed for being malicious.

    Popular packages have had a few malicious releases too, so a report alone proves little. It
    is only an alarm if PyPI no longer has the package at all.
    """
    resolved = {package.name for package in resolution.packages}
    failed = {problem.subject for problem in resolution.problems}
    alarms = []
    for line in result.project.lines:
        if line.text not in failed or line.name in resolved:
            continue
        reports = database.find_malware(line.name)
        if not reports:
            continue
        try:
            removed = fetch_listing(session, line.name, None) is None
        except (requests.RequestException, ValueError, KeyError):
            removed = False
        if removed and not result.project.uses_other_index:
            alarms += reports
        else:
            result.warnings.append(
                f"some past versions of {line.name} were malicious. Nothing shows that you have "
                f"one of them. Details: {reports[0].link}"
            )
    return alarms
