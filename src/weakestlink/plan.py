"""Build a fix plan, and prove that it works.

The plan is a list of lines to change in the project's file. It is built by trial: change the
lines on paper, ask pip whether the new versions fit together, and look every resulting package up
again. Only what survives that check is shown, so the plan never relies on a guess.
"""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

import requests
from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.version import InvalidVersion, Version

from weakestlink.models import Finding, Package, RequirementLine
from weakestlink.osv import VulnerabilityDatabase
from weakestlink.pypi import Listing, fetch_listing
from weakestlink.rank import ancestors
from weakestlink.requirements import with_requirement
from weakestlink.resolve import ResolveError, Resolver, exact_version

MAX_ROUNDS = 4  # a new version can bring in new flaws, so one round isn't always enough
MAX_MEASURED = 8  # measuring each edit separately takes one pip run per edit


@dataclass(frozen=True)
class Edit:
    """One line to change or add."""

    name: str
    before: RequirementLine | None  # None means the line is new
    after: str
    clears: int | None = None  # how many flaws go away, or None if it wasn't measured


@dataclass
class FixPlan:
    """The edits, and what a new scan found after making them on a copy."""

    edits: list[Edit]
    before: int  # flaws in a fresh install of the project's file as it is now
    remaining: list[Finding] = field(default_factory=list)


@dataclass
class Attempt:
    """One version of the project's lines, already resolved and scanned."""

    lines: list[RequirementLine]
    packages: list[Package]
    findings: list[Finding]


@dataclass
class Planner:
    """Searches for the smallest set of edits that clears the most flaws."""

    session: requests.Session
    resolver: Resolver
    database: VulnerabilityDatabase
    accepted: frozenset[str] = frozenset()  # ids of flaws the project has chosen to live with
    _listings: dict[str, Listing | None] = field(default_factory=dict)

    def plan(
        self, lines: list[RequirementLine], packages: list[Package], urgency: dict[str, int]
    ) -> FixPlan:
        """Plan from a fresh resolution. Urgency gives each package's position in the ranking."""
        start = Attempt(lines, packages, self._scan(packages))
        best = start
        for _ in range(MAX_ROUNDS):
            targets = self._targets(best)
            better = self._improve(start, best, targets) if targets else None
            if better is None:
                break
            best = better
            if not best.findings:
                break

        edits = self._order(_compare(start.lines, best.lines), start, urgency)
        edits = self._measure(edits, start, best)
        return FixPlan(edits, len(start.findings), best.findings)

    def _scan(self, packages: list[Package]) -> list[Finding]:
        """Return the flaws that the project hasn't accepted."""
        return [f for f in self.database.find(packages) if f.ids.isdisjoint(self.accepted)]

    def _attempt(self, lines: list[RequirementLine]) -> Attempt | None:
        """Resolve and scan these lines, or return None if pip can't fit them together."""
        try:
            packages = self.resolver.run_pip(lines)
        except ResolveError:
            return None
        return Attempt(lines, packages, self._scan(packages))

    # Choosing versions to aim for

    def _targets(self, attempt: Attempt) -> dict[str, Version]:
        """For each package with flaws, find the smallest upgrade with the fewest flaws."""
        targets = {}
        by_name = {package.name: package for package in attempt.packages}
        for name in sorted({finding.package.name for finding in attempt.findings}):
            fixes = [f.fixed_in for f in attempt.findings if f.package.name == name and f.fixed_in]
            if target := self._best_version(by_name[name], fixes):
                targets[name] = target
        return targets

    def _best_version(self, package: Package, fixes: list[str]) -> Version | None:
        try:
            current = Version(package.version)
        except InvalidVersion:
            return None
        newer = [v for v in self._installable(package.name) if v > current]
        if not newer:
            # Not on PyPI, so rely on the versions that the flaw records give.
            return max(map(Version, fixes), default=None)
        now, *counts = [
            len(set(ids) - self.accepted)
            for ids in self.database.find_ids([(package.name, str(v)) for v in [current, *newer]])
        ]
        fewest, version = min(zip(counts, newer, strict=True))
        return version if fewest < now else None

    def _installable(self, name: str) -> tuple[Version, ...]:
        if self.resolver.project.uses_other_index:
            return ()
        if name not in self._listings:
            try:
                self._listings[name] = fetch_listing(self.session, name, self.resolver.python)
            except (requests.RequestException, ValueError, KeyError):
                self._listings[name] = None
        listing = self._listings[name]
        return listing.installable if listing else ()

    # Changing lines until everything fits

    def _improve(
        self, start: Attempt, best: Attempt, targets: dict[str, Version]
    ) -> Attempt | None:
        """Return an attempt with fewer flaws than the best one so far, if there is one.

        Raising only the affected lines is tried first. When pip says those versions don't fit
        together, more and more of the other lines may change as well.
        """
        direct = {line.name for line in best.lines}
        by_name = {package.name: package for package in best.packages}
        parents = {p for name in targets for p in ancestors(name, by_name)} & direct
        affected = direct & set(targets)
        found = None
        tried = []
        for loosened in (set(), parents - affected, parents | affected, direct):
            if loosened in tried:
                continue
            tried.append(loosened)
            attempt = self._try(start, best, targets, loosened)
            if attempt and len(attempt.findings) < len((found or best).findings):
                found = attempt
                if not found.findings:
                    break
        return found

    def _try(
        self, start: Attempt, best: Attempt, targets: dict[str, Version], loosened: set[str]
    ) -> Attempt | None:
        """Aim for the targets, letting pip choose the versions of the loosened packages."""
        current = {package.name: package.version for package in best.packages}
        # Lines that pip already failed on can only come back with a new version.
        usable = [line for line in best.lines if line.name in current or line.name in targets]
        direct = {line.name for line in usable}
        asked = []
        for line in usable:
            target = targets.get(line.name)
            if line.name in loosened:
                lowest = target or current[line.name]
                extras = f"[{','.join(sorted(line.requirement.extras))}]"
                extras = extras if line.requirement.extras else ""
                loose = Requirement(f"{line.requirement.name}{extras}>={lowest}")
                asked.append(with_requirement(line, loose))
            elif target:
                asked.append(raise_line(line, target))
            else:
                asked.append(line)
        constraints = [f"{name}>={v}" for name, v in targets.items() if name not in direct]
        try:
            chosen = {p.name: Version(p.version) for p in self.resolver.run_pip(asked, constraints)}
        except (ResolveError, InvalidVersion):
            return None

        # Turn what pip chose back into lines, keeping every line that already allows it.
        originals = {line.name: line for line in start.lines}
        lines = []
        for before, after in zip(usable, asked, strict=True):
            original = originals.get(before.name, before)
            if before.name not in loosened:
                lines.append(after)
            elif before.name not in targets and _allows(original, chosen[before.name]):
                lines.append(original)
            else:
                lines.append(raise_line(original, chosen[before.name]))

        # The constraints above aren't in the project's file, so check that it works without them.
        attempt = self._attempt(lines)
        if attempt is None:
            return None
        affected = {finding.package.name for finding in attempt.findings}
        missing = sorted(name for name in affected & set(targets) if name not in direct)
        if missing:
            file = self.resolver.project.path
            new = [Requirement(f"{name}>={targets[name]}") for name in missing]
            lines += [RequirementLine(r, str(r), file, 0) for r in new]
            attempt = self._attempt(lines) or attempt
        return attempt

    # Presenting the result

    def _order(self, edits: list[Edit], start: Attempt, urgency: dict[str, int]) -> list[Edit]:
        """Put the edit that deals with the most urgent flaw first."""
        by_name = {package.name: package for package in start.packages}
        lowest = len(urgency)

        def position(edit: Edit) -> tuple[int, str]:
            helped = [n for n in urgency if n == edit.name or edit.name in ancestors(n, by_name)]
            return min((urgency[name] for name in helped), default=lowest), edit.name

        return sorted(edits, key=position)

    def _measure(self, edits: list[Edit], start: Attempt, best: Attempt) -> list[Edit]:
        """Count what each edit clears, by making them one after another and scanning each time."""
        if not 1 < len(edits) <= MAX_MEASURED:
            cleared = len(start.findings) - len(best.findings)
            return [Edit(e.name, e.before, e.after, cleared) for e in edits[:1]] + edits[1:]

        # Setting lines aside that pip can't use keeps them from failing every measurement.
        usable = {package.name for package in best.packages}

        def after(count: int) -> int | None:
            changed = {edit.name: edit for edit in edits[:count]}
            lines = [
                with_requirement(line, Requirement(changed[line.name].after))
                if line.name in changed
                else line
                for line in start.lines
                if line.name in usable
            ]
            known = {line.name for line in lines}
            for name, edit in changed.items():
                if name not in known:
                    requirement = Requirement(edit.after)
                    lines.append(
                        RequirementLine(requirement, edit.after, self.resolver.project.path, 0)
                    )
            attempt = self._attempt(lines)
            return len(attempt.findings) if attempt else None

        with ThreadPoolExecutor(max_workers=4) as pool:
            middle = list(pool.map(after, range(1, len(edits))))
        left = [len(start.findings), *middle, len(best.findings)]
        measured = []
        for index, edit in enumerate(edits):
            known = left[index] is not None and left[index + 1] is not None
            clears = left[index] - left[index + 1] if known else None
            measured.append(Edit(edit.name, edit.before, edit.after, clears))
        return measured


def raise_line(line: RequirementLine, version: Version) -> RequirementLine:
    """Change a line so that it asks for this version, in the same style as before.

    An exact version stays exact. Otherwise the lowest allowed version goes up, and any other
    limit that still fits is kept.
    """
    old = line.requirement
    if exact_version(old):
        specifier = SpecifierSet(f"=={version}")
    else:
        kept = [
            str(part)
            for part in old.specifier
            if part.operator not in (">", ">=") and part.contains(version, prereleases=True)
        ]
        specifier = SpecifierSet(",".join([f">={version}", *kept]))
    new = Requirement(str(old))
    new.specifier = specifier
    return with_requirement(line, new)


def _allows(line: RequirementLine, version: Version) -> bool:
    return line.requirement.specifier.contains(version, prereleases=True)


def _compare(before: list[RequirementLine], after: list[RequirementLine]) -> list[Edit]:
    old = {line.name: line for line in before}
    return [
        Edit(line.name, old.get(line.name), line.text)
        for line in after
        if line.name not in old or line.requirement != old[line.name].requirement
    ]
