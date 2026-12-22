"""Build a fix plan, and prove that it works.

The plan is a list of lines to change in the project's file. It is built by trial:

1. For every package with flaws, pick the version to aim for (_targets).
2. Change those lines on paper and ask pip whether everything fits. Where pip names a conflict, let
   the packages it names move as well, and ask again (_reach).
3. Scan the result. Keep it only if it is safer than before (is_safer).
4. Repeat from 1, because new versions can bring new flaws.
5. Undo each edit in turn, and drop the ones that turn out not to be needed (_drop_needless).

Only what survives all this is shown, so the plan never relies on a guess.
"""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from enum import IntEnum

import requests
from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from weakestlink.models import Finding, Package, RequirementLine
from weakestlink.osv import VulnerabilityDatabase
from weakestlink.pypi import Listing, fetch_listing
from weakestlink.rank import SEVERITY_BANDS, ancestors
from weakestlink.requirements import with_requirement
from weakestlink.resolve import Resolution, ResolveError, Resolver, exact_version, pinned_packages

MAX_ROUNDS = 4  # a new version can bring in new flaws, so one round isn't always enough
MAX_MEASURED = 8  # measuring each edit separately takes one pip run per edit


@dataclass(frozen=True)
class Edit:
    """One line to change or add."""

    name: str
    before: RequirementLine | None  # None means the line is new
    after: str
    clears: int | None = None  # how many flaws go away, or None if it wasn't measured
    old_version: str = ""
    new_version: str = ""

    @property
    def is_big_jump(self) -> bool:
        """True if the first number of the version changes, which often breaks code."""
        if not self.old_version or not self.new_version:
            return False
        return Version(self.new_version).major > Version(self.old_version).major


@dataclass(frozen=True)
class PythonLimit:
    """An upgrade that would clear more flaws, but only works on another version of Python."""

    name: str
    version: str
    needs: str  # such as ">=3.11"
    clears: int


@dataclass
class FixPlan:
    """The edits, and what a new scan found after making them on a copy."""

    edits: list[Edit]
    before: int  # flaws in a fresh install of the project's file as it is now
    remaining: list[Finding] = field(default_factory=list)
    python_limits: list[PythonLimit] = field(default_factory=list)


class Freedom(IntEnum):
    """How far pip may move a line while looking for versions that fit together."""

    NONE = 0  # stay as it is, or at exactly the version to aim for
    SAME_MAJOR = 1  # go up, but not to the next major version, which could break the project
    ANY = 2  # go up as far as needed


@dataclass
class Attempt:
    """One version of the project's lines, already resolved and scanned."""

    lines: list[RequirementLine]
    packages: list[Package]
    findings: list[Finding]


@dataclass
class Planner:
    """Searches for a small set of edits that clears as many flaws as it can."""

    session: requests.Session
    resolver: Resolver
    database: VulnerabilityDatabase
    accepted: frozenset[str] = frozenset()  # ids of flaws the project has chosen to live with
    _listings: dict[str, Listing | None] = field(default_factory=dict)
    _set_aside: list[RequirementLine] = field(default_factory=list)  # lines pip can't use
    _unreachable: set[str] = field(default_factory=set)  # packages that no change could raise

    def plan(
        self, lines: list[RequirementLine], resolution: Resolution, urgency: dict[str, int]
    ) -> FixPlan:
        """Plan from a fresh resolution. Urgency gives each package's position in the ranking."""
        self._set_aside = resolution.set_aside
        start = Attempt(lines, resolution.packages, self._scan(resolution.packages))
        best = start
        for _ in range(MAX_ROUNDS):
            targets = self._targets(best)
            better = self._improve(start, best, targets) if targets else None
            if better is None:
                break
            best = better
        best = self._drop_needless(start, best)

        edits = self._order(_compare(start.lines, best.lines), start, urgency)
        edits = _add_versions(self._measure(edits, start, best), start, best)
        limits = self._python_limits(best)
        return FixPlan(edits, len(start.findings), best.findings, limits)

    # Trying something out

    def _scan(self, packages: list[Package]) -> list[Finding]:
        """Return the flaws that the project hasn't accepted."""
        return [f for f in self.database.find(packages) if f.ids.isdisjoint(self.accepted)]

    def _attempt(self, lines: list[RequirementLine]) -> Attempt | None:
        """Resolve and scan these lines, or return None if pip can't fit them together."""
        try:
            packages = self._resolve(lines)
        except ResolveError:
            return None
        return Attempt(lines, packages, self._scan(packages))

    def _resolve(
        self, lines: list[RequirementLine], constraints: list[str] | None = None
    ) -> list[Package]:
        """Ask pip about these lines, except for the ones that it has already failed on.

        Their exact versions stay in the result, or their flaws would seem to have been fixed.
        """
        set_aside = [line for line in lines if line in self._set_aside]
        usable = [line for line in lines if line not in set_aside]
        packages = self.resolver.run_pip(usable, constraints or [])
        kept = {package.name: package for package in pinned_packages(set_aside)}
        # pip didn't see the exact versions of those, so check that the others accept them.
        blocked = {
            name
            for package in packages
            for need in package.limits
            if (name := canonicalize_name(need.name)) in kept
            and not need.specifier.contains(kept[name].version, prereleases=True)
        }
        if blocked:
            raise ResolveError("a line that pip can't use is in the way", blocked)
        return [p for p in packages if p.name not in kept] + list(kept.values())

    # Choosing versions to aim for

    def _targets(self, attempt: Attempt) -> dict[str, Version]:
        """For each package with flaws, find the smallest upgrade with the fewest flaws."""
        targets = {}
        by_name = {package.name: package for package in attempt.packages}
        affected = {finding.package.name for finding in attempt.findings}
        for name in sorted(affected - self._unreachable):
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
        now, *counts = self._count_flaws(package.name, [current, *newer])
        fewest, version = min(zip(counts, newer, strict=True))
        return version if fewest < now else None

    def _python_limits(self, best: Attempt) -> list[PythonLimit]:
        """For flaws that remain, look for a fix that only another Python version can use."""
        versions = {package.name: package.version for package in best.packages}
        limits = []
        for name in sorted({finding.package.name for finding in best.findings}):
            listing = self._listing(name)
            if listing is None:
                continue
            current = Version(versions[name])
            newer = sorted(version for version in listing.other_python if version > current)
            now, *counts = self._count_flaws(name, [current, *newer])
            fewest, version = min(zip(counts, newer, strict=True), default=(now, None))
            if fewest < now:
                # Lookups count a flaw once for each database, so count again without repeats.
                old = sum(finding.package.name == name for finding in best.findings)
                clears = old - len(self._scan([Package(name, str(version))]))
                limits.append(
                    PythonLimit(name, str(version), listing.other_python[version], clears)
                )
        return limits

    def _count_flaws(self, name: str, versions: list[Version]) -> list[int]:
        """Return how many open flaws each version of a package has."""
        lookups = self.database.find_ids([(name, str(version)) for version in versions])
        return [len(set(ids) - self.accepted) for ids in lookups]

    def _installable(self, name: str) -> tuple[Version, ...]:
        listing = self._listing(name)
        return listing.installable if listing else ()

    def _listing(self, name: str) -> Listing | None:
        if self.resolver.project.uses_other_index:
            return None
        if name not in self._listings:
            try:
                self._listings[name] = fetch_listing(self.session, name, self.resolver.python)
            except (requests.RequestException, ValueError, KeyError):
                self._listings[name] = None
        return self._listings[name]

    # Changing lines until everything fits

    def _improve(
        self, start: Attempt, best: Attempt, targets: dict[str, Version]
    ) -> Attempt | None:
        """Return a safer attempt than the best one so far, if the targets lead to one."""
        # The version to aim for can bring in a flawed package. A newer one may not, so that is
        # the second thing to try.
        for freedom in (Freedom.NONE, Freedom.ANY):
            attempt = self._aim(start, best, dict(targets), freedom)
            if attempt and is_safer(attempt.findings, best.findings):
                return attempt
        return None

    def _aim(
        self, start: Attempt, best: Attempt, targets: dict[str, Version], freedom: Freedom
    ) -> Attempt | None:
        """Raise the targets, and scan what the project's file then leads to."""
        lines = self._reach(start, best, targets, freedom)
        attempt = self._attempt(lines) if lines else None
        if attempt is None:
            return None
        # A package that the project doesn't list may still be at an old version, because nothing
        # in the file asks for a newer one. Then it needs a line of its own.
        listed = {line.name for line in lines}
        affected = {finding.package.name for finding in attempt.findings}
        if missing := sorted((affected & set(targets)) - listed):
            new = [self._new_line(f"{name}>={targets[name]}") for name in missing]
            attempt = self._attempt(lines + new) or attempt
        return attempt

    def _reach(
        self,
        start: Attempt,
        best: Attempt,
        targets: dict[str, Version],
        target_freedom: Freedom,
    ) -> list[RequirementLine] | None:
        """Change lines until pip accepts them together with the targets.

        Only the targets move at first. Each time pip names packages that are in the way, those
        get more freedom. A target that still can't be reached is given up, so that one stubborn
        package doesn't stop the others. Targets that are given up are removed from the dictionary.
        """
        freedom = {
            line.name: target_freedom if line.name in targets else Freedom.NONE
            for line in best.lines
        }
        by_name = {package.name: package for package in best.packages}
        while targets:
            asked = [self._ask(line, by_name, targets, freedom[line.name]) for line in best.lines]
            # Packages that the project doesn't list can only be raised from outside its file.
            limits = [f"{name}>={v}" for name, v in targets.items() if name not in freedom]
            try:
                chosen = {package.name: package for package in self._resolve(asked, limits)}
            except ResolveError as error:
                if self._loosen(error.involved, freedom, targets, by_name):
                    continue
                stuck = (error.involved & set(targets)) or set(targets)
                self._unreachable |= stuck
                for name in stuck:
                    del targets[name]
                continue
            return self._write_down(start, best, asked, chosen, targets, freedom)
        return None

    def _ask(
        self,
        line: RequirementLine,
        by_name: dict[str, Package],
        targets: dict[str, Version],
        freedom: Freedom,
    ) -> RequirementLine:
        """Return a line as it should be for the next question to pip."""
        target = targets.get(line.name)
        if freedom is Freedom.NONE:
            return raise_line(line, target) if target else line
        lowest = target or Version(by_name[line.name].version)
        loose = Requirement(str(line.requirement))
        limit = f",<{lowest.major + 1}" if freedom is Freedom.SAME_MAJOR else ""
        loose.specifier = SpecifierSet(f">={lowest}{limit}")
        return with_requirement(line, loose)

    def _loosen(
        self,
        involved: frozenset[str],
        freedom: dict[str, Freedom],
        targets: dict[str, Version],
        by_name: dict[str, Package],
    ) -> bool:
        """Give more freedom to the lines behind a conflict. Returns False if none are left."""

        def can_move(names: set[str]) -> set[str]:
            return {
                name for name in names & set(freedom) & set(by_name) if freedom[name] < Freedom.ANY
            }

        parents = {parent for name in involved for parent in ancestors(name, by_name)}
        # Targets move last, because their versions were chosen for having the fewest flaws.
        for group in (involved - set(targets), parents - set(targets), involved, parents):
            if movable := can_move(set(group)):
                for name in movable:
                    freedom[name] = Freedom(freedom[name] + 1)
                return True
        return False

    def _write_down(
        self,
        start: Attempt,
        best: Attempt,
        asked: list[RequirementLine],
        chosen: dict[str, Package],
        targets: dict[str, Version],
        freedom: dict[str, Freedom],
    ) -> list[RequirementLine]:
        """Turn the versions that pip chose back into lines for the project's file."""
        originals = {line.name: line for line in start.lines}
        lines = []
        for before, after in zip(best.lines, asked, strict=True):
            original = originals.get(before.name, before)
            if freedom[before.name] is Freedom.NONE:
                lines.append(after)
                continue
            version = Version(chosen[before.name].version)
            if before.name not in targets and _allows(original, version):
                lines.append(original)
            else:
                lines.append(raise_line(original, version))
        return lines

    def _new_line(self, text: str) -> RequirementLine:
        return RequirementLine(Requirement(text), text, self.resolver.project.path, 0)

    # Dropping what isn't needed

    def _drop_needless(self, start: Attempt, best: Attempt) -> Attempt:
        """Undo every edit that makes no difference, so that each one left is needed."""
        while edits := _compare(start.lines, best.lines):
            with ThreadPoolExecutor(max_workers=4) as pool:
                undone = pool.map(lambda edit, lines=best.lines: self._undo([edit], lines), edits)
                needless = [
                    edit
                    for edit, attempt in zip(edits, undone, strict=True)
                    if attempt and is_no_worse(attempt.findings, best.findings)
                ]
            if not needless:
                break
            # Usually all of them can go at once. If not, go one by one.
            for group in [needless, *([edit] for edit in needless)]:
                attempt = self._undo(group, best.lines)
                if attempt and is_no_worse(attempt.findings, best.findings):
                    best = attempt
                    if group is needless:
                        break
        return best

    def _undo(self, edits: list[Edit], lines: list[RequirementLine]) -> Attempt | None:
        """Try the lines without these edits."""
        before = {edit.name: edit.before for edit in edits}
        restored = [before.get(line.name, line) for line in lines]
        return self._attempt([line for line in restored if line])  # a new line has no before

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
        """Count what each edit clears, by making them one after another and scanning each time.

        With many edits that would take too long. Then no counts are given, rather than wrong ones.
        """
        if len(edits) > MAX_MEASURED:
            return edits
        after = {line.name: line for line in best.lines}
        listed = {line.name for line in start.lines}

        def findings_after(number: int) -> int | None:
            done = {edit.name for edit in edits[:number]}
            lines = [after[line.name] if line.name in done else line for line in start.lines]
            lines += [after[name] for name in sorted(done - listed)]
            attempt = self._attempt(lines)
            return len(attempt.findings) if attempt else None

        with ThreadPoolExecutor(max_workers=4) as pool:
            middle = list(pool.map(findings_after, range(1, len(edits))))
        left = [len(start.findings), *middle, len(best.findings)]
        return [
            replace(edit, clears=None if None in (old, new) else old - new)
            for edit, old, new in zip(edits, left, left[1:], strict=False)
        ]


def is_safer(after: list[Finding], before: list[Finding]) -> bool:
    """Say whether there are fewer flaws, without having traded minor ones for serious ones."""
    return len(after) < len(before) and is_no_worse(after, before)


def is_no_worse(after: list[Finding], before: list[Finding]) -> bool:
    """Compare the number of flaws at or above every level of severity."""

    def level(finding: Finding) -> int:
        if finding.malicious:
            return len(SEVERITY_BANDS) + 1
        if finding.severity is None:
            return 1  # unknown counts as medium
        return sum(finding.severity >= limit for limit in SEVERITY_BANDS)

    return all(
        sum(level(f) >= lowest for f in after) <= sum(level(f) >= lowest for f in before)
        for lowest in range(len(SEVERITY_BANDS) + 2)
    )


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


def _add_versions(edits: list[Edit], start: Attempt, best: Attempt) -> list[Edit]:
    """Note which version each edit really goes from and to, since a line may allow several."""
    old = {package.name: package.version for package in start.packages}
    new = {package.name: package.version for package in best.packages}
    return [
        replace(edit, old_version=old.get(edit.name, ""), new_version=new.get(edit.name, ""))
        for edit in edits
    ]
