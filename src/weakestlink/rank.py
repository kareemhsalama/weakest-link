"""Put the most urgent findings first.

Findings are compared on one question at a time, and a later question only matters when every
earlier one is a tie:

1. Is the package itself malicious?
2. Is the flaw known to be used in attacks?
3. Is an attack in the next 30 days likely, at 10% or more?
4. Does the project use the package?
5. How likely is an attack, below that 10%?
6. How severe would it be?
7. Is there a version that fixes it?

Likelihood and severity are compared in broad bands. Exact likelihoods almost never tie, so
comparing those would leave severity with no say. An unknown answer ranks in the middle, so that
missing data neither buries a finding nor puts it on top.
"""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace

import requests

from weakestlink.imports import ProjectImports, importing_file, read_wheel
from weakestlink.models import Finding, Package, PackageUsage, RankedFinding, Usage
from weakestlink.signals import Signals

LIKELIHOOD_BANDS = (0.01, 0.10)
LIKELY = 0.10
SEVERITY_BANDS = (4.0, 7.0, 9.0)  # CVSS's own limits for medium, high and critical

USAGE_ORDER = {
    Usage.IMPORTED: 0,
    # Web servers such as gunicorn are started by name, so an import would never show up.
    Usage.COMMAND: 0,
    Usage.THROUGH: 1,
    Usage.UNCLEAR: 2,
    Usage.TESTS: 3,
    Usage.UNUSED: 4,
}


def rank(
    findings: list[Finding], signals: Signals, usage: dict[str, PackageUsage]
) -> list[RankedFinding]:
    """Return the findings, most urgent first."""
    ranked = []
    for finding in findings:
        scores = [signals.likelihoods[i] for i in finding.ids if i in signals.likelihoods]
        exploited = signals.exploited
        ranked.append(
            RankedFinding(
                finding=finding,
                known_exploited=None
                if exploited is None
                else not exploited.isdisjoint(finding.ids),
                likelihood=max(scores, default=None),
                usage=usage.get(finding.package.name, PackageUsage(Usage.UNCLEAR)),
            )
        )
    return sorted(ranked, key=sort_key)


def sort_key(item: RankedFinding) -> tuple:
    """Turn the questions above into values that sort in the right order."""
    finding = item.finding
    return (
        not finding.malicious,
        not item.known_exploited,
        not is_likely(item),
        USAGE_ORDER[item.usage.usage],
        *risk_key(item.likelihood, finding.severity),
        finding.fixed_in is None,
        -(item.likelihood or 0),
        -(finding.severity or 0),
        finding.package.name,
        finding.id,
    )


def risk_key(likelihood: float | None, severity: float | None) -> tuple[int, int]:
    """Compare likelihood first and then severity, both in bands. Lower sorts first."""
    return (
        -_band(likelihood, LIKELIHOOD_BANDS, unknown=1),
        -_band(severity, SEVERITY_BANDS, unknown=1),
    )


def is_likely(item: RankedFinding) -> bool:
    return item.likelihood is not None and item.likelihood >= LIKELY


def _band(value: float | None, limits: tuple[float, ...], unknown: int) -> int:
    if value is None:
        return unknown
    return sum(value >= limit for limit in limits)


@dataclass
class UsageFinder:
    """Works out how a project uses each of its packages."""

    session: requests.Session
    imports: ProjectImports
    packages: list[Package]

    def find(self, names: set[str]) -> dict[str, PackageUsage]:
        """Answer for the packages with these names."""
        by_name = {package.name: package for package in self.packages}
        # A package can be used through the ones that need it, so those matter too.
        relevant = names | {parent for name in names for parent in ancestors(name, by_name)}
        wanted = [by_name[name] for name in sorted(relevant & set(by_name))]
        with ThreadPoolExecutor(max_workers=8) as pool:
            by_name.update((p.name, p) for p in pool.map(self._with_contents, wanted))
        own = {name: self._direct_usage(by_name[name]) for name in relevant & set(by_name)}
        return {name: self._usage(name, own, by_name) for name in names if name in by_name}

    def _with_contents(self, package: Package) -> Package:
        """Fill in what a package contains, unless that's already known."""
        if package.modules is not None:
            return package
        contents = read_wheel(self.session, package.url)
        if contents is None:
            return package
        return replace(package, modules=contents[0], has_command=contents[1])

    def _direct_usage(self, package: Package) -> PackageUsage:
        # Without the package's file list, its name is a fair guess at the module name.
        modules = package.modules or frozenset({package.name.replace("-", "_")})
        if where := importing_file(modules, self.imports.app):
            return PackageUsage(Usage.IMPORTED, where)
        if package.direct and package.has_command:
            return PackageUsage(Usage.COMMAND)
        if where := importing_file(modules, self.imports.tests):
            return PackageUsage(Usage.TESTS, where)
        if package.modules is None or not self.imports:
            return PackageUsage(Usage.UNCLEAR)
        return PackageUsage(Usage.UNUSED)

    def _usage(
        self, name: str, own: dict[str, PackageUsage], by_name: dict[str, Package]
    ) -> PackageUsage:
        """Combine a package's own usage with that of the packages that need it."""
        candidates = [own[name]]
        for parent in ancestors(name, by_name):
            usage = own[parent].usage
            if usage in (Usage.IMPORTED, Usage.COMMAND):
                candidates.append(PackageUsage(Usage.THROUGH, parent))
            elif usage is Usage.TESTS:
                candidates.append(own[parent])
            elif usage is Usage.UNCLEAR:
                candidates.append(PackageUsage(Usage.UNCLEAR))
        return min(candidates, key=lambda item: USAGE_ORDER[item.usage])


def ancestors(name: str, by_name: dict[str, Package]) -> list[str]:
    """Return every package that needs this one, directly or through others, nearest first."""
    found: list[str] = []
    queue = [name]
    while queue:
        child = queue.pop(0)
        for parent in sorted(by_name):
            if child in by_name[parent].needs and parent not in found and parent != name:
                found.append(parent)
                queue.append(parent)
    return found
