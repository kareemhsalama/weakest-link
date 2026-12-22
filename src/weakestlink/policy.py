"""Read a project's own rules from weakestlink.toml.

fail-on = ["known-attacks", "high"]   # what makes the scan fail

[[accept]]                            # a flaw the project has decided to live with, for now
id = "CVE-2024-35195"
reason = "We never turn certificate checks off."
until = 2027-03-31

[[accept]]                            # a package that can't be checked, such as a source package
package = "docopt"
reason = "Old, but only used by our release script."
until = 2027-03-31
"""

import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from pathlib import Path

from packaging.utils import canonicalize_name

from weakestlink.models import Finding, Problem, RankedFinding, Usage
from weakestlink.rank import SEVERITY_BANDS, is_likely

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

FILE_NAME = "weakestlink.toml"
LONGEST = timedelta(days=366)  # an end date far in the future is no end date

# Each rule answers one question: should this finding make the scan fail?
RULES: dict[str, Callable[[RankedFinding], bool]] = {
    "any": lambda item: True,
    "known-attacks": lambda item: bool(item.known_exploited),
    "likely": is_likely,
    "used": lambda item: item.usage.usage in (Usage.IMPORTED, Usage.COMMAND, Usage.THROUGH),
    "high": lambda item: (item.finding.severity or 0) >= SEVERITY_BANDS[1],
    "critical": lambda item: (item.finding.severity or 0) >= SEVERITY_BANDS[2],
}


class PolicyError(Exception):
    """The rules file has a mistake in it."""


@dataclass(frozen=True)
class AcceptedRisk:
    """A flaw, or a package that can't be checked, that someone chose to live with for a while."""

    subject: str  # the flaw's id or the package's name
    reason: str
    until: date
    is_package: bool = False


@dataclass
class Policy:
    """What the project accepts, and what makes a scan fail."""

    accepted: list[AcceptedRisk] = field(default_factory=list)
    fail_on: list[str] = field(default_factory=lambda: ["any"])

    def flaws(self, today: date) -> dict[str, AcceptedRisk]:
        """Return the accepted flaws by id. The end date itself still counts."""
        return {
            risk.subject: risk
            for risk in self.accepted
            if not risk.is_package and risk.until >= today
        }

    def unchecked_packages(self, today: date) -> dict[str, AcceptedRisk]:
        """Return the packages, by name, that are accepted even if they can't be checked."""
        return {
            risk.subject: risk for risk in self.accepted if risk.is_package and risk.until >= today
        }

    def warnings(self, findings: list[Finding], problems: list[Problem], today: date) -> list[str]:
        """Point out entries that have run out, and those that match nothing."""
        present = {i for finding in findings for i in finding.ids}
        present |= {problem.package for problem in problems}
        warnings = []
        for risk in self.accepted:
            if risk.subject not in present:
                warnings.append(
                    f"the accepted risk {risk.subject} matches nothing that was found. Check the "
                    f"spelling, or remove it from {FILE_NAME} if it is solved"
                )
            elif risk.until < today:
                warnings.append(
                    f"the accepted risk {risk.subject} ran out on {risk.until}, so it counts again"
                )
        return warnings

    def fails(self, ranked: list[RankedFinding]) -> bool:
        """Say whether these findings should fail the scan. A malicious package always does."""
        return any(
            item.finding.malicious or any(RULES[rule](item) for rule in self.fail_on)
            for item in ranked
        )


def read_policy(folders: list[Path]) -> Policy:
    """Read the rules from the first of these folders that has any."""
    for folder in folders:
        path = folder / FILE_NAME
        if path.is_file():
            try:
                return parse_policy(tomllib.loads(path.read_text(encoding="utf-8")))
            except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
                raise PolicyError(f"could not read {FILE_NAME}: {error}") from error
    return Policy()


def parse_policy(data: dict) -> Policy:
    if unknown := sorted(set(data) - {"accept", "fail-on"}):
        raise PolicyError(f"{FILE_NAME} has an unknown setting: {', '.join(unknown)}")
    policy = Policy()
    if "fail-on" in data:
        rules = data["fail-on"]
        rules = [rules] if isinstance(rules, str) else rules
        if not isinstance(rules, list) or not rules:
            raise PolicyError(f'fail-on in {FILE_NAME} needs at least one rule, such as ["high"]')
        policy.fail_on = parse_rules(rules)
    entries = data.get("accept", [])
    if not isinstance(entries, list) or not all(isinstance(entry, dict) for entry in entries):
        raise PolicyError(
            f"write each accepted risk in {FILE_NAME} under [[accept]], in double brackets"
        )
    policy.accepted = [_parse_risk(entry) for entry in entries]
    return policy


def parse_rules(names: list[str]) -> list[str]:
    """Check the names of the rules for failing."""
    for name in names:
        if name not in RULES:
            raise PolicyError(f'"{name}" is not a rule for failing. Choose from {", ".join(RULES)}')
    return list(names)


def _parse_risk(entry: dict) -> AcceptedRisk:
    kinds = [kind for kind in ("id", "package") if str(entry.get(kind, "")).strip()]
    if len(kinds) != 1:
        raise PolicyError(
            f"each accepted risk in {FILE_NAME} needs either the id of a flaw or the name of a "
            "package that can't be checked"
        )
    is_package = kinds == ["package"]
    name = str(entry[kinds[0]]).strip()
    # Without a reason and an end date, an accepted risk soon becomes a forgotten one.
    if not str(entry.get("reason", "")).strip():
        raise PolicyError(f"{name} in {FILE_NAME} needs a reason")
    until = entry.get("until")
    if isinstance(until, datetime):
        until = until.date()
    if not isinstance(until, date):
        raise PolicyError(f"{name} in {FILE_NAME} needs an end date, such as until = 2027-03-31")
    if until > date.today() + LONGEST:
        raise PolicyError(
            f"{name} in {FILE_NAME} is accepted for more than a year. Pick a closer date"
        )
    subject = canonicalize_name(name) if is_package else _tidy_id(name)
    return AcceptedRisk(subject, str(entry["reason"]), until, is_package)


def _tidy_id(flaw_id: str) -> str:
    """Write an id the way databases do: CVE-2024-35195, but GHSA-9wx4-h78v-vm56."""
    prefix, dash, rest = flaw_id.partition("-")
    prefix = prefix.upper()
    return prefix + dash + (rest.lower() if prefix == "GHSA" else rest.upper())
