"""Read a project's own rules from weakestlink.toml.

fail-on = ["known-attacks", "high"]   # what makes the scan fail

[[accept]]                            # a flaw the project has decided to live with, for now
id = "CVE-2024-35195"
reason = "We never turn certificate checks off."
until = 2027-03-31
"""

import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path

from weakestlink.models import Finding, RankedFinding, Usage
from weakestlink.rank import SEVERITY_BANDS, is_likely

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

FILE_NAME = "weakestlink.toml"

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
    """A flaw that someone chose to live with until a date."""

    id: str
    reason: str
    until: date


@dataclass
class Policy:
    """What the project accepts, and what makes a scan fail."""

    accepted: list[AcceptedRisk] = field(default_factory=list)
    fail_on: list[str] = field(default_factory=lambda: ["any"])

    def active(self, today: date) -> dict[str, AcceptedRisk]:
        """Return the accepted risks that haven't expired. The end date itself still counts."""
        return {risk.id: risk for risk in self.accepted if risk.until >= today}

    def expired(self, findings: list[Finding], today: date) -> list[AcceptedRisk]:
        """Return the risks that have run out and still apply to the project."""
        present = {i for finding in findings for i in finding.ids}
        return [risk for risk in self.accepted if risk.until < today and risk.id in present]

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
        policy.fail_on = parse_rules([rules] if isinstance(rules, str) else rules)
    for entry in data.get("accept", []):
        policy.accepted.append(_parse_risk(entry))
    return policy


def parse_rules(names: list[str]) -> list[str]:
    """Check the names of the rules for failing."""
    for name in names:
        if name not in RULES:
            raise PolicyError(f'"{name}" is not a rule for failing. Choose from {", ".join(RULES)}')
    return list(names)


def _parse_risk(entry: dict) -> AcceptedRisk:
    name = entry.get("id")
    if not name:
        raise PolicyError(f"an accepted risk in {FILE_NAME} has no id")
    # Without a reason and an end date, an accepted risk soon becomes a forgotten one.
    if not str(entry.get("reason", "")).strip():
        raise PolicyError(f"{name} in {FILE_NAME} needs a reason")
    until = entry.get("until")
    if isinstance(until, datetime):
        until = until.date()
    if not isinstance(until, date):
        raise PolicyError(f"{name} in {FILE_NAME} needs an end date, such as until = 2027-03-31")
    return AcceptedRisk(name, entry["reason"], until)
