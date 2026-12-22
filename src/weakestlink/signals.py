"""Look up signs that attackers use, or are likely to use, a vulnerability."""

from dataclasses import dataclass, field

import requests

from weakestlink.http import TIMEOUT
from weakestlink.models import Finding

# CISA's own copy of its Known Exploited Vulnerabilities catalog.
KEV_URL = (
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
)
EPSS_URL = "https://api.first.org/data/v1/epss"
EPSS_BATCH_SIZE = 100  # the API accepts at most 2,000 characters of ids per request


class SignalError(Exception):
    """A source could not be reached or gave an unusable answer."""


@dataclass
class Signals:
    """Both answers, and a warning for each one that is missing."""

    exploited: set[str] | None = None  # None means the list couldn't be fetched
    likelihoods: dict[str, float] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    undecided: set[str] = field(default_factory=set)  # rules for failing that need what is missing


def fetch_signals(session: requests.Session, findings: list[Finding]) -> Signals:
    """Look up every finding. A source that can't be reached never stops the scan."""
    signals = Signals()
    cves = sorted({i for finding in findings for i in finding.ids if i.startswith("CVE-")})
    try:
        signals.exploited = fetch_known_exploited(session)
    except SignalError as error:
        signals.warnings.append(f"could not check for known attacks: {error}")
        signals.undecided.add("known-attacks")
    try:
        signals.likelihoods = fetch_attack_likelihood(session, cves)
    except SignalError as error:
        signals.warnings.append(f"could not check how likely attacks are: {error}")
        signals.undecided.add("likely")
    return signals


def fetch_known_exploited(session: requests.Session) -> set[str]:
    """Return the CVE ids that CISA has confirmed are used in attacks."""
    try:
        response = session.get(KEV_URL, timeout=TIMEOUT)
        response.raise_for_status()
        return {entry["cveID"] for entry in response.json()["vulnerabilities"]}
    except (requests.RequestException, ValueError, KeyError, TypeError) as error:
        raise SignalError(str(error)) from error


def fetch_attack_likelihood(
    session: requests.Session, cves: list[str], date: str | None = None
) -> dict[str, float]:
    """Return each CVE's EPSS score: the estimated chance of attack within 30 days, 0 to 1.

    A date such as 2024-05-01 returns the scores as they were on that day.
    """
    scores = {}
    try:
        for start in range(0, len(cves), EPSS_BATCH_SIZE):
            batch = cves[start : start + EPSS_BATCH_SIZE]
            params = {"cve": ",".join(batch), "limit": EPSS_BATCH_SIZE}
            if date:
                params["date"] = date
            response = session.get(EPSS_URL, params=params, timeout=TIMEOUT)
            response.raise_for_status()
            scores.update({row["cve"]: float(row["epss"]) for row in response.json()["data"]})
    except (requests.RequestException, ValueError, KeyError, TypeError) as error:
        raise SignalError(str(error)) from error
    return scores
