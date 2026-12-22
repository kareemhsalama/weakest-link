"""Tests of the wording in the report."""

import pytest

from weakestlink.models import Finding, Package, PackageUsage, RankedFinding, Usage
from weakestlink.words import join, printable, reasons, what_could_happen


def item(severity=None, vector=None, exploited=False, likelihood=0.036, malicious=False):
    finding = Finding(
        Package("a", "1"),
        "CVE-1",
        (),
        "",
        None,
        severity=severity,
        vector=vector,
        malicious=malicious,
    )
    return RankedFinding(finding, exploited, likelihood, PackageUsage(Usage.IMPORTED, "app.py"))


HIGH = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
NETWORK = (
    "Critical. An attacker could read private data, change data or crash the program over a "
    "network, using an account. They would also need a user's help."
)
LOCAL = (
    "Low. An attacker could change some data or slow the program down if they have access to the "
    "computer. They would also need a user's help and the right conditions."
)


@pytest.mark.parametrize(
    ("severity", "vector", "expected"),
    [
        (9.8, "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:H/I:H/A:H", NETWORK),
        (2.0, "CVSS:3.0/AV:L/AC:H/PR:L/UI:R/S:U/C:N/I:L/A:L", LOCAL),
        (
            8.6,
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:H/SI:N/SA:N",
            "High. An attacker could read private data over a network, without logging in.",
        ),
        (None, None, "Nobody has rated its severity yet."),
    ],
)
def test_severity_is_explained_in_words(severity, vector, expected):
    assert what_could_happen(item(severity, vector)) == expected


def test_attacks_and_malware_are_mentioned_first():
    text = what_could_happen(item(7.5, HIGH, exploited=True))
    assert text.startswith("Attackers are already using this. High.")
    assert what_could_happen(item(malicious=True)).startswith("The package itself is an attack.")


def test_reasons():
    assert reasons(item(7.5, HIGH)) == [
        "no known attacks",
        "3.60% chance of attack within 30 days",
        "your code imports it in app.py",
        "high severity",
    ]
    unknown = reasons(item(exploited=None, likelihood=None))
    assert "known attacks not checked" in unknown
    assert "chance of attack unknown" in unknown
    assert "severity unknown" in unknown


def test_small_helpers():
    assert join(["a", "b", "c"], "or") == "a, b or c"
    assert join([]) == ""
    assert printable("a\x1b[2Jb\n") == "a[2Jb"
