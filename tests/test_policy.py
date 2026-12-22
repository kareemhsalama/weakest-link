from datetime import date

import pytest

from weakestlink.models import Finding, Package, PackageUsage, RankedFinding, Usage
from weakestlink.policy import Policy, PolicyError, parse_rules, read_policy

RISK = '[[accept]]\nid = "CVE-1"\nreason = "Not used."\nuntil = 2027-01-31\n'


def item(exploited=False, usage=Usage.UNUSED, likelihood=0.01, severity=5.0, malicious=False):
    finding = Finding(
        Package("a", "1"), "CVE-1", (), "", None, severity=severity, malicious=malicious
    )
    return RankedFinding(finding, exploited, likelihood, PackageUsage(usage))


def test_accepted_risks_end_after_their_last_day(write):
    policy = read_policy([write({"weakestlink.toml": RISK})])
    finding = Finding(Package("a", "1"), "GHSA-1", ("CVE-1",), "", None)
    assert list(policy.flaws(date(2027, 1, 31))) == ["CVE-1"]
    assert policy.warnings([finding], [], date(2027, 1, 31)) == []
    assert policy.flaws(date(2027, 2, 1)) == {}
    assert "ran out" in policy.warnings([finding], [], date(2027, 2, 1))[0]
    assert "matches nothing" in policy.warnings([], [], date(2027, 2, 1))[0]


@pytest.mark.parametrize(
    ("text", "message"),
    [
        (RISK.replace('id = "CVE-1"\n', ""), "needs either the id"),
        (RISK.replace("Not used.", " "), "needs a reason"),
        (RISK.replace("until = 2027-01-31", 'until = "soon"'), "needs an end date"),
        (RISK.replace("2027-01-31", "9999-01-01"), "more than a year"),
        (RISK.replace("[[accept]]", "[accept]"), "double brackets"),
        ("fail-on = []", "at least one rule"),
        ("ignore = []", "unknown setting: ignore"),
        ('fail-on = "sometimes"', "not a rule"),
        ("fail-on = [", "could not read"),
    ],
)
def test_mistakes_are_explained(write, text, message):
    with pytest.raises(PolicyError, match=message):
        read_policy([write({"weakestlink.toml": text})])


def test_no_file_means_any_finding_fails(tmp_path):
    policy = read_policy([tmp_path])
    assert policy.fails([item()])
    assert not policy.fails([])


@pytest.mark.parametrize(
    ("rule", "matching", "other"),
    [
        ("known-attacks", item(exploited=True), item(exploited=None)),
        ("likely", item(likelihood=0.1), item(likelihood=None)),
        ("used", item(usage=Usage.THROUGH), item(usage=Usage.TESTS)),
        ("high", item(severity=7.0), item(severity=6.9)),
        ("critical", item(severity=9.0), item(severity=None)),
    ],
)
def test_rules(rule, matching, other):
    policy = Policy(fail_on=parse_rules([rule]))
    assert policy.fails([other, matching])
    assert not policy.fails([other])


def test_malware_always_fails():
    assert Policy(fail_on=["known-attacks"]).fails([item(malicious=True)])
