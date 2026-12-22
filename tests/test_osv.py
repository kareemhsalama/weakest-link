import pytest
import requests

from tests.conftest import Reply
from weakestlink.models import Package
from weakestlink.osv import OSVError, VulnerabilityDatabase, group_aliases, to_finding

JINJA = Package("jinja2", "2.10")


def record(vuln_id, *events, aliases=(), name="Jinja2", **extra):
    ranges = [{"type": "ECOSYSTEM", "events": list(events)}]
    affected = [{"package": {"name": name, "ecosystem": "PyPI"}, "ranges": ranges}]
    return {"id": vuln_id, "aliases": list(aliases), "affected": affected, **extra}


def test_records_of_the_same_flaw_become_one_finding():
    fixed = ({"introduced": "0"}, {"fixed": "2.10.1"})
    pysec = record("PYSEC-1", *fixed, aliases=["CVE-1"], details="Long text")
    ghsa = record(
        "GHSA-1",
        *fixed,
        aliases=["CVE-1"],
        summary="Sandbox escape",
        database_specific={"cwe_ids": ["CWE-94"]},
    )
    groups = group_aliases([pysec, ghsa])
    assert len(groups) == 1
    finding = to_finding(JINJA, groups[0])
    assert finding.id == "CVE-1"
    assert finding.aliases == ("GHSA-1", "PYSEC-1")
    assert finding.summary == "Sandbox escape"
    assert finding.fixed_in == "2.10.1"
    assert finding.weaknesses == ("CWE-94",)
    assert finding.link == "https://osv.dev/vulnerability/GHSA-1"
    assert not finding.malicious


def test_a_later_record_can_join_two_groups():
    records = [
        record("PYSEC-1", aliases=["CVE-1"]),
        record("GHSA-1"),
        record("OTHER-1", aliases=["CVE-1", "GHSA-1"]),
    ]
    assert len(group_aliases(records)) == 1


@pytest.mark.parametrize(
    ("events", "expected"),
    [
        (
            [{"introduced": "0"}, {"fixed": "2.9"}, {"introduced": "2.10"}, {"fixed": "2.11.3"}],
            "2.11.3",
        ),
        ([{"introduced": "0"}, {"last_affected": "3.0"}], None),
        (
            [{"introduced": "0"}, {"fixed": "2.10.1"}, {"introduced": "3.0"}, {"fixed": "3.1"}],
            "2.10.1",
        ),
    ],
)
def test_fix_is_taken_from_the_range_the_package_is_in(events, expected):
    assert to_finding(JINJA, [record("GHSA-1", *events)]).fixed_in == expected


def test_fix_for_another_package_is_ignored():
    other = record("GHSA-1", {"introduced": "0"}, {"fixed": "9.9"}, name="other")
    assert to_finding(JINJA, [other]).fixed_in is None


V3_HIGH = {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}  # 7.5
V4_CRITICAL = {
    "type": "CVSS_V4",
    "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",  # 9.3
}


@pytest.mark.parametrize(
    ("severity", "expected"),
    [
        ([V4_CRITICAL, V3_HIGH], 7.5),
        ([V4_CRITICAL], 9.3),
        ([{"type": "CVSS_V3", "score": "nonsense"}], None),
        ([], None),
    ],
)
def test_severity_prefers_cvss_version_3(severity, expected):
    finding = to_finding(JINJA, [record("GHSA-1", severity=severity)])
    assert finding.severity == expected
    assert (finding.vector is None) == (expected is None)


def test_withdrawn_records_are_skipped(world):
    world.add_flaw("GHSA-1", "jinja2", withdrawn="2024-01-01T00:00:00Z")
    assert VulnerabilityDatabase(world).find([JINJA]) == []


def test_malware_is_found_whatever_the_version(world):
    world.add_flaw("MAL-1", "trap", introduced="5.0")
    world.add_flaw("CVE-1", "trap")
    findings = VulnerabilityDatabase(world).find_malware("trap")
    assert [(f.id, f.malicious) for f in findings] == [("MAL-1", True)]


class Pages:
    """Answers batch lookups from prepared pages."""

    def __init__(self, *pages):
        self.pages = list(pages)
        self.queries = []

    def post(self, url, json, timeout):
        self.queries.append(json["queries"])
        return Reply({"results": self.pages.pop(0)})


def test_further_pages_are_added_to_the_right_package():
    pages = Pages(
        [{"vulns": [{"id": "A-1"}]}, {"vulns": [{"id": "B-1"}], "next_page_token": "next"}],
        [{"vulns": [{"id": "B-2"}]}],
    )
    ids = VulnerabilityDatabase(pages).find_ids([("a", "1"), ("b", "1")])
    assert ids == [["A-1"], ["B-1", "B-2"]]
    assert pages.queries[1][0]["page_token"] == "next"
    assert pages.queries[1][0]["package"]["name"] == "b"


def test_network_failure_is_reported():
    class Offline:
        def post(self, *args, **kwargs):
            raise requests.ConnectionError("offline")

    with pytest.raises(OSVError, match="offline"):
        VulnerabilityDatabase(Offline()).find([JINJA])
