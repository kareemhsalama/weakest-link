import pytest
import requests

from tests.conftest import Reply
from weakestlink.models import Finding, Package
from weakestlink.signals import (
    SignalError,
    fetch_attack_likelihood,
    fetch_known_exploited,
    fetch_signals,
)


class FakeSession:
    def __init__(self, reply):
        self.reply = reply
        self.requests = []

    def get(self, url, params=None, timeout=None):
        self.requests.append(params)
        if isinstance(self.reply, Exception):
            raise self.reply
        return Reply(self.reply(params))


def test_known_exploited_ids_are_read():
    session = FakeSession(lambda params: {"vulnerabilities": [{"cveID": "CVE-1"}]})
    assert fetch_known_exploited(session) == {"CVE-1"}


def test_likelihoods_are_fetched_in_batches():
    session = FakeSession(
        lambda params: {"data": [{"cve": c, "epss": "0.5"} for c in params["cve"].split(",")]}
    )
    cves = [f"CVE-2026-{n:06}" for n in range(150)]
    assert fetch_attack_likelihood(session, cves, "2026-01-01") == dict.fromkeys(cves, 0.5)
    assert len(session.requests) == 2
    assert all(len(params["cve"]) <= 2000 for params in session.requests)
    assert all(params["date"] == "2026-01-01" for params in session.requests)


@pytest.mark.parametrize("reply", [requests.ConnectionError("offline"), lambda params: {}])
def test_unusable_answers_are_errors(reply):
    with pytest.raises(SignalError):
        fetch_known_exploited(FakeSession(reply))
    with pytest.raises(SignalError):
        fetch_attack_likelihood(FakeSession(reply), ["CVE-1"])


def test_unreachable_sources_give_warnings_and_unknowns():
    findings = [Finding(Package("a", "1"), "CVE-1", (), "", None)]
    signals = fetch_signals(FakeSession(requests.ConnectionError("offline")), findings)
    assert signals.exploited is None
    assert signals.likelihoods == {}
    assert len(signals.warnings) == 2
