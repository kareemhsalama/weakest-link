import itertools

import pytest

from weakestlink.imports import ProjectImports
from weakestlink.models import Finding, Package, PackageUsage, RankedFinding, Usage
from weakestlink.rank import UsageFinder, ancestors, rank, sort_key
from weakestlink.signals import Signals


def ranked(
    exploited=False,
    usage=Usage.UNUSED,
    likelihood=0.001,
    severity=5.0,
    fixed="2.0",
    id="CVE-1",
    malicious=False,
):
    finding = Finding(
        Package("a", "1.0"), id, (), "", fixed_in=fixed, severity=severity, malicious=malicious
    )
    return RankedFinding(finding, exploited, likelihood, PackageUsage(usage))


@pytest.mark.parametrize(
    ("worse", "better"),
    [
        # Each question outweighs everything after it.
        (ranked(malicious=True), ranked(exploited=True, severity=9.8)),
        (
            ranked(exploited=True, severity=2.0),
            ranked(usage=Usage.IMPORTED, likelihood=0.9, severity=9.8),
        ),
        (ranked(likelihood=0.10), ranked(usage=Usage.IMPORTED, likelihood=0.09, severity=9.8)),
        (ranked(usage=Usage.IMPORTED), ranked(likelihood=0.09, severity=9.8)),
        (ranked(likelihood=0.05, severity=2.0), ranked(likelihood=0.005, severity=9.8)),
        (ranked(severity=9.8, fixed=None), ranked(severity=5.0)),
        # Within a band, a small difference in likelihood doesn't outweigh severity.
        (ranked(likelihood=0.02, severity=9.8), ranked(likelihood=0.03, severity=5.0)),
        (ranked(severity=5.0), ranked(severity=6.0, fixed=None)),
        (ranked(likelihood=0.003), ranked(likelihood=0.002, severity=6.0)),
        # From the most exposed use of a package to the least.
        (ranked(usage=Usage.COMMAND), ranked(usage=Usage.THROUGH)),
        (ranked(usage=Usage.THROUGH), ranked(usage=Usage.UNCLEAR)),
        (ranked(usage=Usage.UNCLEAR), ranked(usage=Usage.TESTS)),
        (ranked(usage=Usage.TESTS), ranked(usage=Usage.UNUSED)),
        # Unknown sits between the known answers.
        (ranked(likelihood=0.05, severity=9.8), ranked(likelihood=None)),
        (ranked(likelihood=None), ranked(likelihood=0.001)),
        (ranked(severity=7.0), ranked(severity=None)),
        (ranked(severity=None), ranked(severity=3.0)),
    ],
)
def test_order(worse, better):
    assert sort_key(worse) < sort_key(better)


def test_ranking_does_not_depend_on_input_order():
    items = [ranked(id=f"CVE-{n}", severity=s) for n, s in enumerate([5.0, None, 9.8])]
    orders = {tuple(sorted(p, key=sort_key)) for p in itertools.permutations(items)}
    assert len(orders) == 1


def test_signals_are_matched_through_every_id():
    package = Package("a", "1.0")
    findings = [Finding(package, "CVE-1", ("CVE-2", "GHSA-1"), "", None)]
    signals = Signals({"CVE-2"}, {"CVE-1": 0.2, "CVE-2": 0.4})
    result = rank(findings, signals, {"a": PackageUsage(Usage.IMPORTED, "app.py")})[0]
    assert (result.known_exploited, result.likelihood) == (True, 0.4)
    assert result.usage.where == "app.py"
    assert rank(findings, Signals(), {})[0].known_exploited is None


def package(name, needs=(), direct=True, modules=None, has_command=False):
    modules = frozenset({name}) if modules is None else modules or None
    return Package(name, "1", direct, frozenset(needs), modules=modules, has_command=has_command)


def usage_of(name, packages, **imports):
    return UsageFinder(None, ProjectImports(**imports), packages).find({name})[name]


REQUESTS = package("requests", needs=["urllib3"])
URLLIB3 = package("urllib3", direct=False)


@pytest.mark.parametrize(
    ("name", "packages", "imports", "expected"),
    [
        ("requests", [REQUESTS], {"app": {"requests": "a.py"}}, (Usage.IMPORTED, "a.py")),
        (
            "urllib3",
            [REQUESTS, URLLIB3],
            {"app": {"requests": "a.py"}},
            (Usage.THROUGH, "requests"),
        ),
        (
            "urllib3",
            [REQUESTS, URLLIB3],
            {"app": {"os": "a.py"}, "tests": {"requests": "tests/t.py"}},
            (Usage.TESTS, "tests/t.py"),
        ),
        ("urllib3", [REQUESTS, URLLIB3], {"app": {"os": "a.py"}}, (Usage.UNUSED, "")),
        ("requests", [REQUESTS], {}, (Usage.UNCLEAR, "")),  # there is no code to look at
        (
            "gunicorn",
            [package("gunicorn", has_command=True)],
            {"app": {"os": "a.py"}},
            (Usage.COMMAND, ""),
        ),
        # An indirect package with a command wasn't chosen for that command.
        (
            "idna",
            [package("idna", direct=False, has_command=True)],
            {"app": {"os": "a.py"}},
            (Usage.UNUSED, ""),
        ),
        (
            "scikit-learn",
            [package("scikit-learn", modules=frozenset({"sklearn"}))],
            {"app": {"sklearn.svm": "a.py"}},
            (Usage.IMPORTED, "a.py"),
        ),
        # Without a file list, the name is a guess, so a miss proves nothing.
        ("a-b", [package("a-b", modules=())], {"app": {"a_b": "a.py"}}, (Usage.IMPORTED, "a.py")),
        ("a-b", [package("a-b", modules=())], {"app": {"os": "a.py"}}, (Usage.UNCLEAR, "")),
    ],
)
def test_usage(name, packages, imports, expected):
    assert usage_of(name, packages, **imports) == PackageUsage(*expected)


def test_ancestors_are_nearest_first_and_survive_loops():
    packages = {
        "a": package("a", needs=["b"]),
        "b": package("b", needs=["c"]),
        "c": package("c", needs=["a"]),
    }
    assert ancestors("c", packages) == ["b", "a"]
