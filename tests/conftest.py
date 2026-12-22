"""A small pretend internet, so that whole scans can be tested quickly and offline.

World holds a few packages, their flaws, and what each web service would answer. It also stands
in for pip, with a simple search for versions that fit together.
"""

import json
from dataclasses import dataclass, field
from pathlib import Path

import pytest
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version

from weakestlink import http, resolve
from weakestlink import scan as scan_module
from weakestlink.models import Package
from weakestlink.resolve import ResolveError, Resolver

HIGH = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"  # 7.5


class Reply:
    def __init__(self, body=None, status_code=200, content=b"", headers=None):
        self.body = body
        self.status_code = status_code
        self.content = content
        self.headers = headers or {}

    def json(self):
        return self.body

    def raise_for_status(self):
        if self.status_code >= 400:
            raise http.requests.HTTPError(str(self.status_code))

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass


@dataclass
class World:
    """packages maps a name to its versions, and each version to what it needs."""

    packages: dict[str, dict[str, list[str]]] = field(default_factory=dict)
    flaws: dict[str, dict] = field(default_factory=dict)
    exploited: list[str] = field(default_factory=list)
    likelihoods: dict[str, float] = field(default_factory=dict)
    uploaded: str = "2015-01-01T00:00:00Z"
    pip_runs: int = 0
    down: tuple[str, ...] = ()  # parts of addresses that don't answer

    def add_flaw(self, flaw_id, name, fixed=None, introduced="0", **extra):
        events = [{"introduced": introduced}, *([{"fixed": fixed}] if fixed else [])]
        self.flaws[flaw_id] = {
            "id": flaw_id,
            "summary": f"Flaw in {name}",
            "severity": [{"type": "CVSS_V3", "score": HIGH}],
            "affected": [
                {
                    "package": {"name": name, "ecosystem": "PyPI"},
                    "ranges": [{"type": "ECOSYSTEM", "events": events}],
                }
            ],
            **extra,
        }

    # What the web services answer

    def post(self, url, json, timeout):
        return Reply({"results": [self._affected(query) for query in json["queries"]]})

    def _affected(self, query):
        found = []
        for flaw in self.flaws.values():
            affected = flaw["affected"][0]
            if affected["package"]["name"] != query["package"]["name"]:
                continue
            introduced, *fixed = [
                Version(next(iter(event.values()))) for event in affected["ranges"][0]["events"]
            ]
            version = query.get("version")
            if version is None or (
                Version(version) >= introduced and not (fixed and Version(version) >= fixed[0])
            ):
                found.append({"id": flaw["id"]})
        return {"vulns": found} if found else {}

    def get(self, url, params=None, timeout=None, **kwargs):
        if any(part in url for part in self.down):
            raise http.requests.ConnectionError("no answer")
        last = url.rstrip("/").rsplit("/", 1)[-1]
        if "api.osv.dev" in url:
            return Reply(self.flaws[last])
        if "kev-data" in url:
            return Reply({"vulnerabilities": [{"cveID": cve} for cve in self.exploited]})
        if "first.org" in url:
            asked = params["cve"].split(",")
            rows = [{"cve": c, "epss": v} for c, v in self.likelihoods.items() if c in asked]
            return Reply({"data": rows})
        name = url.split("/")[-2]
        if name not in self.packages:
            return Reply(status_code=404)
        return Reply(
            {
                "releases": {
                    version: [
                        {
                            "packagetype": "bdist_wheel",
                            "filename": f"{name.replace('-', '_')}-{version}-py3-none-any.whl",
                            "upload_time_iso_8601": self.uploaded,
                        }
                    ]
                    for version in self.packages[name]
                }
            }
        )

    def head(self, url, **kwargs):
        return Reply(status_code=404)  # package contents aren't available, so names are used

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    # What pip answers

    def run_pip(self, lines, constraints=()):
        self.pip_runs += 1
        limits = [Requirement(text) for text in constraints]
        chosen = self._choose([line.requirement for line in lines], {}, limits)
        if chosen is None:
            raise ResolveError("ERROR: Cannot install these: conflicting dependencies")
        direct = {line.name for line in lines}
        return [
            Package(
                name,
                version,
                direct=name in direct,
                needs=frozenset(Requirement(need).name for need in self.packages[name][version]),
            )
            for name, version in sorted(chosen.items())
        ]

    def _choose(self, wanted, chosen, limits):
        """Pick the newest versions that satisfy everything, going back when stuck."""
        if not wanted:
            return chosen
        first, *rest = wanted
        name = canonicalize_name(first.name)
        if name in chosen:
            fits = first.specifier.contains(chosen[name])
            return self._choose(rest, chosen, limits) if fits else None
        rules = [first, *(limit for limit in limits if limit.name == name)]
        fitting = [
            version
            for version in sorted(self.packages.get(name, {}), key=Version, reverse=True)
            if all(rule.specifier.contains(version) for rule in rules)
        ]
        if not fitting:
            raise ResolveError(
                f"ERROR: Could not find a version that satisfies the requirement {first} "
                "(from versions: none)"
            )
        for version in fitting:
            needs = [Requirement(need) for need in self.packages[name][version]]
            result = self._choose([*rest, *needs], {**chosen, name: version}, limits)
            if result is not None:
                return result
        return None


@pytest.fixture
def world(monkeypatch):
    """Replace the internet and pip with an empty World, for the test to fill."""
    fake = World()
    monkeypatch.setattr(scan_module, "new_session", lambda: fake)
    monkeypatch.setattr(resolve, "new_session", lambda: fake)
    monkeypatch.setattr(
        Resolver, "run_pip", lambda self, lines, constraints=(): fake.run_pip(lines, constraints)
    )
    return fake


@pytest.fixture
def example(world):
    """The situation in examples/vulnerable, made smaller."""
    world.packages = {
        "jinja2": {"2.10": [], "3.1.6": []},
        "requests": {
            "2.19.1": ["urllib3<1.24"],
            "2.33.0": ["urllib3<3"],
            "2.34.0": ["urllib3<3"],
        },
        "urllib3": {"1.23": [], "2.8.0": []},
    }
    world.add_flaw("CVE-1", "jinja2", fixed="2.10.1")
    world.add_flaw("CVE-2", "requests", fixed="2.33.0")
    world.add_flaw("CVE-3", "urllib3", fixed="1.24")
    world.add_flaw("CVE-4", "urllib3", fixed="2.8.0")
    return world


@pytest.fixture
def write(tmp_path):
    """Write files into the test's own folder and return the folder."""

    def write_files(files: dict[str, str]) -> Path:
        for name, text in files.items():
            path = tmp_path / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        return tmp_path

    return write_files


@pytest.fixture
def pip_output(monkeypatch):
    """Make pip return prepared results, and record the commands and files it was given."""
    calls = []

    def prepare(*results):
        queue = list(results)

        def run(command, **kwargs):
            file = next(a for a in command if a.startswith("--requirement=")).split("=", 1)[1]
            calls.append((command, Path(file).read_text()))
            result = queue.pop(0)
            if isinstance(result, str):
                return resolve.subprocess.CompletedProcess(command, 1, "", result)
            return resolve.subprocess.CompletedProcess(
                command, 0, json.dumps({"install": result}), ""
            )

        monkeypatch.setattr(resolve.subprocess, "run", run)
        return calls

    return prepare
