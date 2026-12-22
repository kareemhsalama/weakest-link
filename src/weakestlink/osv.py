"""Look packages up in the OSV vulnerability database (https://osv.dev).

OSV collects many databases, including one of malicious packages. One flaw often has a record in
several of them, so records that share an id are merged into one finding.
"""

import re
import textwrap
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor

import requests
from cvss import CVSS3, CVSS4, CVSSError
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from weakestlink.http import TIMEOUT, new_session
from weakestlink.models import Finding, Package

API = "https://api.osv.dev/v1"
BATCH_SIZE = 500
DESCRIPTION_LENGTH = 600  # characters
MALICIOUS_PREFIX = "MAL-"  # ids from the database of malicious packages


class OSVError(Exception):
    """The vulnerability database could not be reached or gave an unusable answer."""


class VulnerabilityDatabase:
    """Looks packages up, and remembers records so that repeated scans are quick."""

    def __init__(self, session: requests.Session | None = None):
        self._session = session or new_session()
        self._records: dict[str, dict] = {}

    def find(self, packages: list[Package]) -> list[Finding]:
        """Return every known flaw in these packages."""
        ids_by_package = self.find_ids([(package.name, package.version) for package in packages])
        self._load_records({i for ids in ids_by_package for i in ids})
        findings = []
        for package, ids in zip(packages, ids_by_package, strict=True):
            records = [self._records[i] for i in ids if "withdrawn" not in self._records[i]]
            findings += [to_finding(package, group) for group in group_aliases(records)]
        return findings

    def find_malware(self, name: str) -> list[Finding]:
        """Return reports that a package is malicious, whatever its version.

        PyPI deletes malicious packages, so pip only says that they don't exist.
        """
        ids = [i for i in self.find_ids([(name, None)])[0] if i.startswith(MALICIOUS_PREFIX)]
        self._load_records(set(ids))
        records = [self._records[i] for i in ids if "withdrawn" not in self._records[i]]
        package = Package(name, "any version")
        return [to_finding(package, group) for group in group_aliases(records)]

    def find_ids(self, versions: Iterable[tuple[str, str | None]]) -> list[list[str]]:
        """Return the ids of the flaws in each (name, version), in the same order."""
        queries = []
        for name, version in versions:
            query = {"package": {"name": name, "ecosystem": "PyPI"}}
            queries.append({**query, "version": version} if version else query)
        ids: list[list[str]] = [[] for _ in queries]
        pending = list(enumerate(queries))
        try:
            while pending:
                batch, pending = pending[:BATCH_SIZE], pending[BATCH_SIZE:]
                response = self._session.post(
                    f"{API}/querybatch",
                    json={"queries": [query for _, query in batch]},
                    timeout=TIMEOUT,
                )
                response.raise_for_status()
                for (index, query), result in zip(batch, response.json()["results"], strict=True):
                    ids[index] += [vuln["id"] for vuln in result.get("vulns", [])]
                    if token := result.get("next_page_token"):
                        pending.append((index, {**query, "page_token": token}))
        except (requests.RequestException, ValueError, KeyError) as error:
            raise OSVError(str(error)) from error
        return ids

    def _load_records(self, ids: set[str]) -> None:
        """Fetch full records, because the lookup above returns only ids."""

        def fetch(vuln_id: str) -> dict:
            response = self._session.get(f"{API}/vulns/{vuln_id}", timeout=TIMEOUT)
            response.raise_for_status()
            return response.json()

        missing = sorted(ids - set(self._records))
        try:
            with ThreadPoolExecutor(max_workers=8) as pool:
                self._records.update(zip(missing, pool.map(fetch, missing), strict=True))
        except (requests.RequestException, ValueError) as error:
            raise OSVError(str(error)) from error


def group_aliases(records: list[dict]) -> list[list[dict]]:
    """Put records of the same flaw together."""
    groups: list[tuple[set[str], list[dict]]] = []
    for record in records:
        names = {record["id"], *record.get("aliases", [])}
        members = [record]
        separate = []
        for group in groups:
            if group[0] & names:
                # This record may connect groups that looked unrelated until now.
                names |= group[0]
                members = group[1] + members
            else:
                separate.append(group)
        groups = [*separate, (names, members)]
    return [members for _, members in groups]


def to_finding(package: Package, group: list[dict]) -> Finding:
    """Combine the records of one flaw."""
    names = {name for record in group for name in (record["id"], *record.get("aliases", []))}
    # A CVE number is the id people are most likely to recognise.
    ordered = sorted(names, key=lambda name: (not name.startswith("CVE-"), name))
    # GitHub's records tend to be the most complete, so they come first.
    records = sorted(group, key=lambda r: (not r["id"].startswith("GHSA-"), r["id"]))
    texts = [r["summary"] for r in records if r.get("summary", "").strip()]
    texts += [r["details"] for r in records if r.get("details", "").strip()]
    severity, vector = _severity(records)
    # When databases disagree, the highest version satisfies all of them.
    fixes = [fix for record in records if (fix := _fixed_version(record, package))]
    weaknesses = [
        weakness
        for record in records
        for weakness in (record.get("database_specific") or {}).get("cwe_ids") or []
    ]
    return Finding(
        package=package,
        id=ordered[0],
        aliases=tuple(ordered[1:]),
        description=_opening(next((r["details"] for r in records if r.get("details")), "")),
        summary=texts[0].strip().splitlines()[0] if texts else "No description available",
        fixed_in=str(max(fixes)) if fixes else None,
        severity=severity,
        vector=vector,
        link=f"https://osv.dev/vulnerability/{records[0]['id']}",
        weaknesses=tuple(dict.fromkeys(weaknesses)),
        malicious=any(name.startswith(MALICIOUS_PREFIX) for name in names),
    )


def _opening(details: str) -> str:
    """Return the first real paragraph of a long description, without its Markdown."""
    for paragraph in re.split(r"\n\s*\n", details):
        lines = [line for line in paragraph.splitlines() if not line.lstrip().startswith("#")]
        text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", " ".join(lines))  # keep only a link's words
        text = " ".join(re.sub(r"[`*]", "", text).split())
        if text:
            return textwrap.shorten(text, DESCRIPTION_LENGTH, placeholder=" ...")
    return ""


def _severity(records: list[dict]) -> tuple[float, str] | tuple[None, None]:
    """Return the CVSS base score and its vector, preferring version 3 because most records have it.

    Versions 3 and 4 score the same flaw differently, so mixing them would skew comparisons.
    """
    ratings = [rating for record in records for rating in record.get("severity") or []]
    for kind, parser in (("CVSS_V3", CVSS3), ("CVSS_V4", CVSS4)):
        scores = []
        for rating in ratings:
            if rating.get("type") == kind:
                try:
                    scores.append((float(parser(rating["score"]).base_score), rating["score"]))
                except (CVSSError, KeyError):
                    continue
        if scores:
            return max(scores)
    return None, None


def _fixed_version(record: dict, package: Package) -> Version | None:
    """Return the first fixed version on the release line that the package is on."""
    try:
        current = Version(package.version)
    except InvalidVersion:
        return None

    fixes = []
    for affected in record.get("affected", []):
        target = affected.get("package", {})
        if target.get("ecosystem") != "PyPI":
            continue
        if canonicalize_name(target.get("name", "")) != package.name:
            continue
        for version_range in affected.get("ranges", []):
            if version_range.get("type") == "ECOSYSTEM":
                fixes += _fixes_after(version_range.get("events", []), current)
    return min(fixes, default=None)


def _fixes_after(events: list[dict], current: Version) -> list[Version]:
    """Walk through "introduced" and "fixed" versions to find the fix that comes next."""
    parsed = []
    for event in events:
        for kind in ("introduced", "fixed"):
            if kind in event:
                try:
                    parsed.append((Version(event[kind]), kind))
                except InvalidVersion:
                    continue
    parsed.sort()

    affected = False
    for version, kind in parsed:
        if version <= current:
            affected = kind == "introduced"
        elif affected and kind == "fixed":
            return [version]
        else:
            break
    return []
