"""Ask PyPI, Python's public package index, about a package."""

import platform
from dataclasses import dataclass
from datetime import datetime

import requests
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.tags import Tag, compatible_tags, cpython_tags, sys_tags
from packaging.utils import InvalidWheelFilename, parse_wheel_filename
from packaging.version import InvalidVersion, Version

from weakestlink.http import TIMEOUT

PYPI_URL = "https://pypi.org/pypi"


@dataclass(frozen=True)
class Listing:
    """What PyPI says about one package."""

    versions: frozenset[Version]  # every version, usable here or not
    prebuilt: frozenset[Version]  # those with a ready-made download for some computer
    installable: tuple[Version, ...]  # finished releases that work here, oldest first
    first_upload: datetime | None
    other_python: dict[Version, str]  # finished releases that need another Python, and which


def fetch_listing(session: requests.Session, name: str, python: str | None) -> Listing | None:
    """Return a package's listing, or None if PyPI has no package with that name."""
    response = session.get(f"{PYPI_URL}/{name}/json", timeout=TIMEOUT)
    if response.status_code == 404:
        return None
    response.raise_for_status()
    return parse_listing(response.json()["releases"], python)


def parse_listing(releases: dict[str, list[dict]], python: str | None) -> Listing:
    tags = usable_tags(python)
    python_version = python or platform.python_version()
    versions, prebuilt, installable, uploads, other_python = set(), set(), [], [], {}
    for text, files in releases.items():
        try:
            version = Version(text)
        except InvalidVersion:
            continue
        versions.add(version)
        uploads += [file["upload_time_iso_8601"] for file in files]
        if any(file["packagetype"] == "bdist_wheel" for file in files):
            prebuilt.add(version)
        usable = any(_is_usable(file, tags, python_version) for file in files)
        if usable and not version.is_prerelease:
            installable.append(version)
        elif not version.is_prerelease:
            needed = {
                file["requires_python"] for file in files if _needs_other(file, python_version)
            }
            if needed:
                other_python[version] = min(needed)
    first = datetime.fromisoformat(min(uploads).replace("Z", "+00:00")) if uploads else None
    return Listing(
        frozenset(versions), frozenset(prebuilt), tuple(sorted(installable)), first, other_python
    )


def usable_tags(python: str | None) -> frozenset[Tag]:
    """Return the labels of prebuilt downloads that work on this computer."""
    if python is None:
        return frozenset(sys_tags())
    version = tuple(int(part) for part in python.split(".")[:2])
    return frozenset([*cpython_tags(version), *compatible_tags(version)])


def _needs_other(file: dict, python_version: str) -> bool:
    """Say whether a ready-made download rules out this Python version."""
    try:
        allowed = SpecifierSet(file.get("requires_python") or "")
    except InvalidSpecifier:
        return False
    is_wheel = file["packagetype"] == "bdist_wheel" and not file.get("yanked")
    return is_wheel and not allowed.contains(python_version)


def _is_usable(file: dict, tags: frozenset[Tag], python_version: str) -> bool:
    if file["packagetype"] != "bdist_wheel" or file.get("yanked"):
        return False
    try:
        allowed = SpecifierSet(file.get("requires_python") or "")
        file_tags = parse_wheel_filename(file["filename"])[3]
    except (InvalidSpecifier, InvalidWheelFilename):
        return False
    return allowed.contains(python_version) and not tags.isdisjoint(file_tags)
