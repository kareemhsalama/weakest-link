"""Work out the exact version of every package that a project would install.

pip does the hard part. Its dry run chooses versions that fit together without installing
anything. If one package can't be found, it is set aside with an explanation and the rest are
still checked.
"""

import json
import re
import subprocess
import sys
import tempfile
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

import requests
from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from weakestlink.http import new_session
from weakestlink.models import Package, Problem, RequirementLine
from weakestlink.pypi import fetch_listing
from weakestlink.requirements import ProjectFile, marker_environment

NOT_FOUND = re.compile(r"satisfies the requirement (.+?) \(from ")


REQUESTED = re.compile(r"The user requested (?:\(constraint\) )?([A-Za-z0-9._-]+)")
DEPENDS = re.compile(r"^\s*([A-Za-z0-9._-]+)\S* \S+ depends on ([A-Za-z0-9._-]+)", re.MULTILINE)
PIP_TIMEOUT = 300  # seconds. pip can search for a very long time when many versions are allowed


class ResolveError(Exception):
    """pip could not work out a set of versions."""

    def __init__(self, message: str, involved: Iterable[str] = ()):
        super().__init__(message)
        self.involved = frozenset(involved)  # the packages that pip blames


@dataclass
class Resolution:
    """The versions that pip chose, and anything that had to be left out."""

    packages: list[Package]
    problems: list[Problem] = field(default_factory=list)
    set_aside: list[RequirementLine] = field(default_factory=list)  # lines pip can't use at all


@dataclass(frozen=True)
class Resolver:
    """Resolves variations of one project, always with the same settings."""

    project: ProjectFile
    allow_source: bool = False
    python: str | None = None  # None means the Python that is running this tool

    def resolve(self, lines: list[RequirementLine], constraints: Iterable[str] = ()) -> Resolution:
        """Resolve these lines, setting aside any that pip can't find."""
        remaining = list(lines)
        set_aside = []
        problems = []
        pinned = []  # packages set aside whose exact version is still known
        while True:
            try:
                packages = self.run_pip(remaining, constraints)
                break
            except ResolveError as error:
                culprit = _find_culprit(str(error), remaining)
                if culprit is None:
                    # Not one package's fault. Exact versions can still be looked up.
                    reason = _explain_failure(str(error))
                    subjects = [line.text for line in remaining] or [self.project.path.name]
                    problems += [Problem(subject, reason) for subject in subjects]
                    pinned += pinned_packages(remaining)
                    packages = []
                    break
                remaining.remove(culprit)
                set_aside.append(culprit)
                reason = self._explain(culprit, str(error))
                problems.append(Problem(culprit.text, reason, culprit.name))
                pinned += pinned_packages([culprit])
        # A package that was set aside may still come in through another one, at a version that the
        # project doesn't ask for. The exact version in the project's file is what counts.
        exact = {package.name for package in pinned}
        packages = pinned + [package for package in packages if package.name not in exact]
        return Resolution(sorted(packages, key=lambda package: package.name), problems, set_aside)

    def run_pip(
        self, lines: list[RequirementLine], constraints: Iterable[str] = ()
    ) -> list[Package]:
        """Ask pip what it would install for exactly these lines."""
        limits = [line.text for line in self.project.constraints] + list(constraints)
        trusted = self.project.trusted if self.allow_source else []
        with tempfile.TemporaryDirectory() as folder:
            wanted = Path(folder, "requirements.txt")
            # Conditions such as python_version < "3.12" were already checked when reading.
            texts = [_without_marker(line.requirement) for line in lines]
            wanted.write_text("\n".join([*self.project.options, *trusted, *texts]) + "\n")
            report = Path(folder, "report.json")
            limit_file = Path(folder, "constraints.txt")
            limit_file.write_text("\n".join(limits) + "\n")
            command = [
                sys.executable,
                "-I",  # keep the scanned folder off sys.path, so its pip.py can't run
                "-m",
                "pip",
                "install",
                "--dry-run",
                "--ignore-installed",
                "--disable-pip-version-check",
                "--no-input",
                f"--report={report}",
                f"--requirement={wanted}",
                f"--constraint={limit_file}",
            ]
            if not self.allow_source:
                # Reading a source package's details can run its build script.
                command.append("--only-binary=:all:")
                if self.python:
                    command += [f"--python-version={self.python}", f"--target={folder}/unused"]
            try:
                result = subprocess.run(
                    command,
                    check=False,
                    capture_output=True,
                    text=True,
                    cwd=self.project.path.parent,
                    timeout=PIP_TIMEOUT,
                )
            except subprocess.TimeoutExpired as error:
                raise ResolveError("pip took too long to find versions that fit") from error
            if result.returncode != 0:
                message = result.stderr.strip() or "pip failed without an error message"
                raise ResolveError(message, blamed_packages(f"{result.stdout}\n{message}"))
            return parse_report(json.loads(report.read_text(encoding="utf-8")), self.python)

    def _explain(self, line: RequirementLine, error: str) -> str:
        """Say in plain words why pip couldn't find a package."""
        missing = NOT_FOUND.search(error)
        wanted = missing.group(1) if missing else line.text
        try:
            requirement = Requirement(wanted)
        except InvalidRequirement:
            requirement = line.requirement
        name = requirement.name
        start = (
            ""
            if canonicalize_name(name) == line.name
            else f"It needs {name}, which has a problem. "
        )
        if self.project.uses_other_index:
            return f"{start}No usable download of {name} was found."
        try:
            with new_session() as session:
                listing = fetch_listing(session, canonicalize_name(name), self.python)
        except (requests.RequestException, ValueError, KeyError):
            return f"{start}No usable download of {name} was found."
        if listing is None:
            return f"{start}There is no package called {name} on PyPI. Check the spelling."
        fitting = [v for v in listing.versions if requirement.specifier.contains(v, True)]
        if not fitting:
            return f"{start}{name} has no version that matches {requirement.specifier}."
        if listing.prebuilt.isdisjoint(fitting):
            return (
                f"{start}{name} is published only as source code, and reading that can run it. "
                "Pass --allow-source if you trust it."
            )
        python = self.python or ".".join(map(str, sys.version_info[:2]))
        return (
            f"{start}{name} has no ready-made download for Python {python} on this computer. "
            "If the project uses another Python version, choose it with --python."
        )


def pinned_packages(lines: list[RequirementLine]) -> list[Package]:
    """Return the packages whose exact version is written in the project's file."""
    versions = [(line.name, exact_version(line.requirement)) for line in lines]
    return [Package(name, version) for name, version in versions if version]


def _explain_failure(error: str) -> str:
    if "conflict" in error:
        return (
            "These versions don't fit together, so pip can't install them as they are. "
            "Each exact version was looked up on its own."
        )
    lines = [line for line in error.splitlines() if line.lower().startswith("error:")]
    return f"pip stopped with this message: {(lines or error.splitlines())[-1]}"


def blamed_packages(output: str) -> set[str]:
    """Return the packages that pip names when it explains why versions don't fit together."""
    names = set(REQUESTED.findall(output))
    names |= {name for pair in DEPENDS.findall(output) for name in pair}
    if missing := NOT_FOUND.search(output):
        names |= {re.split(r"[^A-Za-z0-9._-]", missing.group(1))[0]}
        names |= set(re.findall(r"\(from ([A-Za-z0-9._-]+)==", missing.string))
    return {canonicalize_name(name) for name in names}


def _find_culprit(error: str, lines: list[RequirementLine]) -> RequirementLine | None:
    """Find the line behind pip's "no matching version" error."""
    match = NOT_FOUND.search(error)
    if match is None:
        return None
    try:
        name = canonicalize_name(Requirement(match.group(1)).name)
    except InvalidRequirement:
        return None
    # An indirect package is followed by the one that needs it: "docopt (from pipreqs==0.4)".
    parents = re.findall(r"\(from ([A-Za-z0-9._-]+)", error)
    for candidate in [name, *map(canonicalize_name, parents)]:
        for line in lines:
            if line.name == candidate:
                return line
    return None


def _without_marker(requirement: Requirement) -> str:
    extras = f"[{','.join(sorted(requirement.extras))}]" if requirement.extras else ""
    if requirement.url:
        return f"{requirement.name}{extras} @ {requirement.url}"
    return f"{requirement.name}{extras}{requirement.specifier}"


def exact_version(requirement: Requirement) -> str | None:
    """Return the version in a line such as jinja2==2.10, or None if it allows several."""
    for specifier in requirement.specifier:
        if specifier.operator in ("==", "===") and not specifier.version.endswith(".*"):
            try:
                return str(Version(specifier.version))
            except InvalidVersion:
                return None
    return None


def parse_report(report: dict, python: str | None = None) -> list[Package]:
    """Turn pip's report into packages."""
    packages = []
    for item in report["install"]:
        metadata = item["metadata"]
        limits = dependencies(
            metadata.get("requires_dist", []), item.get("requested_extras", []), python
        )
        packages.append(
            Package(
                name=canonicalize_name(metadata["name"]),
                version=metadata["version"],
                direct=item["requested"],
                needs=names_of(limits),
                limits=limits,
                url=item.get("download_info", {}).get("url", ""),
                about=metadata.get("summary") or "",
            )
        )
    return packages


def names_of(requirements: Iterable[Requirement]) -> frozenset[str]:
    return frozenset(canonicalize_name(requirement.name) for requirement in requirements)


def dependencies(
    lines: Iterable[str], extras: Iterable[str], python: str | None
) -> tuple[Requirement, ...]:
    """Return what a package depends on, leaving out conditions that don't apply."""
    environment = marker_environment(python)
    result = []
    for line in lines:
        try:
            requirement = Requirement(line)
        except InvalidRequirement:
            continue
        marker = requirement.marker
        if marker is None or any(
            marker.evaluate({**environment, "extra": extra}) for extra in ("", *extras)
        ):
            result.append(requirement)
    return tuple(result)
