"""Read what a project asks for, from requirements.txt or pyproject.toml.

The files being scanned may come from a stranger, and pip obeys options written inside them. One
of those options, --no-binary, makes pip run a package's own build script. So pip never sees the
original file. This module keeps only the parts known to be safe, and pip gets a new file made
from those.

A download site chosen by the project isn't safe either. A ready-made package from there can ask
for a source package by its web address, and pip runs the build script of that one, even with
--only-binary. PyPI doesn't accept packages that do this, so PyPI is the only site used unless
the person scanning says that they trust the project.
"""

import re
import shlex
import sys
from dataclasses import dataclass, field, replace
from pathlib import Path
from urllib.parse import urlsplit

from packaging.markers import default_environment
from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

from weakestlink.models import Problem, RequirementLine

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

SHORT_OPTIONS = {
    "-i": "--index-url",
    "-f": "--find-links",
    "-r": "--requirement",
    "-c": "--constraint",
    "-e": "--editable",
}
# Where to download from.
INDEX_OPTIONS = {"--index-url", "--extra-index-url", "--find-links", "--trusted-host"}
OPTIONS_WITH_VALUE = INDEX_OPTIONS | {
    "--requirement",
    "--constraint",
    "--editable",
    "--no-binary",
    "--only-binary",
}
OPTIONS_WITHOUT_VALUE = {"--require-hashes", "--prefer-binary", "--no-index", "--pre"}
# Harmless, and they make no difference to a scan.
IGNORED_OPTIONS = {"--require-hashes", "--prefer-binary", "--only-binary", "--no-index"}
PYPI_HOSTS = {"pypi.org", "pypi.python.org"}
TRUST_HINT = "Pass --allow-source if you trust this project"


class ProjectError(Exception):
    """The project's list of packages could not be read."""


@dataclass
class ProjectFile:
    """Everything read from a project's requirements."""

    path: Path
    lines: list[RequirementLine] = field(default_factory=list)
    constraints: list[RequirementLine] = field(default_factory=list)
    options: list[str] = field(default_factory=list)  # options to pass on to pip
    trusted: list[str] = field(default_factory=list)  # lines used only with --allow-source
    problems: list[Problem] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    uses_hashes: bool = False
    files: set[Path] = field(default_factory=set)  # every file that was read

    @property
    def uses_other_index(self) -> bool:
        """True if packages may come from somewhere other than PyPI."""
        return any(not option.startswith("--trusted-host") for option in self.options)


def read_project(path: Path, allow_source: bool = False, python: str | None = None) -> ProjectFile:
    """Read a requirements file or a pyproject.toml, and drop lines for other Python versions."""
    project = ProjectFile(path=path.resolve())
    if path.name == "pyproject.toml":
        _read_pyproject(project)
    else:
        _read_requirements(project, project.path, project.lines, allow_source)
    environment = marker_environment(python)
    wanted = []
    for line in project.lines:
        marker = line.requirement.marker
        if marker is None or marker.evaluate(environment):
            wanted.append(line)
        else:
            project.notes.append(
                f"Skipped {line.name}: it is only for {marker}, which doesn't match this scan."
            )
    project.lines = wanted
    return project


def marker_environment(python: str | None) -> dict[str, str]:
    """Return the values that conditions such as python_version < "3.12" are compared with."""
    environment = {**default_environment(), "extra": ""}
    if python:
        environment["python_version"] = ".".join(python.split(".")[:2])
        environment["python_full_version"] = python if python.count(".") > 1 else f"{python}.0"
    return environment


def _read_pyproject(project: ProjectFile) -> None:
    project.files.add(project.path)
    try:
        text = project.path.read_text(encoding="utf-8")
        data = tomllib.loads(text)
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise ProjectError(f"could not read {project.path.name}: {error}") from error

    table = data.get("project", {})
    if "dependencies" in table.get("dynamic", []):
        raise ProjectError(
            "this pyproject.toml leaves its packages to a build script, so they can't be read "
            "without running it. Scan a requirements file instead."
        )
    if "project" not in data:
        raise ProjectError(
            "this pyproject.toml has no [project] section, which is where packages are listed. "
            "Poetry's older format isn't supported: export a requirements.txt and scan that."
        )
    for entry in table.get("dependencies", []):
        try:
            requirement = Requirement(entry)
        except InvalidRequirement as error:
            project.problems.append(Problem(str(entry), f"This isn't a valid package: {error}."))
            continue
        if requirement.url:
            project.problems.append(Problem(entry, "It is downloaded from a web address."))
            continue
        project.lines.append(
            RequirementLine(requirement, entry, project.path, _line_containing(text, entry))
        )
    if extras := sorted(table.get("optional-dependencies", {})):
        project.notes.append(f"Optional packages weren't checked: {', '.join(extras)}.")
    if groups := sorted(data.get("dependency-groups", {})):
        project.notes.append(f"Dependency groups weren't checked: {', '.join(groups)}.")


def _line_containing(text: str, entry: str) -> int:
    for number, line in enumerate(text.splitlines(), start=1):
        if f'"{entry}"' in line or f"'{entry}'" in line:
            return number
    return 1


def _read_requirements(
    project: ProjectFile,
    path: Path,
    target: list[RequirementLine],
    allow_source: bool,
) -> None:
    """Read one file, and any file it includes, adding its packages to target."""
    if path in project.files:
        return
    project.files.add(path)
    try:
        text = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as error:
        raise ProjectError(f"could not read {path.name}: {error}") from error

    for number, line in _logical_lines(text):
        if not line.startswith("-"):
            _read_package(project, line, path, number, target, allow_source)
            continue
        for option, value in _split_options(line):
            if option in ("--requirement", "--constraint"):
                included = (path.parent / value).resolve()
                into = project.constraints if option == "--constraint" else target
                _read_requirements(project, included, into, allow_source)
            else:
                _read_option(project, option, value, path, allow_source)


def _read_option(
    project: ProjectFile, option: str, value: str, path: Path, allow_source: bool
) -> None:
    """Keep an option if it is safe, and otherwise say why it was left out."""
    written = re.sub("//[^/@]*@", "//", f"{option} {value}".strip())  # leave out any password
    if "${" in value and not allow_source:
        # pip would fill this in, which could send a secret to an address in the file.
        reason = f"It uses a secret from your computer. {TRUST_HINT}."
        project.problems.append(Problem(written, reason))
    elif option in INDEX_OPTIONS:
        if option != "--find-links" and _is_pypi(value):
            return  # pip uses PyPI anyway
        if not allow_source:
            if option != "--trusted-host":  # it means nothing without its download site
                reason = (
                    "Only PyPI was used. A package from another download site can run code on "
                    f"your computer. {TRUST_HINT}."
                )
                project.problems.append(Problem(written, reason))
            return
        if option == "--extra-index-url":
            project.warnings.append(
                f"{path.name} adds a second download site. For each package, pip takes the newest "
                "version from either site, so an attacker could publish a package on PyPI under "
                "the name of a private one. Use a single site if you can."
            )
        if option == "--find-links" and (path.parent / value).exists():
            value = str((path.parent / value).resolve())
        project.options.append(f"{option} {shlex.quote(value)}")
    elif option == "--pre":
        project.options.append(option)
    elif option in IGNORED_OPTIONS:
        return
    elif allow_source:
        project.trusted.append(f"{option} {shlex.quote(value)}" if value else option)
    elif option == "--no-binary":
        note = "Ignored --no-binary, which would let packages run code during a scan."
        if note not in project.notes:
            project.notes.append(note)
    else:
        reason = f"It can run code on your computer. {TRUST_HINT}."
        project.problems.append(Problem(written, reason))


def _read_package(
    project: ProjectFile,
    line: str,
    path: Path,
    number: int,
    target: list[RequirementLine],
    allow_source: bool,
) -> None:
    text, *options = re.split(r"\s+--", line)
    project.uses_hashes |= any(option.startswith("hash") for option in options)
    text = text.strip()
    if "${" in text and not allow_source:
        reason = f"It uses a secret from your computer. {TRUST_HINT}."
        project.problems.append(Problem(text, reason))
        return
    try:
        requirement = Requirement(text)
    except InvalidRequirement:
        requirement = None
    if requirement is not None and requirement.url is None:
        target.append(RequirementLine(requirement, text, path, number))
    elif allow_source:
        project.trusted.append(text)
    elif requirement is not None or _looks_like_location(text, path):
        reason = f"It comes from a folder, git or a web address, so it can run code. {TRUST_HINT}."
        name = canonicalize_name(requirement.name) if requirement else ""
        project.problems.append(Problem(text, reason, name))
    else:
        project.problems.append(Problem(text, "This isn't a valid package name and version."))


def _is_pypi(address: str) -> bool:
    """Accept PyPI as a full address or, as --trusted-host has it, as a bare host name."""
    parts = urlsplit(address)
    return address in PYPI_HOSTS or (parts.scheme == "https" and parts.netloc in PYPI_HOSTS)


def _looks_like_location(text: str, path: Path) -> bool:
    return "://" in text or text.startswith((".", "/")) or (path.parent / text).exists()


def _logical_lines(text: str) -> list[tuple[int, str]]:
    """Join lines that end in a backslash, and drop comments and blank lines."""
    result = []
    start, joined = 0, ""
    for number, raw in enumerate(text.splitlines(), start=1):
        line = re.sub(r"(^|\s)#.*$", "", raw).rstrip()
        start = start or number
        if line.endswith("\\"):
            joined += line[:-1] + " "
            continue
        joined = (joined + line).strip()
        if joined:
            result.append((start, joined))
        start, joined = 0, ""
    if joined.strip():
        result.append((start, joined.strip()))
    return result


def _split_options(line: str) -> list[tuple[str, str]]:
    """Split a line into options and their values.

    One line can hold several options, so a harmless one could hide a harmful one behind it.
    """
    try:
        words = shlex.split(line)
    except ValueError as error:
        raise ProjectError(f"could not understand this line: {line}") from error
    result = []
    while words:
        word = words.pop(0)
        if word.startswith("--"):
            option, has_value, value = word.partition("=")
        else:
            option, value = SHORT_OPTIONS.get(word[:2], word[:2]), word[2:].removeprefix("=")
            has_value = value
        option = _full_name(option)
        if option in OPTIONS_WITH_VALUE:
            if not has_value and words:
                value = words.pop(0)
        elif option not in OPTIONS_WITHOUT_VALUE:
            # Unknown, so there is no telling where its value ends.
            value, words = " ".join([value, *words]).strip(), []
        result.append((option, value))
    return result


def _full_name(option: str) -> str:
    """Expand a shortened option. pip accepts --no-bin for --no-binary."""
    known = OPTIONS_WITH_VALUE | OPTIONS_WITHOUT_VALUE
    matches = [name for name in known if name.startswith(option)]
    return matches[0] if option not in known and len(matches) == 1 else option


def with_requirement(line: RequirementLine, requirement: Requirement) -> RequirementLine:
    """Return the same line asking for something else."""
    return replace(line, requirement=requirement, text=str(requirement))
