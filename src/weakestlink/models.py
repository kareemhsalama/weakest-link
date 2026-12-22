"""The plain data that passes between the steps of a scan.

Nothing in this file does any work. Reading it first makes the other files easier to follow.
"""

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name


@dataclass(frozen=True)
class RequirementLine:
    """One package that the project asks for, and where it asks for it."""

    requirement: Requirement
    text: str  # as written in the file, without comments
    file: Path
    line: int

    @property
    def name(self) -> str:
        return canonicalize_name(self.requirement.name)


@dataclass(frozen=True)
class Problem:
    """Something that couldn't be checked, and why, in words for the person reading."""

    subject: str
    reason: str
    package: str = ""  # the package's name, if the problem is about one


@dataclass(frozen=True)
class Package:
    """One package at one exact version."""

    name: str
    version: str
    direct: bool = True  # listed by the project, rather than pulled in by another package
    needs: frozenset[str] = field(default=frozenset(), compare=False)  # names of what it depends on
    limits: tuple[Requirement, ...] = field(default=(), compare=False)  # with allowed versions
    url: str = field(default="", compare=False)  # where pip would download it from
    modules: frozenset[str] | None = field(default=None, compare=False)  # what it lets you import
    has_command: bool | None = field(default=None, compare=False)  # can it be run by name?
    about: str = field(default="", compare=False)  # its own one-line description


@dataclass(frozen=True)
class Finding:
    """One known flaw in one package."""

    package: Package
    id: str
    aliases: tuple[str, ...]  # the same flaw's ids in other databases
    summary: str
    fixed_in: str | None
    severity: float | None = None  # CVSS base score, 0 to 10
    vector: str | None = None  # the CVSS answers that the score is calculated from
    link: str = ""
    weaknesses: tuple[str, ...] = ()  # CWE ids, which name the kind of mistake behind the flaw
    malicious: bool = False  # the package itself is an attack
    description: str = ""  # the start of the full text, for specialists

    @property
    def ids(self) -> frozenset[str]:
        return frozenset((self.id, *self.aliases))


class Usage(Enum):
    """How the project uses a package, from the most exposed to the least."""

    IMPORTED = "imported"
    COMMAND = "command"  # listed by the project and run by name, like the gunicorn web server
    THROUGH = "through"  # used by something the project imports
    UNCLEAR = "unclear"
    TESTS = "tests"  # only the project's tests import it
    UNUSED = "unused"


@dataclass(frozen=True)
class PackageUsage:
    usage: Usage
    where: str = ""  # the file that imports it, or the package it is used through


@dataclass(frozen=True)
class RankedFinding:
    """A finding with everything that decides its position."""

    finding: Finding
    known_exploited: bool | None  # None means it couldn't be checked
    likelihood: float | None  # estimated chance of attack within 30 days, 0 to 1
    usage: PackageUsage
