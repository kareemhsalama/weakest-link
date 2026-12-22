"""Read the packages that are really installed in a project's virtual environment.

A requirements file says what would be installed today. A virtual environment says what is there
now, which can be older. Only text files are read, so nothing in the environment runs.
"""

from importlib.metadata import Distribution, distributions
from pathlib import Path

from packaging.utils import canonicalize_name

from weakestlink.imports import ProjectImports, importing_file, modules_in
from weakestlink.models import Package, RequirementLine
from weakestlink.resolve import dependencies, names_of

BUILD_TOOLS = {"pip", "setuptools", "wheel"}  # in most environments, whatever the project lists


def find_environment(root: Path) -> Path | None:
    """Return the virtual environment inside a project folder, if it has one."""
    try:
        folders = sorted(folder for folder in root.iterdir() if (folder / "pyvenv.cfg").is_file())
    except OSError:
        return None
    # .venv sorts first, which is also the most common name.
    return folders[0] if folders else None


def environment_python(environment: Path) -> str | None:
    """Return the environment's Python version, such as 3.12.4."""
    for line in (environment / "pyvenv.cfg").read_text(errors="replace").splitlines():
        key, _, value = line.partition("=")
        if key.strip() in ("version", "version_info"):
            numbers = value.strip().split(".")[:3]
            if len(numbers) >= 2 and all(number.isdigit() for number in numbers):
                return ".".join(numbers)
    return None


def _distributions(environment: Path) -> dict[str, Distribution]:
    """Return everything in an environment by name."""
    folders = [*environment.glob("lib/python*/site-packages"), environment / "Lib/site-packages"]
    installed: dict[str, Distribution] = {}
    for item in distributions(path=[str(folder) for folder in folders if folder.is_dir()]):
        if name := item.metadata.get("Name"):
            installed.setdefault(canonicalize_name(name), item)
    return installed


def unlisted(environment: Path, checked: list[Package], imports: ProjectImports) -> list[str]:
    """Name installed packages that the project's code imports, but that weren't checked."""
    known = {package.name for package in checked} | BUILD_TOOLS
    return sorted(
        name
        for name, item in _distributions(environment).items()
        if name not in known
        and importing_file(modules_in([str(file) for file in item.files or []]), imports.app)
    )


def read_installed(
    environment: Path, lines: list[RequirementLine], python: str | None
) -> tuple[list[Package], list[str]]:
    """Return the installed packages that the project uses, and the names that are missing.

    Tools that someone installed separately are left out, since the project doesn't ask for them.
    """
    installed = _distributions(environment)
    direct = {line.name: line.requirement.extras for line in lines}
    missing = sorted(set(direct) - set(installed))
    packages: dict[str, Package] = {}
    queue = [name for name in direct if name in installed]
    while queue:
        name = queue.pop()
        if name in packages or name not in installed:
            continue
        packages[name] = _to_package(name, installed[name], direct, python)
        queue += packages[name].needs
    return sorted(packages.values(), key=lambda package: package.name), missing


def _to_package(
    name: str, item: Distribution, direct: dict[str, set[str]], python: str | None
) -> Package:
    files = [str(file) for file in item.files or []]
    return Package(
        name=name,
        version=item.version,
        direct=name in direct,
        needs=names_of(dependencies(item.requires or [], direct.get(name, ()), python)),
        modules=frozenset(modules_in(files)) or None,
        has_command=any(point.group == "console_scripts" for point in item.entry_points),
        about=item.metadata.get("Summary") or "",
    )
