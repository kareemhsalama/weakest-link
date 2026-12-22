"""Find the files that list a project's packages, including the ones that won't be read.

There are many ways to list packages and only some are supported. A result that is silent about the
rest would look more complete than it is.
"""

from collections.abc import Iterable
from pathlib import Path

from weakestlink.requirements import ProjectError, tomllib

# Kinds of list that can't be read yet, and what to do about each when it is the only one.
LOCK_FILES = {
    "uv.lock": "uv export --format requirements-txt > requirements.txt",
    "poetry.lock": "poetry export > requirements.txt",
    "pdm.lock": "pdm export > requirements.txt",
    "Pipfile.lock": "pipenv requirements > requirements.txt",
    "Pipfile": "pipenv requirements > requirements.txt",
}
OTHER_LISTS = ("pylock.toml", "environment.yml", "environment.yaml", "setup.py", "setup.cfg")


def locate(path: Path) -> Path:
    """Find the file to scan, or explain what is missing."""
    if path.is_file():
        return path
    if not path.is_dir():
        raise ProjectError(f"there is nothing at {path}. Check the spelling.")
    if file := _readable_list(path):
        return file
    for name, command in LOCK_FILES.items():
        if (path / name).is_file():
            raise ProjectError(
                f"{path} lists its packages in {name}, which can't be read yet. This command "
                f"turns it into a file that can:\n  {command}"
            )
    if others := _unreadable_lists(path):
        raise ProjectError(
            f"{path} lists its packages in {others[0].name}, which can't be read. Scan a "
            "requirements file instead."
        )
    if (path / "package.json").is_file():
        raise ProjectError(
            f"{path} looks like a JavaScript project. Only Python projects are supported."
        )
    raise ProjectError(
        f"{path} has no requirements.txt or pyproject.toml. One of those files lists the "
        "packages that a Python project needs. If you have installed them already, turn on the "
        "project's own virtual environment, and this command makes the list:\n"
        "  python -m pip freeze > requirements.txt"
    )


def is_project(folder: Path) -> bool:
    """Say whether a folder lists packages in any way, even one that can't be read."""
    if (folder / "pyvenv.cfg").exists():
        return False
    return bool(_readable_list(folder) or _unreadable_lists(folder))


def skipped_lists(root: Path, read: Iterable[Path]) -> list[str]:
    """Name the files in a project that list packages but weren't part of the scan."""
    found = [
        *root.glob("*requirements*.txt"),
        *root.glob("requirements/*.txt"),
        *_unreadable_lists(root),
    ]
    if _lists_packages(root / "pyproject.toml"):
        found.append(root / "pyproject.toml")
    read = set(read)
    return sorted(
        {file.relative_to(root).as_posix() for file in found if file.resolve() not in read}
    )


def _readable_list(folder: Path) -> Path | None:
    if (folder / "requirements.txt").is_file():
        return folder / "requirements.txt"
    if _lists_packages(folder / "pyproject.toml"):
        return folder / "pyproject.toml"
    base = folder / "requirements" / "base.txt"
    return base if base.is_file() else None


def _unreadable_lists(folder: Path) -> list[Path]:
    files = [folder / name for name in (*LOCK_FILES, *OTHER_LISTS)]
    return [
        file
        for file in files
        # A setup file only lists packages if it has this setting.
        if file.is_file() and (file.stem != "setup" or "install_requires" in _text(file))
    ]


def _lists_packages(pyproject: Path) -> bool:
    """Some pyproject.toml files only hold settings for tools."""
    try:
        data = tomllib.loads(_text(pyproject))
    except tomllib.TOMLDecodeError:
        return True  # reading it properly will explain what is wrong
    return "project" in data or "poetry" in data.get("tool", {})


def _text(file: Path) -> str:
    try:
        return file.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return ""
