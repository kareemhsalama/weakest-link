"""Find out which packages a project's own code imports."""

import ast
import io
import os
import warnings
import zipfile
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit

import requests

from weakestlink.http import TIMEOUT

SKIPPED_FOLDERS = {"__pycache__", "node_modules", "site-packages"}
MODULE_SUFFIXES = {".py", ".so", ".pyd"}
# Some packages ship these by accident, and a project's own folders often have the same names.
AMBIGUOUS_MODULES = {"docs", "examples", "test", "tests"}
PROJECT_MARKERS = (".git", "pyproject.toml", "setup.py")
TEST_FOLDERS = {"test", "tests", "testing"}


@dataclass
class ProjectImports:
    """What a project's code imports. Each name maps to the first file that imports it."""

    app: dict[str, str] = field(default_factory=dict)
    tests: dict[str, str] = field(default_factory=dict)
    unreadable: list[str] = field(default_factory=list)

    def __bool__(self) -> bool:
        return bool(self.app or self.tests)


def find_project_root(requirements: Path) -> Path:
    """Guess which folder holds the code that goes with a requirements file.

    Usually it is the file's own folder. If there is no code there, the project may keep the file
    in a folder of its own. The search only moves up to a folder that is clearly the top of a
    project, because guessing further could reach someone else's code.
    """
    folder = requirements.resolve().parent
    if folder.name in ("requirements", "reqs"):
        return folder.parent
    if any(_python_files(folder)):
        return folder
    for parent in folder.parents:
        if any((parent / name).exists() for name in PROJECT_MARKERS):
            return parent
    return folder


def find_imports(root: Path) -> ProjectImports:
    """Read every import statement in a project's code, without running any of it."""
    result = ProjectImports()
    for path in _python_files(root):
        relative = path.relative_to(root).as_posix()
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                tree = ast.parse(path.read_bytes())
        except (OSError, SyntaxError, ValueError, RecursionError, MemoryError):
            result.unreadable.append(relative)
            continue
        imports = result.tests if _is_test(path.relative_to(root)) else result.app
        for name in _imported_names(tree):
            imports.setdefault(name, relative)
    return result


def _is_test(path: Path) -> bool:
    name = path.stem
    return (
        not TEST_FOLDERS.isdisjoint(path.parts[:-1])
        or name.startswith("test_")
        or name.endswith("_test")
        or name == "conftest"
    )


def _python_files(root: Path) -> Iterator[Path]:
    """Yield the project's own Python files, in a fixed order."""
    for folder, subfolders, files in os.walk(root):
        subfolders[:] = [
            name
            for name in sorted(subfolders)
            if not name.startswith(".")
            and name not in SKIPPED_FOLDERS
            and not Path(folder, name, "pyvenv.cfg").exists()  # a virtual environment
        ]
        yield from (Path(folder, name) for name in sorted(files) if name.endswith(".py"))


def _imported_names(tree: ast.AST) -> set[str]:
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            # "from google import protobuf" may import the module google.protobuf.
            names |= {node.module, *(f"{node.module}.{alias.name}" for alias in node.names)}
    return names


def importing_file(modules: frozenset[str] | set[str], imports: dict[str, str]) -> str | None:
    """Return a file that imports one of these modules, or something inside one."""
    for name in sorted(imports):
        if any(name == module or name.startswith(f"{module}.") for module in modules):
            return imports[name]
    return None


def read_wheel(session: requests.Session, url: str) -> tuple[frozenset[str], bool] | None:
    """Return the modules in a prebuilt package and whether it adds a command to run.

    A package's name doesn't say what to import: scikit-learn provides sklearn. The package's file
    list does, and it can be read without downloading the whole package. Returns None if the list
    can't be read.
    """
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.path.endswith(".whl"):
        return None
    try:
        with zipfile.ZipFile(io.BufferedReader(_RemoteFile(session, url), 65536)) as wheel:
            names = wheel.namelist()
            has_command = False
            for name in names:
                if name.endswith(".dist-info/entry_points.txt"):
                    has_command = b"[console_scripts]" in wheel.read(name)
            return frozenset(modules_in(names)), has_command
    except (requests.RequestException, OSError, ValueError, KeyError, zipfile.BadZipFile):
        return None


def modules_in(filenames: list[str]) -> set[str]:
    """Return the outermost importable name for each file in a wheel."""
    files = [PurePosixPath(name) for name in filenames]
    files = [
        file
        for file in files
        if file.suffix in MODULE_SUFFIXES
        and file.parts[0] != ".."  # an installed command, outside the folder for modules
        and not file.parts[0].endswith((".data", ".dist-info"))
    ]
    packages = {file.parent for file in files if file.name.split(".")[0] == "__init__"}
    modules = set()
    for file in files:
        module = file.with_name(file.name.split(".")[0])
        # Outermost first. A folder without __init__ is a namespace that packages can share.
        parents = [parent for parent in reversed(file.parents) if parent in packages]
        modules.add(".".join((parents[0] if parents else module).parts))
    return modules - AMBIGUOUS_MODULES - {""}


class _RemoteFile(io.RawIOBase):
    """A read-only file that fetches only the parts that are read."""

    def __init__(self, session: requests.Session, url: str):
        self._session = session
        self._url = url
        self._position = 0
        response = session.head(url, timeout=TIMEOUT, allow_redirects=True)
        response.raise_for_status()
        self._size = int(response.headers["Content-Length"])

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self._position

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        start = {io.SEEK_SET: 0, io.SEEK_CUR: self._position, io.SEEK_END: self._size}[whence]
        if start + offset < 0:
            raise OSError("cannot seek before the start of the file")
        self._position = start + offset
        return self._position

    def readinto(self, buffer) -> int:
        length = min(len(buffer), self._size - self._position)
        if length <= 0:
            return 0
        wanted = {
            "Range": f"bytes={self._position}-{self._position + length - 1}",
            "Accept-Encoding": "identity",
        }
        with self._session.get(self._url, headers=wanted, timeout=TIMEOUT, stream=True) as response:
            if response.status_code != 206:
                raise OSError("the server does not support partial downloads")
            data = response.content
        if len(data) != length:
            raise OSError("the server sent an unexpected amount of data")
        buffer[:length] = data
        self._position += length
        return length
