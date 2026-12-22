import functools
import io
import zipfile

import pytest

from tests.conftest import Reply
from weakestlink.imports import (
    find_imports,
    find_project_root,
    importing_file,
    modules_in,
    read_wheel,
)


def test_imports_are_found_with_the_file_they_are_in(write):
    folder = write(
        {
            "app.py": "import numpy as np\nfrom google import protobuf\nfrom . import local\n",
            "pkg/late.py": "def run():\n    import yaml.nodes\n",
        }
    )
    assert find_imports(folder).app == {
        "numpy": "app.py",
        "google": "app.py",
        "google.protobuf": "app.py",
        "yaml.nodes": "pkg/late.py",
    }


@pytest.mark.parametrize("name", ["tests/helpers.py", "test_app.py", "app_test.py", "conftest.py"])
def test_test_code_is_kept_apart(write, name):
    imports = find_imports(write({"app.py": "import six", name: "import jinja2"}))
    assert imports.app == {"six": "app.py"}
    assert imports.tests == {"jinja2": name}


def test_virtual_environments_and_hidden_folders_are_skipped(write):
    folder = write(
        {
            "env/pyvenv.cfg": "",
            "env/lib/a.py": "import a",
            ".hidden/b.py": "import b",
            "node_modules/c.py": "import c",
        }
    )
    assert not find_imports(folder)


def test_one_unreadable_file_does_not_hide_the_others(write):
    imports = find_imports(write({"old.py": "print 'python 2'", "ok.py": "import six"}))
    assert imports.app == {"six": "ok.py"}
    assert imports.unreadable == ["old.py"]


@pytest.mark.parametrize(
    ("files", "requirements", "expected"),
    [
        ({"app.py": ""}, "requirements.txt", "."),
        ({"requirements/tool.py": "", "app/main.py": ""}, "requirements/base.txt", "."),
        ({"src/app.py": ""}, "deploy/requirements.txt", "."),
        ({"demo/app.py": "", "main.py": ""}, "demo/requirements.txt", "demo"),
    ],
)
def test_project_root_is_the_folder_with_the_code(write, files, requirements, expected):
    folder = write({**files, requirements: "", ".git/config": ""}).resolve()
    assert find_project_root(folder / requirements) == (folder / expected).resolve()


def test_the_search_for_code_never_reaches_a_neighbouring_project(write):
    folder = write({"other/app.py": "", "mine/requirements.txt": ""}).resolve()
    assert find_project_root(folder / "mine/requirements.txt") == folder / "mine"


def test_modules_come_from_the_wheel_contents():
    assert modules_in(
        [
            "sklearn/__init__.py",
            "sklearn/svm/__init__.py",
            "sklearn/svm/_base.cpython-313-darwin.so",
            "six.py",
            "_speedups.cpython-313-darwin.so",
            "google/protobuf/__init__.py",
            "tests/__init__.py",
            "sklearn/data.csv",
            "scikit_learn-1.0.dist-info/METADATA",
            "../../../bin/activate_this.py",
        ]
    ) == {"sklearn", "six", "_speedups", "google.protobuf"}


@pytest.mark.parametrize(
    ("imported", "expected"),
    [("yaml", "app.py"), ("yaml.nodes", "app.py"), ("yamllint", None)],
)
def test_only_the_module_or_something_inside_it_matches(imported, expected):
    assert importing_file({"yaml"}, {imported: "app.py"}) == expected


class Server:
    """Serves one file, with or without support for partial downloads."""

    def __init__(self, data, partial=True):
        self.data = data
        self.partial = partial
        self.sent = 0

    def head(self, url, **kwargs):
        return Reply(headers={"Content-Length": str(len(self.data))})

    def get(self, url, headers, **kwargs):
        if not self.partial:
            return Reply(content=self.data)
        start, end = map(int, headers["Range"].removeprefix("bytes=").split("-"))
        self.sent += end + 1 - start
        return Reply(status_code=206, content=self.data[start : end + 1])


@functools.cache
def large_wheel():
    file = io.BytesIO()
    with zipfile.ZipFile(file, "w") as wheel:
        wheel.writestr("yaml/__init__.py", "")
        wheel.writestr("yaml/data.bin", bytes(1_000_000))
        wheel.writestr("pyyaml-6.0.dist-info/entry_points.txt", "[console_scripts]\nyaml=yaml:x\n")
    return file.getvalue()


def test_wheel_contents_are_read_without_downloading_it_all():
    server = Server(large_wheel())
    assert read_wheel(server, "https://example.com/a.whl") == ({"yaml"}, True)
    assert server.sent < 200_000


@pytest.mark.parametrize(
    ("server", "url"),
    [
        (Server(large_wheel(), partial=False), "https://example.com/a.whl"),
        (Server(b"not a zip file"), "https://example.com/a.whl"),
        (Server(large_wheel()), "https://example.com/a.tar.gz"),
        (Server(large_wheel()), "file:///a.whl"),
        (Server(large_wheel()), ""),
    ],
)
def test_unreadable_packages_are_unknown(server, url):
    assert read_wheel(server, url) is None
