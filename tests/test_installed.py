import pytest

from weakestlink.installed import environment_python, find_environment, read_installed
from weakestlink.requirements import read_project

SITE = ".venv/lib/python3.12/site-packages"


@pytest.fixture
def project(write):
    def info(name, version, *lines):
        return {
            f"{SITE}/{name}-{version}.dist-info/METADATA": "\n".join(
                [f"Name: {name}", f"Version: {version}", *lines, ""]
            )
        }

    return write(
        {
            "requirements.txt": "tool\n",
            ".venv/pyvenv.cfg": "home = /usr/bin\nversion = 3.12.4\n",
            **info("Tool", "1.0", "Requires-Dist: helper", "Summary: A tool"),
            f"{SITE}/Tool-1.0.dist-info/RECORD": "toolbox/__init__.py,,\n../../../bin/tool,,\n",
            f"{SITE}/Tool-1.0.dist-info/entry_points.txt": "[console_scripts]\ntool = toolbox:x\n",
            f"{SITE}/toolbox/__init__.py": "",
            **info("helper", "0.1"),
            **info("pip", "20.0"),
        }
    )


def test_only_packages_that_the_project_uses_are_read(project):
    lines = read_project(project / "requirements.txt").lines
    environment = find_environment(project)
    packages, missing = read_installed(environment, lines, environment_python(environment))
    helper, tool = packages
    assert missing == []
    assert (helper.name, helper.version, helper.direct) == ("helper", "0.1", False)
    assert (tool.name, tool.version, tool.direct) == ("tool", "1.0", True)
    assert tool.modules == {"toolbox"}
    assert tool.has_command
    assert tool.about == "A tool"


def test_missing_packages_are_named(project, write):
    write({"requirements.txt": "tool\nabsent\n"})
    lines = read_project(project / "requirements.txt").lines
    assert read_installed(project / ".venv", lines, None)[1] == ["absent"]


def test_python_version(project, tmp_path):
    assert environment_python(project / ".venv") == "3.12.4"
    (project / ".venv/pyvenv.cfg").write_text("version = unknown\n")
    assert environment_python(project / ".venv") is None


def test_no_environment(tmp_path):
    assert find_environment(tmp_path) is None
