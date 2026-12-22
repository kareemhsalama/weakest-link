"""The suggested command must reach the project's own environment, and never a stranger's package."""

import sys
from pathlib import Path

import pytest

from weakestlink.cli import main
from weakestlink.report import install_command
from weakestlink.scan import ScanOptions, scan


@pytest.fixture
def here(write, monkeypatch):
    monkeypatch.chdir(write({"tabulate/pyproject.toml": "", "tabulate/requirements.txt": ""}))
    return Path("tabulate").resolve()


def test_a_folder_is_never_mistaken_for_a_package(here):
    # "pip install tabulate" would download the package with that name from PyPI.
    assert install_command(here / "pyproject.toml", None).endswith(" ./tabulate")


def test_a_folder_elsewhere_gets_its_full_path(here, monkeypatch):
    monkeypatch.chdir(here)
    assert install_command(here.parent / "pyproject.toml", None).endswith(f" {here.parent}")


def test_the_projects_environment_is_named(here, write):
    write({"tabulate/.venv/lib/python3.12/site-packages/pip/__init__.py": ""})
    command = install_command(here / "requirements.txt", here / ".venv")
    assert command.startswith("./tabulate/.venv/bin/python -m pip install ")
    assert command.endswith(" -r ./tabulate/requirements.txt")


def test_an_environment_without_pip_uses_uv(here):
    command = install_command(here / "requirements.txt", here / ".venv")
    assert command.startswith("uv pip install --python ./tabulate/.venv/bin/python ")


def test_the_projects_environment_is_known_even_if_unused(example, write):
    folder = write({"requirements.txt": "jinja2==2.10\n", ".venv/pyvenv.cfg": "version = 3.12.4\n"})
    result = scan(ScanOptions(folder, fresh=True))
    assert (result.environment, result.own_environment) == (None, folder / ".venv")


def test_sharing_an_environment_is_a_warning(example, write, monkeypatch, capsys):
    folder = write({"requirements.txt": "jinja2==2.10\n", ".venv/pyvenv.cfg": "version = 3.12.4\n"})
    monkeypatch.setattr(sys, "prefix", str(folder / ".venv"))
    main([str(folder)])
    assert "with pipx" in " ".join(capsys.readouterr().out.split())
