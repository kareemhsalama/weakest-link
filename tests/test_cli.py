"""Tests of whole scans, from the project's file to the printed report."""

import io
import json
from datetime import date, timedelta

import pytest
from rich.console import Console

from weakestlink import cli
from weakestlink.scan import ScanOptions, scan

SITE = ".venv/lib/python3.12/site-packages"


@pytest.fixture
def run(monkeypatch, capsys):
    """Run the command line and return its exit code, output and errors."""
    monkeypatch.setattr(cli, "_console", lambda: Console(width=300, highlight=False, markup=False))

    def main(*arguments):
        code = cli.main([str(argument) for argument in arguments])
        captured = capsys.readouterr()
        return code, "\n".join(x.rstrip() for x in captured.out.splitlines()), captured.err

    return main


@pytest.fixture
def folder(write):
    return write(
        {"requirements.txt": "jinja2==2.10\nrequests==2.19.1\n", "app.py": "import requests\n"}
    )


def test_report_opens_with_a_tested_plan(example, folder, run):
    code, output, errors = run(folder)
    assert code == 1
    assert errors == ""  # no progress bar outside a terminal
    assert "4 vulnerabilities in 3 of 3 packages." in output
    assert "None of them are on the list" in output
    assert "the versions that pip would install today from requirements.txt." in output
    assert "What to do: change these 2 lines and all 4 go away." in output
    assert (
        "requirements.txt, line 1 (clears 1, big jump from 2.10)\n   - jinja2==2.10\n   + jinja2==3.1.6"
        in output
    )
    assert "2. Turn on your project's own virtual environment" in output
    assert "python -m pip install --upgrade --upgrade-strategy eager -r" in output
    assert "scanned again. 0 known vulnerabilities left." in output
    assert "Not tested: whether your own code works" in output
    assert "Read the release notes of jinja2 first" in output
    assert "If your project uses another Python version, add --python" in output
    assert "2. urllib3 1.23, 2 vulnerabilities" in output
    assert "weakestlink explain requests" in output
    assert "Flaw in" not in output  # titles are for specialists, and --details shows them
    assert "CVE-1" not in output


def test_packages_used_through_others_outrank_unused_ones(example, folder):
    result = scan(ScanOptions(folder))
    assert [item.finding.package.name for item in result.ranked] == [
        "requests",
        "urllib3",
        "urllib3",
        "jinja2",
    ]


def test_details_show_every_flaw(example, folder, run):
    example.exploited = ["CVE-3"]
    example.likelihoods = {"CVE-3": 0.5}
    _, output, _ = run(folder, "--details")
    assert "1 of them is already used by attackers" in output
    assert "Your code uses it through requests." in output
    assert "known to be used in attacks; 50.00% chance of attack within 30 days" in output
    for flaw in ("CVE-1", "CVE-2", "CVE-3", "CVE-4"):
        assert f"Ids                   {flaw}" in output


def test_json_has_everything(example, folder, run):
    code, output, _ = run(folder, "--json")
    data = json.loads(output)
    assert code == 1
    assert (data["complete"], data["fails"], data["checked"]) == (True, True, "fresh install")
    assert data["findings"][0]["rank"] == 1
    assert data["findings"][0]["usage"] == "imported"
    assert data["plan"]["vulnerabilities_after"] == 0
    assert data["plan"]["edits"][0]["line"] in (1, 2)


def test_clean_project(world, write, run):
    world.packages = {"idna": {"3.7": []}}
    code, output, _ = run(write({"requirements.txt": "idna\n"}))
    assert code == 0
    assert "No known vulnerabilities found in 1 package." in output
    assert "What you have installed may be older." in output


def test_incomplete_scan_never_looks_clean(world, write, run):
    world.packages = {"idna": {"3.7": []}}
    code, output, _ = run(write({"requirements.txt": "idna\nmade-up\n"}))
    assert code == 2
    assert "not everything could be checked" in output
    assert "There is no package called made-up on PyPI." in output


def test_installed_versions_are_checked_when_there_are_any(example, write, run):
    folder = write(
        {
            "requirements.txt": "jinja2\n",
            ".venv/pyvenv.cfg": "version = 3.12.4\n",
            f"{SITE}/jinja2-2.10.dist-info/METADATA": "Name: jinja2\nVersion: 2.10\n",
        }
    )
    code, output, _ = run(folder)
    assert code == 1
    assert "the versions installed in .venv" in output
    assert "What to do: update what is installed. requirements.txt is fine." in output
    code, output, _ = run(folder, "--fresh")
    assert code == 0


def test_a_safe_environment_cannot_hide_a_vulnerable_file(example, write, run):
    folder = write(
        {
            "requirements.txt": "jinja2==2.10\n",
            ".venv/pyvenv.cfg": "version = 3.12.4\n",
            f"{SITE}/jinja2-3.1.6.dist-info/METADATA": "Name: jinja2\nVersion: 3.1.6\n",
        }
    )
    code, output, _ = run(folder)
    assert code == 1
    assert "1 vulnerability in 1 of 1 package." in output
    assert "1 of the flaws is only in what requirements.txt asks for." in output
    assert "+ jinja2==3.1.6" in output


def test_the_same_flaw_in_both_versions_counts_once(example, write, run):
    example.packages["jinja2"]["2.9"] = []
    folder = write(
        {
            "requirements.txt": "jinja2==2.10\n",
            ".venv/pyvenv.cfg": "version = 3.12.4\n",
            f"{SITE}/jinja2-2.9.dist-info/METADATA": "Name: jinja2\nVersion: 2.9\n",
        }
    )
    assert "1 vulnerability in 1 of 1 package." in run(folder)[1]


def test_incomplete_environment_is_not_used(example, write, run):
    folder = write({"requirements.txt": "jinja2\n", ".venv/pyvenv.cfg": "version = 3.12.4\n"})
    code, output, _ = run(folder)
    assert code == 0
    assert "doesn't have jinja2, so it wasn't used" in output


def test_removed_malware_is_an_alarm(world, write, run):
    world.add_flaw("MAL-1", "trap", summary="Malicious code in trap")
    code, output, _ = run(write({"requirements.txt": "trap\n"}), "--fail-on", "known-attacks")
    assert code == 1
    assert output.startswith("STOP: trap (any version) is malicious.")


def test_a_popular_package_with_a_bad_past_is_not_an_alarm(world, write, run):
    world.packages = {"litellm": {"1.0": []}}
    world.add_flaw("MAL-1", "litellm", introduced="0.5", fixed="0.6")
    code, output, _ = run(write({"requirements.txt": "litellm>=99\n"}))
    assert code == 2
    assert "STOP" not in output
    assert "some past versions of litellm were malicious" in output


def test_malware_comes_before_the_plan(world, write, run):
    world.packages = {"app": {"1.0": [], "2.0": []}}
    world.add_flaw("MAL-1", "app", fixed="2.0")
    output = run(write({"requirements.txt": "app==1.0\n"}))[1]
    assert output.index("STOP") < output.index("Deal with the malicious") < output.index("+ app==")


def test_malware_cannot_be_accepted(world, write, run):
    world.packages = {"trap": {"1.0": []}}
    world.add_flaw("MAL-1", "trap")
    policy = f'[[accept]]\nid = "MAL-1"\nreason = "x"\nuntil = {date.today()}\n'
    code, output, _ = run(write({"requirements.txt": "trap\n", "weakestlink.toml": policy}))
    assert code == 1
    assert "STOP" in output


@pytest.mark.parametrize(("days", "code"), [(0, 0), (-1, 1)])
def test_accepted_risks_count_until_they_run_out(example, write, run, days, code):
    until = date.today() + timedelta(days=days)
    policy = f'[[accept]]\nid = "CVE-1"\nreason = "Fixed templates."\nuntil = {until}\n'
    folder = write({"requirements.txt": "jinja2==2.10\n", "weakestlink.toml": policy})
    result, output, _ = run(folder)
    assert result == code
    assert ("Accepted for now" in output) == (code == 0)
    assert ("ran out" in output) == (code == 1)


def test_accepted_flaws_show_in_the_headline(example, write, run):
    policy = f'[[accept]]\nid = "cve-1"\nreason = "x"\nuntil = {date.today()}\n'
    folder = write({"requirements.txt": "jinja2==2.10\n", "weakestlink.toml": policy})
    assert "No open vulnerabilities in 1 package. 1 accepted for now." in run(folder)[1]


def test_a_package_that_cannot_be_checked_can_be_accepted(world, write, run):
    world.packages = {"idna": {"3.7": []}}
    policy = f'[[accept]]\npackage = "Made_Up"\nreason = "Private."\nuntil = {date.today()}\n'
    folder = write({"requirements.txt": "idna\nmade-up\n", "weakestlink.toml": policy})
    code, output, _ = run(folder)
    assert code == 0
    assert "made-up, not checked, until" in output


def test_a_mistyped_accepted_id_is_pointed_out(example, write, run):
    policy = f'[[accept]]\nid = "CVE-7"\nreason = "x"\nuntil = {date.today()}\n'
    folder = write({"requirements.txt": "jinja2==2.10\n", "weakestlink.toml": policy})
    code, output, _ = run(folder)
    assert code == 1
    assert "CVE-7 matches nothing" in output


def test_an_empty_file_does_not_look_checked(world, write, run):
    assert "doesn't list any packages" in run(write({"requirements.txt": "# later\n"}))[1]


def test_rules_decide_the_exit_code(example, folder, run):
    assert run(folder, "--fail-on", "critical")[0] == 0
    assert run(folder, "--fail-on", "critical", "--fail-on", "high")[0] == 1
    code, _, errors = run(folder, "--fail-on", "sometimes")
    assert (code, "not a rule" in errors) == (2, True)


@pytest.mark.parametrize(("rule", "site"), [("known-attacks", "kev-data"), ("likely", "first.org")])
def test_a_rule_without_its_facts_never_passes(example, folder, run, rule, site):
    example.down = (site,)
    code, output, _ = run(folder, "--fail-on", rule)
    assert code == 2
    assert f"The rule {rule} couldn't be decided" in output
    # A rule that doesn't need the missing facts still works.
    assert run(folder, "--fail-on", "critical")[0] == 0


def test_a_crash_is_not_mistaken_for_a_finding(folder, run, monkeypatch):
    def crash(*_):
        raise RuntimeError("bug")

    monkeypatch.setattr(cli, "scan", crash)
    assert run(folder)[0] == 2


def test_explain(example, folder, run):
    example.flaws["CVE-3"]["database_specific"] = {"cwe_ids": ["CWE-93"]}
    code, output, _ = run("explain", "cve-3", folder)
    assert code == 0
    assert "Another package that you use needs it." in output
    assert "CRLF injection: hidden line breaks" in output
    assert "Your code uses it through requests." in output
    assert "line 2: change requests==2.19.1 to requests==2.33.0" in output
    assert run("explain", "jinja2", folder)[1].startswith("jinja2: Flaw in jinja2")
    assert run("explain", "CVE-999", folder)[0] == 2


def test_explaining_a_package_mentions_its_other_flaws(example, folder, run):
    example.flaws["CVE-3"]["details"] = (
        "### Impact\n\nA `proxy` can [read](https://x.y) it.\n\nMore."
    )
    output = run("explain", "urllib3", folder)[1]
    assert "In the words of the database: A proxy can read it." in output
    assert "It has 1 other known flaw." in output
    assert "CVE-4: Flaw in urllib3" in output


def test_an_older_python_is_named_as_the_obstacle(world, write, run):
    world.packages = {"app": {"1.0": [], "2.0": [], "3.0": []}}
    world.add_flaw("CVE-1", "app", fixed="2.0")
    world.add_flaw("CVE-2", "app", fixed="3.0")
    world.needs_python = {("app", "3.0"): ">=3.99"}
    folder = write({"requirements.txt": "app==1.0\n"})
    output = run(folder, "--python", "3.10")[1]
    assert "+ app==2.0" in output
    assert "app 3.0 would clear 1 more, but it needs Python 3.99 or later." in output
    assert "Checked for Python 3.10:" in output


def test_projects_share_one_list_of_upgrades(example, write, run):
    folder = write(
        {
            "one/requirements.txt": "requests==2.19.1\n",
            "one/examples/requirements.txt": "jinja2==2.10\n",  # part of one, so not listed
            "group/two/pyproject.toml": '[project]\ndependencies = [\n"requests==2.19.1",\n]\n',
            "three/requirements.txt": "jinja2==2.10\n",
            "broken/requirements.txt": "-r gone.txt\n",
            "settings/pyproject.toml": "[tool.x]\n",
        }
    )
    example.exploited = ["CVE-1"]
    code, output, _ = run("projects", folder)
    assert code == 1
    assert "7 vulnerabilities in 3 projects." in output
    assert "1. jinja2 in 1 project, clears 1" in output
    assert "2. requests in 2 projects, clears 6" in output
    assert "group/two: 3 found, 0 left after the upgrades" in output
    assert "broken: not scanned. could not read gone.txt" in output


def test_no_project_is_left_out(example, write, run):
    folder = write(
        {
            "poetry/pyproject.toml": "[tool.poetry.dependencies]\njinja2 = '2.10'\n",
            "split/requirements/base.txt": "jinja2==2.10\n",
            "locked/uv.lock": "",
        }
    )
    output = run("projects", folder)[1]
    assert "split: 1 found" in output
    assert "poetry: not scanned" in output
    assert "locked: not scanned" in output


def test_other_lists_of_packages_are_named(world, write, run):
    world.packages = {"idna": {"3.7": []}}
    folder = write(
        {
            "requirements.txt": "-r requirements/base.txt\n",
            "requirements/base.txt": "idna\n",
            "requirements-dev.txt": "jinja2==2.10\n",
            "uv.lock": "",
            "pyproject.toml": "[tool.ruff]\n",
            "setup.py": "setup()\n",
        }
    )
    assert "Not checked: requirements-dev.txt and uv.lock." in run(folder)[1]


def test_an_imported_package_missing_from_the_list_is_named(world, write, run):
    world.packages = {"idna": {"3.7": []}}
    jinja2 = f"{SITE}/jinja2-2.10.dist-info"
    folder = write(
        {
            "requirements.txt": "idna\n",
            "app.py": "import jinja2\n",
            ".venv/pyvenv.cfg": "version = 3.12.4\n",
            f"{jinja2}/METADATA": "Name: jinja2\nVersion: 2.10\n",
            f"{jinja2}/RECORD": "jinja2/__init__.py,,\n",
            f"{SITE}/jinja2/__init__.py": "",
        }
    )
    assert "weren't checked: jinja2" in run(folder)[1]


@pytest.mark.parametrize(
    ("files", "message"),
    [
        ({}, "python -m pip freeze > requirements.txt"),
        ({"package.json": "{}"}, "JavaScript"),
        ({"uv.lock": ""}, "uv export"),
        ({"setup.py": "setup(install_requires=[])"}, "setup.py"),
    ],
)
def test_missing_file_is_explained(write, run, files, message):
    code, _, errors = run(write(files) if files else write({"empty": ""}))
    assert code == 2
    assert message in errors


def test_control_characters_never_reach_the_terminal(example, write, run):
    example.add_flaw("CVE-1", "jinja2", summary="Bad\x1b[2J title [bold]")
    text = "jinja2==2.10\n\x1b[31mred\n"
    _, output, errors = run(write({"requirements.txt": text}), "--details")
    assert "\x1b" not in output + errors
    assert "Bad[2J title [bold]" in output


def test_progress_is_announced(example, folder):
    steps = []
    scan(ScanOptions(folder), steps.append)
    assert len(steps) == cli.STEPS


def test_progress_bar_is_silent_without_a_terminal(monkeypatch):
    stream = io.StringIO()
    monkeypatch.setattr("sys.stderr", stream)
    with cli._progress(2) as on_step:
        on_step("Working")
    assert stream.getvalue() == ""


def test_bad_options_are_explained(folder, run):
    assert "isn't a Python version" in run(folder, "--python", "new")[2]
    assert "there is no folder" in run(folder, "--source", folder / "gone")[2]
    assert "there is nothing at" in run(folder / "gone")[2]
    assert "there is no folder" in run("projects", folder / "gone")[2]
