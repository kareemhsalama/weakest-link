import pytest
from packaging.requirements import Requirement

from weakestlink.requirements import read_project
from weakestlink.resolve import (
    ResolveError,
    Resolver,
    blamed_packages,
    dependencies,
    exact_version,
    names_of,
    parse_report,
)


def item(name, version="1.0", requested=True, requires=(), **extra):
    metadata = {"name": name, "version": version, "requires_dist": list(requires)}
    return {"metadata": metadata, "requested": requested, **extra}


def missing(what):
    return (
        f"ERROR: Could not find a version that satisfies the requirement {what} (from versions: )"
    )


def resolver(folder, **options):
    project = read_project(folder / "requirements.txt", options.get("allow_source", False))
    return Resolver(project, **options), project.lines


def test_report_becomes_packages():
    report = {
        "install": [
            item("Jinja2", "2.10", requires=["Markup_Safe>=0.23", 'babel; extra == "i18n"']),
            item("MarkupSafe", "3.0", False, download_info={"url": "https://example.com/m.whl"}),
        ]
    }
    jinja2, markupsafe = parse_report(report)
    assert (jinja2.name, jinja2.direct, jinja2.needs) == ("jinja2", True, {"markup-safe"})
    assert (markupsafe.direct, markupsafe.url) == (False, "https://example.com/m.whl")


def test_dependencies_follow_extras_and_python_version():
    lines = ['a; extra == "x"', 'b; extra == "y"', 'c; python_version < "3.9"', "not valid!"]
    assert names_of(dependencies(lines, ["x"], "3.12")) == {"a"}
    assert names_of(dependencies(lines, [], "3.8")) == {"c"}


def test_pip_only_gets_a_cleaned_copy(write, pip_output):
    folder = write({"requirements.txt": "--no-binary :all:\n-e .\nidna==3.7 --hash=sha256:aa\n"})
    calls = pip_output([item("idna", "3.7")])
    scanner, lines = resolver(folder)
    scanner.resolve(lines)
    command, text = calls[0]
    assert text == "idna==3.7\n"
    assert "--only-binary=:all:" in command
    assert "-I" in command


def test_trusted_projects_may_use_source(write, pip_output):
    folder = write({"requirements.txt": "-e .\nidna\n"})
    calls = pip_output([item("idna")])
    scanner, lines = resolver(folder, allow_source=True)
    scanner.resolve(lines)
    command, text = calls[0]
    assert "--editable ." in text
    assert "--only-binary=:all:" not in command


def test_other_python_version_is_passed_on(write, pip_output):
    calls = pip_output([item("idna")])
    scanner, lines = resolver(write({"requirements.txt": "idna\n"}), python="3.9")
    scanner.resolve(lines)
    assert "--python-version=3.9" in calls[0][0]


def test_one_missing_package_does_not_stop_the_rest(write, world, monkeypatch):
    world.packages = {"idna": {"3.7": []}, "old": {"2.0": []}}
    scanner, lines = resolver(write({"requirements.txt": "idna\nold==1.0\nmade-up\n"}))
    result = scanner.resolve(lines)
    # The exact version is known even though it can't be installed, so it's still looked up.
    assert [(p.name, p.version) for p in result.packages] == [("idna", "3.7"), ("old", "1.0")]
    assert [(p.subject, p.reason) for p in result.problems] == [
        ("old==1.0", "old has no version that matches ==1.0."),
        ("made-up", "There is no package called made-up on PyPI. Check the spelling."),
    ]


def test_missing_indirect_package_is_traced_to_its_line(write, world, pip_output, monkeypatch):
    monkeypatch.undo()  # use the real run_pip with prepared output
    folder = write({"requirements.txt": "tool==1\nidna\n"})
    error = missing("gone>=1 (from tool)")
    calls = pip_output(error, [item("idna")])
    monkeypatch.setattr("weakestlink.resolve.new_session", lambda: world)
    scanner, lines = resolver(folder)
    result = scanner.resolve(lines)
    assert calls[1][1] == "idna\n"
    assert result.problems[0].subject == "tool==1"
    assert "It needs gone" in result.problems[0].reason


def test_conflicts_still_look_up_exact_versions(write, pip_output):
    folder = write({"requirements.txt": "a==1.0\nb\n"})
    pip_output("ERROR: Cannot install a and b because of conflicting dependencies")
    scanner, lines = resolver(folder)
    result = scanner.resolve(lines)
    assert [(p.name, p.version) for p in result.packages] == [("a", "1.0")]
    assert [problem.subject for problem in result.problems] == ["a==1.0", "b"]


def test_failure_without_any_lines_is_still_reported(write, pip_output):
    folder = write({"requirements.txt": "-e .\n"})
    pip_output("error: something broke")
    scanner, lines = resolver(folder, allow_source=True)
    result = scanner.resolve(lines)
    assert result.packages == []
    assert "something broke" in result.problems[0].reason


def test_scanned_folder_cannot_replace_pip(write):
    folder = write({"requirements.txt": "", "pip.py": "open('ran', 'w')"})
    scanner, lines = resolver(folder)
    assert scanner.resolve(lines).packages == []
    assert not (folder / "ran").exists()


def test_pip_errors_are_raised(write, pip_output):
    pip_output("ERROR: no")
    scanner, lines = resolver(write({"requirements.txt": "idna\n"}))
    with pytest.raises(ResolveError, match="no"):
        scanner.run_pip(lines)


@pytest.mark.parametrize(
    ("text", "expected"),
    [("a==1.0", "1.0"), ("a==1.*", None), ("a>=1.0", None), ("a", None), ("a===1.0", "1.0")],
)
def test_exact_version(text, expected):
    assert exact_version(Requirement(text)) == expected


def test_an_exact_version_is_not_replaced_by_one_that_comes_in_with_another(write, world):
    world.packages = {"app": {"1.0": ["old"]}, "old": {"2.0": []}}
    scanner, lines = resolver(write({"requirements.txt": "app\nold==1.0\n"}))
    packages = scanner.resolve(lines).packages
    assert [(package.name, package.version) for package in packages] == [
        ("app", "1.0"),
        ("old", "1.0"),
    ]


def test_pip_names_the_packages_behind_a_conflict():
    output = """
The conflict is caused by:
    The user requested werkzeug==2.0.0
    flask[async] 3.0.0 depends on Werkzeug>=3.0.0
    The user requested (constraint) Typing_Extensions<4.0

ERROR: Cannot install -r r.txt (line 3) because these package versions have conflicting dependencies.
"""
    assert blamed_packages(output) == {"werkzeug", "flask", "typing-extensions"}
    output = f"{missing('numpy==1.0')} (from pandas==2.0->-r r.txt (line 1))"
    assert blamed_packages(output) == {"numpy", "pandas"}
