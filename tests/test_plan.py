import pytest
from packaging.requirements import Requirement
from packaging.version import Version

from weakestlink.models import Finding, Package, RequirementLine
from weakestlink.osv import VulnerabilityDatabase
from weakestlink.plan import Planner, is_safer, raise_line
from weakestlink.requirements import read_project
from weakestlink.resolve import Resolver


@pytest.fixture
def plan(world, write):
    def run(text, accepted=(), urgency=None):
        folder = write({"requirements.txt": text})
        project = read_project(folder / "requirements.txt")
        resolver = Resolver(project)
        resolution = resolver.resolve(project.lines)
        planner = Planner(world, resolver, VulnerabilityDatabase(world), frozenset(accepted))
        names = {package.name: 0 for package in resolution.packages}
        return planner.plan(project.lines, resolution, urgency or names)

    return run


def changes(plan):
    return [(edit.before and edit.before.text, edit.after, edit.clears) for edit in plan.edits]


def test_two_lines_clear_everything(example, plan):
    result = plan("jinja2==2.10\nrequests==2.19.1\n", urgency={"jinja2": 0, "requests": 1})
    assert changes(result) == [
        ("jinja2==2.10", "jinja2==3.1.6", 1),
        ("requests==2.19.1", "requests==2.33.0", 3),
    ]
    assert (result.before, result.remaining) == (4, [])


def test_the_most_urgent_edit_comes_first(example, plan):
    # urllib3 is only cleared by raising requests, so its urgency counts for requests.
    result = plan("jinja2==2.10\nrequests==2.19.1\n", urgency={"urllib3": 0, "jinja2": 1})
    assert [edit.name for edit in result.edits] == ["requests", "jinja2"]


def test_a_parent_is_raised_even_if_it_has_no_flaw_itself(example, plan):
    del example.flaws["CVE-2"]
    result = plan("requests==2.19.1\n")
    assert [edit.name for edit in result.edits] == ["requests"]
    assert result.remaining == []


def test_a_line_that_already_allows_the_fix_stays(example, plan):
    result = plan("requests\njinja2==2.10\n")
    assert [edit.name for edit in result.edits] == ["jinja2"]


def test_pins_that_depend_on_each_other_move_together(example, plan):
    example.packages["requests"]["2.33.0"] = ["urllib3>=2"]
    result = plan("requests==2.19.1\nurllib3==1.23\n")
    assert [edit.after for edit in result.edits] == ["requests==2.33.0", "urllib3==2.8.0"]
    # Neither works alone, so there is no honest count for either.
    assert [edit.clears for edit in result.edits] == [None, None]
    assert result.remaining == []


def test_an_unaffected_pin_that_is_in_the_way_moves_too(world, plan):
    world.packages = {
        "app": {"1.0": ["shared<2"], "2.0": ["shared>=2"]},
        "other": {"1.0": ["shared<2"], "2.0": []},
        "shared": {"1.0": [], "2.0": []},
    }
    world.add_flaw("CVE-1", "app", fixed="2.0")
    result = plan("app==1.0\nother==1.0\n")
    assert [(edit.name, edit.after) for edit in result.edits] == [
        ("app", "app==2.0"),
        ("other", "other==2.0"),
    ]
    assert result.remaining == []


def test_a_new_line_is_added_when_nothing_else_helps(world, plan, monkeypatch):
    world.packages = {"app": {"1.0": ["lib"]}, "lib": {"1.0": [], "2.0": []}}
    world.add_flaw("CVE-1", "lib", fixed="2.0")
    # pip normally picks the newest version. Here it prefers the old one, unless told otherwise.
    real = world.run_pip

    def run(lines, constraints=()):
        names = {line.name for line in lines}
        old = () if constraints or "lib" in names else ("lib<2",)
        return real(lines, [*constraints, *old])

    monkeypatch.setattr(world, "run_pip", run)
    result = plan("app==1.0\n")
    assert changes(result) == [(None, "lib>=2.0", 1)]


def test_flaws_brought_in_by_the_fix_are_fixed_as_well(world, plan):
    world.packages = {
        "app": {"1.0": [], "2.0": ["helper==1.0"], "3.0": []},
        "helper": {"1.0": []},
    }
    world.add_flaw("CVE-1", "app", fixed="2.0")
    world.add_flaw("CVE-2", "helper")
    # 2.0 has no flaw of its own, but only swaps one flaw for another, so 3.0 is chosen.
    assert changes(plan("app==1.0\n")) == [("app==1.0", "app==3.0", 1)]


def test_an_upgrade_that_only_swaps_flaws_is_not_suggested(world, plan):
    world.packages = {"app": {"1.0": [], "2.0": ["helper"]}, "helper": {"1.0": []}}
    world.add_flaw("CVE-1", "app", fixed="2.0")
    world.add_flaw("CVE-2", "helper")
    result = plan("app==1.0\n")
    assert result.edits == []
    assert [finding.id for finding in result.remaining] == ["CVE-1"]


def test_a_version_without_flaws_is_preferred_to_the_listed_fix(world, plan):
    world.packages = {"app": {"1.0": [], "1.1": [], "1.2": []}}
    world.add_flaw("CVE-1", "app", fixed="1.1")
    world.add_flaw("CVE-2", "app", introduced="1.1", fixed="1.2")
    assert changes(plan("app==1.0\n")) == [("app==1.0", "app==1.2", 1)]


def test_an_unreadable_package_does_not_hide_an_upgrade(example, plan):
    # docopt has no usable download, so pip never gets as far as jinja2 while it is there.
    example.add_flaw("CVE-9", "docopt")
    result = plan("jinja2==2.10\ndocopt==0.6.2\n")
    assert changes(result) == [("jinja2==2.10", "jinja2==3.1.6", 1)]
    # Its own flaw hasn't gone away just because pip can't install it.
    assert [finding.id for finding in result.remaining] == ["CVE-9"]


def test_an_unreadable_pin_moves_if_the_new_versions_rule_it_out(world, plan):
    world.packages = {"app": {"1.0": [], "2.0": ["lib>=2"]}, "lib": {"2.0": []}}
    world.add_flaw("CVE-1", "app", fixed="2.0")
    result = plan("app==1.0\nlib==1.0\n")
    assert [edit.after for edit in result.edits] == ["app==2.0", "lib==2.0"]


def test_an_unreadable_pin_stays_if_nothing_rules_it_out(world, plan):
    world.packages = {"app": {"1.0": [], "2.0": ["lib"]}, "lib": {"2.0": []}}
    world.add_flaw("CVE-1", "app", fixed="2.0")
    assert [edit.after for edit in plan("app==1.0\nlib==1.0\n").edits] == ["app==2.0"]


def test_a_neighbour_stays_on_its_major_version_if_it_can(world, plan):
    world.packages = {
        "app": {"1.0": ["lib<1.5"], "2.0": ["lib>=1.5"]},
        "lib": {"1.0": [], "1.6": [], "2.0": []},
    }
    world.add_flaw("CVE-1", "app", fixed="2.0")
    result = plan("app==1.0\nlib==1.0\n")
    assert [edit.after for edit in result.edits] == ["app==2.0", "lib==1.6"]


def flaws(*severities):
    return [Finding(Package("a", "1"), "X", (), "", None, severity=s) for s in severities]


@pytest.mark.parametrize(
    ("after", "before", "safer"),
    [
        ([5.0], [5.0, 5.0], True),
        ([5.0], [5.0], False),
        ([9.8], [5.0, 5.0], False),  # one critical flaw is no better than two medium ones
        ([5.0], [9.8, 3.0], True),
        ([None], [5.0, 5.0], True),
    ],
)
def test_fewer_flaws_must_not_mean_worse_ones(after, before, safer):
    assert is_safer(flaws(*after), flaws(*before)) is safer


def test_no_fix_means_no_edits(world, plan):
    world.packages = {"app": {"1.0": [], "2.0": []}}
    world.add_flaw("CVE-1", "app")
    result = plan("app==1.0\n")
    assert result.edits == []
    assert [finding.id for finding in result.remaining] == ["CVE-1"]


def test_accepted_flaws_need_no_edit(example, plan):
    result = plan("jinja2==2.10\n", accepted=["CVE-1"])
    assert (result.edits, result.before, result.remaining) == ([], 0, [])


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("a==1.0", "a==2.5"),
        ("A[x]==1.0", "A[x]==2.5"),
        ("a", "a>=2.5"),
        ("a>=1.0,<3", "a<3,>=2.5"),  # a limit that still fits is kept
        ("a>=1.0,<2", "a>=2.5"),
        ("a~=2.0", "a>=2.5,~=2.0"),
        ("a==1.*", "a>=2.5"),
        ('a==1.0; python_version > "3"', 'a==2.5; python_version > "3"'),
    ],
)
def test_lines_keep_their_style(tmp_path, before, after):
    line = RequirementLine(Requirement(before), before, tmp_path, 1)
    assert Requirement(raise_line(line, Version("2.5")).text) == Requirement(after)
