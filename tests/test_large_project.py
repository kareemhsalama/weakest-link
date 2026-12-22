"""The fix plan for a project with many pinned packages.

Small examples hide mistakes in the plan. Here, 48 packages have an exact version, 12 of them have
a flaw, and some can only be raised together with others.
"""

import pytest

from tests.test_plan import plan  # noqa: F401  (a fixture)

FLAWED = 12


@pytest.fixture
def large(world):
    """Every web package needs a matching core package. The other packages stand alone."""
    for number in range(FLAWED):
        web, core = f"web{number}", f"core{number}"
        world.packages[web] = {"1.0": [f"{core}<2"], "2.0": [f"{core}>=2"], "2.1": [f"{core}>=2"]}
        world.packages[core] = {"1.0": [], "1.5": [], "2.0": [], "3.0": []}
        world.add_flaw(f"CVE-{number}", web, fixed="2.0")
    for number in range(24):
        world.packages[f"other{number}"] = {"1.0": [], "1.1": [], "9.0": []}
    return world


@pytest.fixture
def pins(large):
    return "".join(f"{name}==1.0\n" for name in large.packages)


def test_only_lines_that_matter_are_changed(large, pins, plan):  # noqa: F811
    result = plan(pins)
    assert len(pins.splitlines()) == 48
    expected = {f"{kind}{number}" for kind in ("web", "core") for number in range(FLAWED)}
    assert {edit.name for edit in result.edits} == expected
    assert (result.before, result.remaining) == (FLAWED, [])


def test_no_edit_takes_the_credit_for_all_of_them(large, pins, plan):  # noqa: F811
    assert {edit.clears for edit in plan(pins).edits} == {None}


def test_one_stubborn_package_does_not_stop_the_others(large, pins, plan):  # noqa: F811
    # Nothing allows core0 to go up, so web0 can't be fixed.
    large.packages["blocker"] = {"1.0": ["core0<2"]}
    result = plan(pins + "blocker==1.0\n")
    assert [finding.package.name for finding in result.remaining] == ["web0"]
    assert len(result.edits) == 2 * (FLAWED - 1)
