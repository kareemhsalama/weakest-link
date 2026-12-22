from datetime import datetime, timezone

import pytest

from weakestlink.pypi import parse_listing
from weakestlink.suspicious import check_names, is_one_mistake_away, lookalike

NOW = datetime(2026, 12, 22, tzinfo=timezone.utc)


@pytest.mark.parametrize(
    ("first", "second", "expected"),
    [
        ("reqeusts", "requests", True),  # swapped
        ("request", "requests", True),  # missing
        ("requestss", "requests", True),  # added
        ("requezts", "requests", True),  # changed
        ("requests", "requests", False),
        ("reqests2", "requests", False),
        ("flask", "requests", False),
    ],
)
def test_one_mistake(first, second, expected):
    assert is_one_mistake_away(first, second) is expected
    assert is_one_mistake_away(second, first) is expected


def test_only_unknown_names_are_lookalikes():
    assert lookalike("reqeusts") == "requests"
    assert lookalike("requests") is None
    assert lookalike("sixx") is None  # too short to tell


def test_new_and_misspelled_packages_get_a_warning(world):
    world.packages = {"brand-new-thing": {"1.0": []}, "requests": {"1.0": []}}
    world.uploaded = "2026-12-20T00:00:00.000000Z"
    warnings = check_names(world, ["brand-new-thing", "reqeusts", "requests"], NOW)
    assert len(warnings) == 2
    assert "first appeared on PyPI 2 days ago" in warnings[0]
    assert "looks a lot like requests" in warnings[1]


def test_listing_separates_what_can_be_installed():
    def file(name, kind="bdist_wheel", **extra):
        uploaded = "2020-01-01T00:00:00Z"
        return {"packagetype": kind, "filename": name, "upload_time_iso_8601": uploaded, **extra}

    listing = parse_listing(
        {
            "1.0": [file("a-1.0.tar.gz", "sdist")],
            "1.1": [file("a-1.1-cp27-cp27m-win32.whl")],
            "1.2": [file("a-1.2-py3-none-any.whl", requires_python="<3")],
            "1.3": [file("a-1.3-py3-none-any.whl", yanked=True)],
            "1.4": [file("a-1.4-py3-none-any.whl")],
            "2.0rc1": [file("a-2.0rc1-py3-none-any.whl")],
            "not a version": [],
        },
        python="3.12",
    )
    assert [str(version) for version in listing.installable] == ["1.4"]
    assert "1.0" not in map(str, listing.prebuilt)
    assert len(listing.versions) == 6
