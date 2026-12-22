"""Spot packages that may not be what the project's author meant to install.

Attackers upload packages with misspelled names, and with names that AI assistants tend to make
up, and wait for someone to install them. None of these checks prove anything, so they are
warnings and never findings.
"""

from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from functools import cache
from importlib.resources import files

import requests

from weakestlink.pypi import Listing, fetch_listing

NEW_PACKAGE_AGE = timedelta(days=30)
OFTEN_COPIED = 1000  # how many of the most popular packages to compare names with
SHORTEST_NAME = 5  # shorter names are too often one letter apart by chance


@cache
def popular_packages() -> tuple[str, ...]:
    """Return the most downloaded packages, most popular first."""
    text = files("weakestlink").joinpath("data/popular_packages.txt").read_text(encoding="utf-8")
    return tuple(line for line in text.splitlines() if line and not line.startswith("#"))


def check_names(
    session: requests.Session, names: Iterable[str], now: datetime | None = None
) -> list[str]:
    """Return a warning for each name that deserves a second look."""
    now = now or datetime.now(timezone.utc)
    # Well-known names are safe to skip, which leaves few to look up.
    unusual = sorted(set(names) - set(popular_packages()))

    def fetch(name: str) -> Listing | None:
        try:
            return fetch_listing(session, name, None)
        except (requests.RequestException, ValueError, KeyError):
            return None

    warnings = []
    with ThreadPoolExecutor(max_workers=8) as pool:
        for name, listing in zip(unusual, pool.map(fetch, unusual), strict=True):
            uploaded = listing.first_upload if listing else None
            if uploaded and now - uploaded < NEW_PACKAGE_AGE:
                days = (now - uploaded).days
                warnings.append(
                    f"{name} first appeared on PyPI {days} days ago. "
                    "Make sure it is the package you meant."
                )
            if original := lookalike(name):
                warnings.append(
                    f"{name} looks a lot like {original}, which is far more popular. "
                    "Check the spelling."
                )
    return warnings


def lookalike(name: str) -> str | None:
    """Return the popular package that this name is one typing mistake away from."""
    if len(name) < SHORTEST_NAME or name in popular_packages():
        return None
    for popular in popular_packages()[:OFTEN_COPIED]:
        if len(popular) >= SHORTEST_NAME and is_one_mistake_away(name, popular):
            return popular
    return None


def is_one_mistake_away(first: str, second: str) -> bool:
    """Say whether one letter was added, missed, changed or swapped with its neighbour."""
    if first == second or abs(len(first) - len(second)) > 1:
        return False
    start = 0
    while start < min(len(first), len(second)) and first[start] == second[start]:
        start += 1
    a, b = first[start:], second[start:]
    swapped = len(a) >= 2 and a[:2] == b[:2][::-1] and a[2:] == b[2:]
    return a[1:] == b or a == b[1:] or a[1:] == b[1:] or swapped
