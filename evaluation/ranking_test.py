"""Test whether the ranking would have put real attacks near the top before they were known.

For every Python flaw on CISA's list of known attacks, go back to the day before it was added.
Rank it against a random sample of other Python flaws, using the attack likelihoods published on
that day, and see how close to the top it lands. The same is done for a plain sort by severity,
which is what many tools do.

Known attacks and package usage are left out on purpose. The first is the answer being predicted,
and the second needs a real project.

Run it with: python evaluation/ranking_test.py
"""

import io
import json
import random
import statistics
import zipfile
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import date, timedelta
from functools import partial

import requests

from weakestlink.http import TIMEOUT, new_session
from weakestlink.models import Package
from weakestlink.osv import MALICIOUS_PREFIX, group_aliases, to_finding
from weakestlink.rank import risk_key
from weakestlink.signals import KEV_URL, fetch_attack_likelihood

OSV_EXPORT = "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip"
SAMPLE_SIZE = 400  # flaws to compare each attacked one with
SEEDS = range(2026, 2031)  # one random sample for each, and the same ones on every run


@dataclass(frozen=True)
class Flaw:
    cve: str
    published: str
    severity: float | None


@dataclass(frozen=True)
class Order:
    """One way to rank flaws. Lower keys come first."""

    name: str
    key: Callable[[Flaw, float | None], tuple]


ORDERS = [
    Order(
        "Weakest Link",
        lambda flaw, likelihood: (
            *risk_key(likelihood, flaw.severity),
            -(likelihood or 0),
            -(flaw.severity or 0),
        ),
    ),
    Order("Severity only", lambda flaw, likelihood: (-(flaw.severity or 0),)),
    Order("Likelihood only", lambda flaw, likelihood: (-(likelihood or 0),)),
]


def load_flaws(session: requests.Session) -> dict[str, Flaw]:
    """Download every known flaw in a Python package."""
    response = session.get(OSV_EXPORT, timeout=TIMEOUT)
    response.raise_for_status()
    records = []
    with zipfile.ZipFile(io.BytesIO(response.content)) as archive:
        for name in archive.namelist():
            if not name.startswith(MALICIOUS_PREFIX):
                record = json.loads(archive.read(name))
                if "withdrawn" not in record:
                    records.append(record)
    by_cve: dict[str, list[dict]] = {}
    for record in records:
        for name in (record["id"], *record.get("aliases", [])):
            if name.startswith("CVE-"):
                by_cve.setdefault(name, []).append(record)
    flaws = {}
    for cve, group in by_cve.items():
        merged = [record for part in group_aliases(group) for record in part]
        published = min(record["published"][:10] for record in merged)
        severity = to_finding(Package("any", "0"), merged).severity
        flaws[cve] = Flaw(cve, published, severity)
    return flaws


def position(
    target: Flaw, others: list[Flaw], likelihoods: dict[str, float], order: Order
) -> float:
    """Return the share of the other flaws ranked above the target. Ties count as half."""
    own = order.key(target, likelihoods.get(target.cve))
    keys = [order.key(flaw, likelihoods.get(flaw.cve)) for flaw in others]
    return sum(1.0 if key < own else 0.5 if key == own else 0.0 for key in keys) / len(keys)


def main() -> None:
    session = new_session()
    flaws = load_flaws(session)
    listed = session.get(KEV_URL, timeout=TIMEOUT).json()["vulnerabilities"]
    attacked = {entry["cveID"]: entry["dateAdded"] for entry in listed if entry["cveID"] in flaws}

    def test(item: tuple[str, str], seed: int) -> tuple[str, str, float | None, list[float]] | None:
        cve, added = item
        day = (date.fromisoformat(added) - timedelta(days=1)).isoformat()
        if flaws[cve].published > day:
            return None  # nobody could have ranked it yet
        known = sorted(c for c, f in flaws.items() if f.published <= day and c not in attacked)
        sample = random.Random(f"{seed}{cve}").sample(known, min(SAMPLE_SIZE, len(known)))
        likelihoods = fetch_attack_likelihood(session, [cve, *sample], date=day)
        others = [flaws[c] for c in sample]
        places = [position(flaws[cve], others, likelihoods, order) for order in ORDERS]
        return cve, day, likelihoods.get(cve), places

    ordered = sorted(attacked.items(), key=lambda pair: pair[1])
    names = [order.name for order in ORDERS]
    print(f"{len(flaws)} Python flaws, {len(attacked)} known to be attacked")
    for seed in SEEDS:
        with ThreadPoolExecutor(max_workers=6) as pool:
            results = [result for result in pool.map(partial(test, seed=seed), ordered) if result]
        if seed == SEEDS[0]:
            print_flaws(results, names)
        print(f"\nSample {seed}, {len(results)} flaws tested")
        for index, name in enumerate(names):
            places = [result[3][index] for result in results]
            near_top = sum(place <= 0.10 for place in places)
            print(
                f"{name}: middle result top {statistics.median(places):.0%}, "
                f"{near_top} of {len(places)} in the top 10%, worst top {max(places):.0%}"
            )


def print_flaws(results: list[tuple], names: list[str]) -> None:
    """Print where each flaw landed, as a Markdown table."""
    print(f"\n| Flaw | Day tested | Likelihood that day | {' | '.join(names)} |")
    print("| --- | --- | --- |" + " --- |" * len(names))
    for cve, day, likelihood, places in results:
        chance = "not scored yet" if likelihood is None else f"{likelihood:.1%}"
        print(f"| {cve} | {day} | {chance} | {' | '.join(f'top {p:.0%}' for p in places)} |")


if __name__ == "__main__":
    main()
