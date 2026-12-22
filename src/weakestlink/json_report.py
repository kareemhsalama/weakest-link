"""Turn the result of a scan into JSON, for other programs to read."""

from dataclasses import asdict

from weakestlink.models import Finding, Package, Problem, RankedFinding
from weakestlink.plan import FixPlan
from weakestlink.scan import ScanResult


def to_json(result: ScanResult) -> dict:
    return {
        "file": result.project.path.name,
        "checked": "installed and fresh install" if result.environment else "fresh install",
        "python": result.python,
        "complete": result.complete,
        "fails": result.policy.fails(result.ranked),
        "packages": [_package(package) for package in result.packages],
        "findings": [
            {"rank": position, **_ranked(item)}
            for position, item in enumerate(result.ranked, start=1)
        ],
        "plan": _plan(result.plan) if result.plan else None,
        "accepted": [
            {**_finding(finding), "reason": risk.reason, "until": risk.until.isoformat()}
            for finding, risk in result.accepted
        ],
        "skipped_files": result.skipped,
        "accepted_unchecked": [
            {**_problem(problem), "accepted_because": risk.reason, "until": risk.until.isoformat()}
            for problem, risk in result.accepted_unchecked
        ],
        "not_checked": [_problem(problem) for problem in result.problems],
        "warnings": result.warnings,
        "notes": result.notes,
    }


def _package(package: Package) -> dict:
    # The download address is left out because a private index can put a password in it.
    return {"name": package.name, "version": package.version, "direct": package.direct}


def _finding(finding: Finding) -> dict:
    return {
        "package": _package(finding.package),
        "id": finding.id,
        "aliases": list(finding.aliases),
        "summary": finding.summary,
        "malicious": finding.malicious,
        "fixed_in": finding.fixed_in,
        "severity": finding.severity,
        "severity_vector": finding.vector,
        "weaknesses": list(finding.weaknesses),
        "link": finding.link,
    }


def _ranked(item: RankedFinding) -> dict:
    return {
        **_finding(item.finding),
        "known_exploited": item.known_exploited,
        "likelihood": item.likelihood,
        "usage": item.usage.usage.value,
        "used_in": item.usage.where or None,
    }


def _plan(plan: FixPlan) -> dict:
    return {
        "edits": [
            {
                "package": edit.name,
                "file": edit.before.file.name if edit.before else None,
                "line": edit.before.line if edit.before else None,
                "before": edit.before.text if edit.before else None,
                "after": edit.after,
                "clears": edit.clears,
                "from_version": edit.old_version or None,
                "to_version": edit.new_version or None,
                "big_jump": edit.is_big_jump,
            }
            for edit in plan.edits
        ],
        "vulnerabilities_before": plan.before,
        "vulnerabilities_after": len(plan.remaining),
        "needs_other_python": [asdict(limit) for limit in plan.python_limits],
        "remaining": [finding.id for finding in plan.remaining],
    }


def _problem(problem: Problem) -> dict:
    return {"subject": problem.subject, "reason": problem.reason}
