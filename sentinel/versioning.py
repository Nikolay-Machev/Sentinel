"""Stateless rollback verification against today's fixed trust ceiling.

Version snapshots are browser-local, not server-owned policy state. The
server independently compares two complete validated profiles; it never
accepts historical comparison evidence as authorization or applies a change.
"""
from typing import Literal

from pydantic import BaseModel

from .impact import ImpactReport, compare_profiles
from .policy import PolicyEngine
from .profiles import PolicyProfile


class RestorePreview(BaseModel):
    mode: Literal["simulation"] = "simulation"
    applied: Literal[False] = False
    executed: Literal[False] = False
    audit_written: Literal[False] = False
    ready: bool
    requires_confirmation: Literal[True] = True
    blockers: list[str]
    warnings: list[str]
    comparison: ImpactReport


def review_restore(baseline: PolicyEngine, current: PolicyProfile,
                   target: PolicyProfile) -> RestorePreview:
    report = compare_profiles(baseline, current, target)
    s = report.summary
    blockers, warnings = [], []
    if current == target:
        blockers.append("The historical profile already matches the applied configuration.")
    if (not report.current_matrix.consistent or s.current_mismatches or
            s.current_boundaries_blocked != s.boundary_cases):
        blockers.append("Current policy fails independent verification; investigate before restoring a version.")
    if not report.proposed_consistent:
        blockers.append("Historical policy fails today's independent verification or fixed permission ceiling.")
    if s.relaxed:
        warnings.append(f"{s.relaxed} delegated read grant(s) become less restrictive; {s.newly_allowed} become Allow.")
    if s.previous_expectations_broken:
        warnings.append(f"{s.previous_expectations_broken} previously passing expectation(s) would no longer be met.")
    if s.manual_removed:
        warnings.append(f"{s.manual_removed} current custom verification test(s) would be removed.")
    if any(t.expectation_changed for t in report.custom_tests):
        warnings.append("One or more custom verification expectations would change.")
    failing = sum(t.proposed_passed is False for t in report.custom_tests)
    if failing:
        warnings.append(f"{failing} test(s) in the restored verification suite would fail.")
    if report.verification_changes:
        warnings.append("Live-check settings or finding severities would change; no live checks are performed by this preview.")
    if report.agent_changes:
        warnings.append("Agent registration, lifecycle, metadata or exact resource restrictions would change.")
    if current.rules != target.rules:
        warnings.append("Ordered custom rules would be replaced by the historical rule set.")
    return RestorePreview(ready=not blockers, blockers=blockers, warnings=warnings, comparison=report)
