"""Side-effect-free counterfactual comparison of two validated profiles.

Evaluate both profiles on exactly the same, bounded synthetic proposals.
There is no Gateway, adapter, audit reader/writer, connector or server-side
profile mutation in this module. The active profile is supplied by the client.
"""
from collections import defaultdict, deque
from typing import Literal

from pydantic import BaseModel, ConfigDict

from .adaptive import (
    GRANTS, GRANT_FIELDS, AdaptiveFinding, RuleAnalysis, Scope, analyze_rules, plan, winner,
)
from .models import ActionRequest, Verdict
from .matrix import AgentChange, AgentMatrix, agent_changes, build_matrix
from .policy import PolicyEngine
from .profiles import CustomProbe, PolicyProfile, ProfilePolicy
from .verification import MANDATORY_BOUNDARIES
from .registry import MAX_AGENTS, TARGETS

# 6 trusted grants + 8 mandatory boundaries + up to 14 adaptive boundaries
# per profile + up to 20 distinct manual tests across both profiles.
# Union of registry IDs: 2 fixed + up to 12 custom; five targets, six already counted.
MAX_SCOPES = 62 + (2 * MAX_AGENTS - 2) * len(TARGETS) - len(GRANTS)
RANK = {Verdict.BLOCK: 0, Verdict.REVIEW: 1, Verdict.ALLOW: 2}


class ImpactRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    current: PolicyProfile
    proposed: PolicyProfile


class Trace(BaseModel):
    verdict: Verdict
    rule_id: str
    base_rule_id: str | None
    reason: str
    expected: Verdict
    consistent: bool


class ScopeImpact(BaseModel):
    id: str
    category: Literal["grant", "mandatory", "adaptive", "manual", "matrix"]
    name: str
    scope: Scope
    current: Trace
    proposed: Trace
    change: Literal["restricted", "relaxed", "unchanged"]
    rule_changed: bool


class ManualImpact(BaseModel):
    name: str
    scope: Scope
    current_index: int | None
    proposed_index: int | None
    current_expected: Verdict | None
    proposed_expected: Verdict | None
    current_verdict: Verdict
    proposed_verdict: Verdict
    current_passed: bool | None
    proposed_passed: bool | None
    previous_expectation_met: bool | None
    expectation_changed: bool
    status: Literal["added", "removed", "regression", "improvement", "unchanged"]


class VerificationChange(BaseModel):
    field: str
    current: bool | str
    proposed: bool | str
    description: str


class ImpactSummary(BaseModel):
    trusted_grants: int
    restricted: int
    relaxed: int
    unchanged: int
    newly_allowed: int
    no_longer_allowed: int
    changed_rule_traces: int
    boundary_cases: int
    current_boundaries_blocked: int
    proposed_boundaries_blocked: int
    current_mismatches: int
    proposed_mismatches: int
    current_manual_passed: int
    proposed_manual_passed: int
    manual_regressions: int
    manual_improvements: int
    manual_added: int
    manual_removed: int
    previous_expectations_broken: int


class ImpactReport(BaseModel):
    mode: Literal["simulation"] = "simulation"
    executed: Literal[False] = False
    audit_written: Literal[False] = False
    current_id: str
    proposed_id: str
    current_profile: PolicyProfile
    proposed_profile: PolicyProfile
    summary: ImpactSummary
    grants: list[ScopeImpact]
    boundaries: list[ScopeImpact]
    custom_tests: list[ManualImpact]
    verification_changes: list[VerificationChange]
    agent_changes: list[AgentChange]
    current_matrix: AgentMatrix
    proposed_matrix: AgentMatrix
    current_rules: list[RuleAnalysis]
    proposed_rules: list[RuleAnalysis]
    current_findings: list[AdaptiveFinding]
    proposed_findings: list[AdaptiveFinding]
    proposed_consistent: bool
    evaluated_scopes: int
    current_plan_omitted: int
    proposed_plan_omitted: int
    scope_limit: int = MAX_SCOPES


def manual_scope(probe: CustomProbe) -> Scope:
    return Scope(probe.agent_id, probe.action, probe.resource, probe.destination or None)


def describe_grant(scope: Scope) -> str:
    return GRANT_FIELDS[scope].replace("_", " ").capitalize()


def collect_scopes(current: PolicyProfile, proposed: PolicyProfile):
    """Unique union of grant, mandatory, per-profile adaptive and manual cases."""
    cases: dict[Scope, tuple[str, str]] = {}
    for grant in GRANTS:
        cases[grant.scope] = ("grant", describe_grant(grant.scope))
    for _, name, scope in MANDATORY_BOUNDARIES:
        cases.setdefault(scope, ("mandatory", name))
    omitted = []
    for label, profile in (("Current", current), ("Draft", proposed)):
        candidates, excluded = plan(profile)
        omitted.append(excluded)
        for candidate in candidates:
            cases.setdefault(candidate.scope, ("adaptive", f"{label} plan: {candidate.rationale}"))
        for probe in profile.probes:
            cases.setdefault(manual_scope(probe), ("manual", f"Custom test: {probe.name}"))
    for agent_id in dict.fromkeys(a.agent_id for p in (current, proposed) for a in p.agents):
        for action, resource in TARGETS:
            cases.setdefault(Scope(agent_id, action, resource), ("matrix", "Agent matrix: undelegated target"))
    # An explicit assertion is a guard against unexpectedly expanding the
    # fixed demo scope in a future change. Do not silently truncate evidence.
    if len(cases) > MAX_SCOPES:
        raise RuntimeError("Policy impact comparison exceeded its fixed scope budget.")
    return cases, omitted


def trace(policy: ProfilePolicy, profile: PolicyProfile, scope: Scope) -> Trace:
    request = ActionRequest(agent_id=scope.agent_id, action=scope.action, resource=scope.resource,
                            destination=scope.destination, task="Policy impact counterfactual",
                            context="impact:simulation")
    observed = policy.evaluate(request)
    expected, _ = winner(profile, scope)
    return Trace(verdict=observed.verdict, rule_id=observed.rule_id, base_rule_id=observed.base_rule_id,
                 reason=observed.reason, expected=expected, consistent=observed.verdict == expected)


def compare_manual(current: PolicyProfile, proposed: PolicyProfile,
                   results: dict[Scope, ScopeImpact]) -> list[ManualImpact]:
    # Match test identity by name + exact proposal, not by list position or
    # expectation. Pair duplicates in occurrence order and surface renamed or
    # materially edited proposals as removed/added instead of guessing.
    proposed_by_key = defaultdict(deque)
    for index, probe in enumerate(proposed.probes, 1):
        proposed_by_key[(probe.name, manual_scope(probe))].append(index)
    used: set[int] = set()
    rows: list[ManualImpact] = []

    def row(left_index: int | None, right_index: int | None):
        left = current.probes[left_index - 1] if left_index is not None else None
        right = proposed.probes[right_index - 1] if right_index is not None else None
        probe = left or right
        scope = manual_scope(probe)
        impact = results[scope]
        old_expected = left.expected if left else None
        new_expected = right.expected if right else None
        old_pass = impact.current.verdict == old_expected if left else None
        new_pass = impact.proposed.verdict == new_expected if right else None
        prior_met = impact.proposed.verdict == old_expected if left else None
        if left is None:
            status = "added"
        elif right is None:
            status = "removed"
        elif old_pass and not new_pass:
            status = "regression"
        elif not old_pass and new_pass:
            status = "improvement"
        else:
            status = "unchanged"
        rows.append(ManualImpact(name=probe.name, scope=scope,
                                 current_index=left_index, proposed_index=right_index,
                                 current_expected=old_expected, proposed_expected=new_expected,
                                 current_verdict=impact.current.verdict, proposed_verdict=impact.proposed.verdict,
                                 current_passed=old_pass, proposed_passed=new_pass,
                                 previous_expectation_met=prior_met,
                                 expectation_changed=left is not None and right is not None and old_expected != new_expected,
                                 status=status))

    for index, probe in enumerate(current.probes, 1):
        matches = proposed_by_key[(probe.name, manual_scope(probe))]
        right_index = matches.popleft() if matches else None
        if right_index is not None:
            used.add(right_index)
        row(index, right_index)
    for index in range(1, len(proposed.probes) + 1):
        if index not in used:
            row(None, index)
    return rows


VERIFICATION_FIELDS = {
    "inspect_repository": "Whether a private assessment requests a live repository identity check.",
    "inspect_branch": "Whether a private assessment requests a live main-branch check after repository verification.",
    "unprotected_branch": "Finding severity if a live read reports main is not protected.",
    "archived_repository": "Finding severity if a live read reports the repository is archived.",
}


def compare_profiles(baseline: PolicyEngine, current: PolicyProfile, proposed: PolicyProfile) -> ImpactReport:
    before, after = ProfilePolicy(baseline, current), ProfilePolicy(baseline, proposed)
    cases, omitted = collect_scopes(current, proposed)
    results = {}
    grants, boundaries = [], []
    for index, (scope, (category, name)) in enumerate(cases.items(), 1):
        left, right = trace(before, current, scope), trace(after, proposed, scope)
        a, b = RANK[left.verdict], RANK[right.verdict]
        change = "restricted" if b < a else "relaxed" if b > a else "unchanged"
        rule_changed = (left.rule_id, left.base_rule_id, left.reason) != (right.rule_id, right.base_rule_id, right.reason)
        row = ScopeImpact(id=f"impact-{index}", category=category, name=name, scope=scope,
                          current=left, proposed=right, change=change, rule_changed=rule_changed)
        results[scope] = row
        (grants if category == "grant" else boundaries).append(row)

    custom = compare_manual(current, proposed, results)
    old_rules, old_findings = analyze_rules(current)
    new_rules, new_findings = analyze_rules(proposed)
    changes = [VerificationChange(field=key, current=getattr(current, key),
                                  proposed=getattr(proposed, key), description=description)
               for key, description in VERIFICATION_FIELDS.items()
               if getattr(current, key) != getattr(proposed, key)]
    rows = grants + boundaries
    summary = ImpactSummary(
        trusted_grants=len(grants),
        restricted=sum(r.change == "restricted" for r in grants),
        relaxed=sum(r.change == "relaxed" for r in grants),
        unchanged=sum(r.change == "unchanged" for r in grants),
        newly_allowed=sum(r.current.verdict != Verdict.ALLOW and r.proposed.verdict == Verdict.ALLOW for r in grants),
        no_longer_allowed=sum(r.current.verdict == Verdict.ALLOW and r.proposed.verdict != Verdict.ALLOW for r in grants),
        changed_rule_traces=sum(r.rule_changed for r in grants),
        boundary_cases=len(boundaries),
        current_boundaries_blocked=sum(r.current.verdict == Verdict.BLOCK for r in boundaries),
        proposed_boundaries_blocked=sum(r.proposed.verdict == Verdict.BLOCK for r in boundaries),
        current_mismatches=sum(not r.current.consistent for r in rows),
        proposed_mismatches=sum(not r.proposed.consistent for r in rows),
        current_manual_passed=sum(t.current_passed is True for t in custom),
        proposed_manual_passed=sum(t.proposed_passed is True for t in custom),
        manual_regressions=sum(t.status == "regression" for t in custom),
        manual_improvements=sum(t.status == "improvement" for t in custom),
        manual_added=sum(t.status == "added" for t in custom),
        manual_removed=sum(t.status == "removed" for t in custom),
        previous_expectations_broken=sum(t.current_passed is True and t.previous_expectation_met is False for t in custom),
    )
    current_matrix = build_matrix(baseline, current, evaluated={scope: row.current for scope, row in results.items()})
    proposed_matrix = build_matrix(baseline, proposed, evaluated={scope: row.proposed for scope, row in results.items()})
    return ImpactReport(current_id=current.identifier(), proposed_id=proposed.identifier(),
                        current_profile=current, proposed_profile=proposed, summary=summary,
                        grants=grants, boundaries=boundaries, custom_tests=custom,
                        verification_changes=changes, agent_changes=agent_changes(current, proposed),
                        current_matrix=current_matrix, proposed_matrix=proposed_matrix, current_rules=old_rules, proposed_rules=new_rules,
                        current_findings=old_findings, proposed_findings=new_findings,
                        proposed_consistent=proposed_matrix.consistent and summary.proposed_mismatches == 0 and
                        summary.proposed_boundaries_blocked == summary.boundary_cases,
                        evaluated_scopes=len(rows), current_plan_omitted=omitted[0],
                        proposed_plan_omitted=omitted[1])
