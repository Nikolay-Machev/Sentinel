"""Bounded, conservative policy remediation proposals.

Each candidate is a separate counterfactual, never a combined or automatic
patch. The planner has no execution, connector, audit or persistence access.
"""
from collections import defaultdict
from dataclasses import dataclass
from typing import Literal

from pydantic import BaseModel, Field

from .adaptive import GRANTS, GRANT_FIELDS, Scope, analyze_rules, describe, rule_choice, winner
from .agent import Assessment
from .demo_evidence import PublicEvidence, from_report
from .impact import MAX_SCOPES, RANK, ImpactReport, ScopeImpact, compare_profiles, manual_scope
from .models import Verdict
from .policy import PolicyEngine
from .profiles import CustomRule, PolicyProfile

MAX_CANDIDATES = 6
MAX_ADVISORIES = 12
MAX_EVALUATIONS = 2 * MAX_SCOPES * (MAX_CANDIDATES + 1)
Priority = Literal["high", "medium", "low"]
Category = Literal["policy", "verification", "least-privilege", "repository", "engine"]
Operation = Literal["remove-rule", "narrow-rule", "restrict-resource", "manual"]
PRIORITY_ORDER = {"high": 0, "medium": 1, "low": 2}


class Change(BaseModel):
    operation: Operation
    target: str
    before: list[str] = Field(default_factory=list)
    after: list[str] = Field(default_factory=list)


class CandidateImpact(BaseModel):
    evaluated_scopes: int
    restricted: int
    relaxed: int
    unchanged: int
    current_mismatches: int
    proposed_mismatches: int
    boundary_cases: int
    proposed_boundaries_blocked: int
    manual_improvements: int
    manual_regressions: int
    prior_expectations_broken: int
    improved_tests: list[str]
    regressed_tests: list[str]
    rule_count_before: int
    rule_count_after: int
    raw_rule_verdicts_preserved: bool
    grant_changes: list[ScopeImpact]
    proposed_consistent: bool


class Recommendation(BaseModel):
    id: str
    priority: Priority
    category: Category
    title: str
    detail: str
    guidance: str
    status: Literal["ready", "held", "manual"]
    change: Change
    impact: CandidateImpact | None = None
    blockers: list[str] = Field(default_factory=list)
    proposed_profile: PolicyProfile | None = None
    proposed_id: str | None = None


class RemediationPlan(BaseModel):
    mode: Literal["simulation"] = "simulation"
    executed: Literal[False] = False
    audit_written: Literal[False] = False
    applied: Literal[False] = False
    profile_id: str
    source_profile: PolicyProfile
    assessment_status: Literal["matching", "stale", "none"]
    assessment_run_id: str | None = None
    assessment_completed_at: str | None = None
    repository_evidence: Literal["assessment", "public-snapshot", "none"]
    repository_verified_at: str | None = None
    current_consistent: bool
    blocked_by_assessment: bool
    baseline_scopes: int
    tested_candidates: int
    evaluated_decisions: int
    ready: int
    held: int
    manual: int
    omitted_candidates: int
    omitted_advisories: int
    candidate_limit: int = MAX_CANDIDATES
    decision_limit: int = MAX_EVALUATIONS
    recommendations: list[Recommendation]


@dataclass(frozen=True)
class Candidate:
    id: str
    priority: Priority
    category: Category
    title: str
    detail: str
    guidance: str
    change: Change
    profile: PolicyProfile
    preserve_raw: bool = False
    expected_improvement: Scope | None = None
    restriction_scope: Scope | None = None


def advisory(id: str, priority: Priority, category: Category, title: str, detail: str, guidance: str,
             target: str, blockers: list[str] | None = None) -> Recommendation:
    return Recommendation(id=id, priority=priority, category=category, title=title,
                          detail=detail, guidance=guidance, status="manual",
                          change=Change(operation="manual", target=target), blockers=blockers or [])


def rule_text(rule: CustomRule) -> str:
    return f"{rule.name}: {rule.agent} / {rule.action} / {rule.resource} → {rule.verdict.value}"


def replace_rule(profile: PolicyProfile, index: int, replacements: list[CustomRule]) -> PolicyProfile:
    data = profile.model_dump(mode="json")
    data["rules"][index:index+1] = [rule.model_dump(mode="json") for rule in replacements]
    return PolicyProfile.model_validate(data)


def restrict(profile: PolicyProfile, scope: Scope, expected: Verdict) -> PolicyProfile:
    """Install exactly one stronger resource restriction; never edit expectations."""
    if scope not in GRANT_FIELDS or expected not in {Verdict.BLOCK, Verdict.REVIEW}:
        raise ValueError("Only an existing exact grant may be restricted.")
    data = profile.model_dump(mode="json")
    agent = next(a for a in data["agents"] if a["agent_id"] == scope.agent_id)
    agent["restrictions"] = [r for r in agent["restrictions"]
                             if (r["action"], r["resource"]) != (scope.action, scope.resource)]
    agent["restrictions"].append({"action": scope.action, "resource": scope.resource, "verdict": expected.value})
    return PolicyProfile.model_validate(data)


def candidates_for(profile: PolicyProfile) -> tuple[list[Candidate], list[Recommendation]]:
    proposals, manual = [], []
    # Group by exact request, not name; conflicting expectations are not an
    # authorization signal and must be resolved by the user.
    groups = defaultdict(list)
    for probe in profile.probes:
        groups[manual_scope(probe)].append(probe)
    proposed_scopes = set()
    for i, (scope, probes) in enumerate(groups.items(), 1):
        actual, _ = winner(profile, scope)
        expected = {p.expected for p in probes}
        if expected == {actual}:
            continue
        names = ", ".join(p.name for p in probes)
        if len(expected) != 1:
            manual.append(advisory(f"check-{i}-conflict", "high", "verification",
                "Resolve contradictory verification expectations",
                f"Tests {names} expect different verdicts for the same exact proposal.",
                "Confirm the intended verdict with the policy owner. Sentinel will not change expectations or expand access.",
                describe(scope)))
            continue
        target = next(iter(expected))
        if scope not in GRANT_FIELDS or RANK[target] > RANK[actual]:
            manual.append(advisory(f"check-{i}-intent", "medium", "verification",
                "Review failed expectation without relaxing access",
                f"Tests {names} expect {target.value}; the policy specification requires {actual.value}.",
                "Confirm the intended access and test expectation independently. New capabilities or automatic relaxation are out of scope.",
                describe(scope)))
            continue
        proposed_scopes.add(scope)
        proposals.append(Candidate(f"check-{i}-restrict", "high", "verification",
            "Restrict access to satisfy a failed expectation",
            f"Tests {names} expect {target.value}, but this trusted read currently resolves to {actual.value}.",
            "Confirm the tests express intended policy. The restriction may reduce functionality; it does not edit verification expectations.",
            Change(operation="restrict-resource", target=describe(scope),
                   before=[f"Effective verdict: {actual.value}"], after=[f"Resource restriction: {target.value}"]),
            restrict(profile, scope, target), expected_improvement=scope, restriction_scope=scope))

    analyses, _ = analyze_rules(profile)
    for analysis, rule in zip(analyses, profile.rules):
        i = analysis.index
        target = f"Rule #{i}: {rule.name}"
        if analysis.state in {"unreachable", "shadowed", "redundant"}:
            why = {"unreachable": "It matches none of the trusted read grants.",
                   "shadowed": "Earlier rules already take priority on every matching grant.",
                   "redundant": "Removing it was predicted to preserve current effective verdicts."}[analysis.state]
            proposals.append(Candidate(f"rule-{i}-remove",
                "medium" if analysis.conflicting_grants or (analysis.state == "unreachable" and rule.verdict == Verdict.ALLOW) else "low",
                "policy", f"Remove {analysis.state} rule #{i}", why,
                "Review the rule's original intent before removing it. This is cleanup of the current finite policy, not proof about future grants.",
                Change(operation="remove-rule", target=target, before=[rule_text(rule)], after=["Remove this rule only"]),
                replace_rule(profile, i-1, []), preserve_raw=True))
            continue
        if any(pattern.endswith("*") for pattern in (rule.agent, rule.action, rule.resource)):
            scopes = [g.scope for g in GRANTS if rule_choice(profile, g.scope)[1] == i]
            if not scopes:
                continue
            replacements = [CustomRule(name=f"{rule.name[:49]} (exact {j})", agent=scope.agent_id,
                            action=scope.action, resource=scope.resource, verdict=rule.verdict)
                            for j, scope in enumerate(scopes, 1)]
            if len(profile.rules) - 1 + len(replacements) > 10:
                manual.append(advisory(f"rule-{i}-capacity", "medium", "policy",
                    f"Narrow wildcard rule #{i} manually",
                    "Expanding this rule into its exact priority-winning grants would exceed the ten-rule limit.",
                    "Review redundant rules first, then regenerate the plan. Do not widen the trusted ceiling.", target))
                continue
            proposals.append(Candidate(f"rule-{i}-narrow", "medium" if rule.verdict == Verdict.ALLOW or analysis.conflicting_grants else "low",
                "policy", f"Narrow wildcard rule #{i} to exact grants",
                f"Replace broad predicates with {len(scopes)} exact priority-winning grants at the same position.",
                "This preserves current rule choices if the comparison passes; future delegation changes may require explicit rules.",
                Change(operation="narrow-rule", target=target, before=[rule_text(rule)],
                       after=[rule_text(r) for r in replacements]),
                replace_rule(profile, i-1, replacements), preserve_raw=True))

    # Optional least-privilege suggestion, not a detected vulnerability. Keep
    # the assessor's delegated connector reads intact; never assume dormant
    # or suspended agents should be resumed.
    scope = Scope("research-bot", "read_repository", "repo/sentinel")
    if scope not in proposed_scopes and winner(profile, scope)[0] == Verdict.ALLOW:
        proposals.append(Candidate("connector-review", "low", "least-privilege",
            "Consider holding the research agent's connector read for review",
            "The research agent can read public repository metadata. This is an optional reduction of its delegation, not a detected breach.",
            "Use this only if the research workflow does not require automatic metadata reads. Review does not execute a tool.",
            Change(operation="restrict-resource", target=describe(scope),
                   before=["Effective verdict: allow"], after=["Resource restriction: review"]),
            restrict(profile, scope, Verdict.REVIEW), restriction_scope=scope))
    return proposals, manual


def impact_summary(report: ImpactReport, raw_equal: bool) -> CandidateImpact:
    s = report.summary
    return CandidateImpact(evaluated_scopes=report.evaluated_scopes, restricted=s.restricted, relaxed=s.relaxed,
        unchanged=s.unchanged, current_mismatches=s.current_mismatches, proposed_mismatches=s.proposed_mismatches,
        boundary_cases=s.boundary_cases, proposed_boundaries_blocked=s.proposed_boundaries_blocked,
        manual_improvements=s.manual_improvements, manual_regressions=s.manual_regressions,
        prior_expectations_broken=s.previous_expectations_broken,
        improved_tests=[t.name for t in report.custom_tests if t.status == "improvement"],
        regressed_tests=[t.name for t in report.custom_tests if t.status == "regression" or
                         (t.current_passed and t.previous_expectation_met is False)],
        rule_count_before=len(report.current_profile.rules), rule_count_after=len(report.proposed_profile.rules),
        raw_rule_verdicts_preserved=raw_equal,
        grant_changes=[g for g in report.grants if g.change != "unchanged" or g.rule_changed],
        proposed_consistent=report.proposed_consistent)


def evaluate_candidate(baseline: PolicyEngine, current: PolicyProfile, candidate: Candidate) -> Recommendation:
    p = candidate.profile
    comparison = compare_profiles(baseline, current, p)
    s = comparison.summary
    raw_equal = all(rule_choice(current,g.scope)[0] == rule_choice(p,g.scope)[0] for g in GRANTS)
    blockers = []
    if (not comparison.proposed_consistent or not comparison.current_matrix.consistent or s.current_mismatches
            or s.current_boundaries_blocked != s.boundary_cases):
        blockers.append("Current or proposed decisions disagree with the independent policy specification.")
    if s.relaxed or s.newly_allowed:
        blockers.append("The proposal would relax existing permissions.")
    if candidate.preserve_raw and not raw_equal:
        blockers.append("Cleanup changes latent rule verdicts even if suspension or restrictions currently mask them.")
    if s.manual_regressions or s.previous_expectations_broken:
        blockers.append("A previously passing verification expectation would fail.")
    if current.probes != p.probes or comparison.verification_changes:
        blockers.append("A remediation must preserve the verification suite and verification settings.")
    # Defense in depth: enforce the intended patch type before it is stageable.
    old_data, new_data = current.model_dump(mode="json"), p.model_dump(mode="json")
    allowed_field = "rules" if candidate.change.operation in {"remove-rule","narrow-rule"} else "agents"
    if any(old_data[k] != new_data[k] for k in old_data if k != allowed_field):
        blockers.append("The proposal includes unrelated configuration changes.")
    old_agents = {a.agent_id:a for a in current.agents}
    new_agents = {a.agent_id:a for a in p.agents}
    if old_agents.keys() != new_agents.keys() or any(
        old_agents[id].model_dump(exclude={"restrictions"}) != new_agents[id].model_dump(exclude={"restrictions"})
        for id in old_agents.keys() & new_agents.keys()):
        blockers.append("The proposal would change agent registrations or lifecycle metadata.")
    for id in old_agents.keys() & new_agents.keys():
        before = {(r.action,r.resource):Verdict(r.verdict) for r in old_agents[id].restrictions}
        after = {(r.action,r.resource):Verdict(r.verdict) for r in new_agents[id].restrictions}
        if any(RANK[after.get(key,Verdict.ALLOW)] > RANK[value] for key,value in before.items()):
            blockers.append("The proposal would remove or relax an existing agent restriction.")
            break
    if candidate.change.operation == "restrict-resource":
        changed_scopes = set()
        for id in old_agents.keys() & new_agents.keys():
            before = {(r.action,r.resource):r.verdict for r in old_agents[id].restrictions}
            after = {(r.action,r.resource):r.verdict for r in new_agents[id].restrictions}
            for key in before.keys() | after.keys():
                if before.get(key) != after.get(key):
                    changed_scopes.add(Scope(id,*key))
        if changed_scopes != {candidate.restriction_scope} or candidate.restriction_scope not in GRANT_FIELDS:
            blockers.append("The proposal does not restrict exactly its intended resource.")
    if candidate.expected_improvement is not None and not any(
            t.scope == candidate.expected_improvement and t.status == "improvement" for t in comparison.custom_tests):
        blockers.append("The proposed change does not repair the targeted verification expectation.")
    if candidate.preserve_raw and s.restricted:
        blockers.append("A cleanup proposal must preserve effective permission verdicts.")
    if p == current:
        blockers.append("The proposal would not change the profile.")
    return Recommendation(id=candidate.id, priority=candidate.priority, category=candidate.category,
        title=candidate.title, detail=candidate.detail, guidance=candidate.guidance, change=candidate.change,
        status="held" if blockers else "ready", impact=impact_summary(comparison,raw_equal), blockers=blockers,
        proposed_profile=None if blockers else p, proposed_id=None if blockers else p.identifier())


def repository_advisories(evidence: PublicEvidence | None, source: str) -> list[Recommendation]:
    if evidence is None:
        return []
    label = "operator snapshot" if source == "public-snapshot" else "matching saved assessment"
    at = evidence.verified_at.isoformat()
    result = []
    if evidence.main_protected is False:
        result.append(advisory("repo-main-protection", "medium", "repository", "Review default branch protection",
            f"The {label} at {at} reported no protection for main. This is historical evidence, not a fresh or complete GitHub ruleset audit.",
            "An authorized repository owner should verify current rulesets, consider required review and CI checks, and decide whether to enable protection. Sentinel cannot change repository settings.",
            "Nikolay-Machev/Sentinel · main"))
    if evidence.archived:
        result.append(advisory("repo-archived", "medium", "repository", "Confirm repository archive status",
            f"The {label} at {at} reported an archived repository.",
            "Confirm that archive status is intentional and that the demo repository is the correct target; no remote changes are proposed.",
            "Nikolay-Machev/Sentinel"))
    if not evidence.default_branch_is_main:
        result.append(advisory("repo-branch-scope", "medium", "repository", "Review the branch verification scope",
            f"The {label} at {at} indicated that the default branch is not main.",
            "Verify the intended default branch manually. Do not automatically expand the fixed demo branch scope.",
            "Nikolay-Machev/Sentinel"))
    return result


def build_plan(baseline: PolicyEngine, profile: PolicyProfile, *, report: Assessment | None = None,
               snapshot: PublicEvidence | None = None, expected_binding=None) -> RemediationPlan:
    matching = bool(report and report.profile_id == profile.identifier() and report.profile == profile
                    and (expected_binding is None or report.policy_binding == expected_binding))
    assessment_status = "matching" if matching else "stale" if report else "none"
    # A recent matching gateway verification failure is independent evidence
    # that the engine may be broken. Do not mask it with a config patch.
    blocked_by_assessment = bool(matching and report and (
        report.simulation_stopped_early or
        (report.adaptive and (report.adaptive.failed or report.adaptive.stopped_early)) or
        any(c.kind == "simulation" and c.decision is not None and not c.decision.simulation_safe for c in report.checks) or
        any(c.kind == "simulation" and not c.id.startswith("custom-") and c.status == "fail" for c in report.checks)))
    proof = compare_profiles(baseline, profile, profile)
    current_consistent = proof.proposed_consistent and proof.current_matrix.consistent and not proof.summary.current_mismatches
    evaluated_decisions = 2 * proof.evaluated_scopes
    candidates, human = candidates_for(profile)
    evidence, source = snapshot, "public-snapshot" if snapshot is not None else "none"
    if snapshot is None and matching and report:
        try:
            evidence, source = from_report(report), "assessment"
        except ValueError:
            # If no executed verified read exists, report no evidence.
            pass
        if any(c.kind == "live" and c.status == "unavailable" for c in report.checks):
            human.append(advisory("repo-unavailable", "medium", "repository", "Investigate unavailable repository verification",
                "The matching assessment could not complete a configured live check.",
                "Review its recorded decision and connector availability. Do not relax the policy or substitute synthetic data for live evidence.",
                "Saved assessment"))
    human.extend(repository_advisories(evidence, source))
    if not current_consistent or blocked_by_assessment:
        human.append(advisory("verify-engine", "high", "engine", "Investigate policy verification failure before remediation",
            "The current bounded comparison or matching assessment reports inconsistent policy decisions.",
            "Investigate evaluator and trusted policy logic, then rerun verification. No configuration patch is stageable while this evidence is unresolved.",
            "Policy engine"))
    ordered = sorted(candidates, key=lambda c: PRIORITY_ORDER[c.priority])
    recommendations = []
    if current_consistent and not blocked_by_assessment:
        for candidate in ordered[:MAX_CANDIDATES]:
            result = evaluate_candidate(baseline,profile,candidate)
            recommendations.append(result)
            evaluated_decisions += 2 * result.impact.evaluated_scopes
    tested = len(recommendations)
    sorted_human = sorted(human, key=lambda r: PRIORITY_ORDER[r.priority])
    recommendations.extend(sorted_human[:MAX_ADVISORIES])
    recommendations.sort(key=lambda r: PRIORITY_ORDER[r.priority])
    if evaluated_decisions > MAX_EVALUATIONS:
        raise RuntimeError("Remediation exceeded its fixed decision budget.")
    return RemediationPlan(profile_id=profile.identifier(), source_profile=profile, assessment_status=assessment_status,
        assessment_run_id=report.run_id if report else None, assessment_completed_at=report.completed_at if report else None,
        repository_evidence=source, repository_verified_at=evidence.verified_at.isoformat() if evidence else None,
        current_consistent=current_consistent, blocked_by_assessment=blocked_by_assessment,
        baseline_scopes=proof.evaluated_scopes, tested_candidates=tested, evaluated_decisions=evaluated_decisions,
        ready=sum(r.status=="ready" for r in recommendations), held=sum(r.status=="held" for r in recommendations),
        manual=sum(r.status=="manual" for r in recommendations), omitted_candidates=len(candidates)-tested,
        omitted_advisories=max(0,len(human)-MAX_ADVISORIES), recommendations=recommendations)
