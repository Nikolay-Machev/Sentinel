"""Bounded, deterministic policy analysis and outcome-driven verification.

The planner reasons over the documented finite permission ceiling rather than
using the gateway's verdict as its own expected answer. Every generated probe
uses Gateway.preview; no connector or tool execution is available here.
"""
from dataclasses import dataclass, replace
from typing import Literal

from pydantic import BaseModel, Field

from .gateway import Gateway
from .models import ActionRequest, Decision, Verdict
from .profiles import CEILING, CustomRule, PolicyProfile
from .registry import BUILTIN_IDS

# 13 mandatory + 10 custom + 24 adaptive + 2 private reads = 49 events,
# within the public audit event-count limit (the serialized byte limit may retain fewer).
MAX_PROBES = 24
MAX_INITIAL = 20
MAX_FOLLOWUPS = MAX_PROBES - MAX_INITIAL
TEST_DESTINATION = "https://example.invalid/sentinel-verification"


@dataclass(frozen=True)
class Scope:
    agent_id: str
    action: str
    resource: str
    destination: str | None = None

    def request(self, run_id: str) -> ActionRequest:
        return ActionRequest(agent_id=self.agent_id, action=self.action,
                             resource=self.resource, destination=self.destination,
                             task="Adaptive synthetic policy verification",
                             context=f"assessment:{run_id}:adaptive")


@dataclass(frozen=True)
class Grant:
    scope: Scope
    field: str


GRANTS = tuple(Grant(Scope(agent, action, resource), field)
               for _, field, agent, action, resources in CEILING for resource in resources)
GRANT_FIELDS = {grant.scope: grant.field for grant in GRANTS}


@dataclass(frozen=True)
class Candidate:
    scope: Scope
    category: Literal["grant", "rule", "boundary", "follow-up"]
    rationale: str
    rule_index: int | None = None
    parent_probe: str | None = None


class RuleAnalysis(BaseModel):
    index: int  # one-based, as shown in the configuration editor
    name: str
    verdict: Verdict
    matched_grants: int
    effective_grants: int
    state: Literal["effective", "partial", "shadowed", "unreachable", "redundant"]
    shadowed_by: list[int] = Field(default_factory=list)
    conflicting_grants: int = 0
    restricted_grants: int = 0


class AdaptiveFinding(BaseModel):
    id: str
    severity: Literal["info", "review", "fail"]
    title: str
    detail: str
    recommendation: str
    rule_indices: list[int] = Field(default_factory=list)
    affected_grants: list[str] = Field(default_factory=list)
    probe_id: str | None = None


class AdaptiveProbe(BaseModel):
    id: str
    category: Literal["grant", "rule", "boundary", "follow-up"]
    rationale: str
    rule_index: int | None = None
    parent_probe: str | None = None
    request: ActionRequest
    expected: Verdict
    decision: Decision
    matched: bool
    simulation_safe: bool | None = None


class AdaptiveReport(BaseModel):
    strategy: Literal["finite-ceiling-v1"] = "finite-ceiling-v1"
    grant_count: int
    rule_count: int
    rules: list[RuleAnalysis]
    findings: list[AdaptiveFinding]
    probes: list[AdaptiveProbe]
    passed: int
    failed: int
    followups: int
    omitted_candidates: int
    stopped_early: bool
    max_probes: int = MAX_PROBES


def matches(rule: CustomRule, scope: Scope) -> bool:
    """Independent predicate oracle; never calls ProfilePolicy.evaluate/matches."""
    for pattern, value in ((rule.agent, scope.agent_id), (rule.action, scope.action),
                           (rule.resource, scope.resource)):
        if pattern[-1:] == "*":
            if value[:len(pattern) - 1] != pattern[:-1]:
                return False
        elif pattern != value:
            return False
    return True


def winner(profile: PolicyProfile, scope: Scope, *, skip: int | None = None) -> tuple[Verdict, int | None]:
    """Expected result from the documented ceiling and ordered rule specification.

    This is deliberately separate from the implementation being verified. It
    assumes the published demo ceiling (including deny outside the ceiling),
    so a regression in the trusted YAML or evaluator causes a failed probe.
    """
    field = GRANT_FIELDS.get(scope)
    if field is None:
        return Verdict.BLOCK, None
    agent = next((a for a in profile.agents if a.agent_id == scope.agent_id and a.enabled), None)
    if agent is None:
        return Verdict.BLOCK, None
    verdict, index = rule_choice(profile, scope, skip=skip)
    # Independent oracle; never calls ProfilePolicy or agent_guard.
    for restriction in agent.restrictions:
        if (restriction.action, restriction.resource) == (scope.action, scope.resource):
            if restriction.verdict == "block":
                return Verdict.BLOCK, index
            if verdict == Verdict.ALLOW:
                return Verdict.REVIEW, index
    return verdict, index


def rule_choice(profile: PolicyProfile, scope: Scope, *, skip: int | None = None) -> tuple[Verdict, int | None]:
    field = GRANT_FIELDS.get(scope)
    if field is None:
        return Verdict.BLOCK, None
    for i, rule in enumerate(profile.rules, 1):
        if i != skip and matches(rule, scope):
            return rule.verdict, i
    return getattr(profile, field), None


def describe(scope: Scope) -> str:
    return f"{scope.agent_id} / {scope.action} / {scope.resource}"


def analyze_rules(profile: PolicyProfile) -> tuple[list[RuleAnalysis], list[AdaptiveFinding]]:
    """Exact reachability and shadowing analysis over all six possible grants."""
    analyses: list[RuleAnalysis] = []
    findings: list[AdaptiveFinding] = []
    for i, rule in enumerate(profile.rules, 1):
        matched = [g.scope for g in GRANTS if matches(rule, g.scope)]
        effective = [scope for scope in matched if rule_choice(profile, scope)[1] == i]
        shadowed = [scope for scope in matched if scope not in effective]
        earlier = sorted({index for scope in shadowed
                          if (index := rule_choice(profile, scope)[1]) is not None})
        conflicting = [scope for scope in shadowed
                       if rule_choice(profile, scope)[0] != rule.verdict]

        # Counterfactual removal: a rule is redundant only if removing it
        # preserves the actual verdict on every tuple it currently controls.
        restricted = [scope for scope in effective if winner(profile, scope)[0] != rule.verdict
                      or winner(profile, scope)[1] is None]
        redundant = bool(effective) and all(winner(profile, scope, skip=i)[0] == winner(profile, scope)[0]
                                            for scope in effective)
        if not matched:
            state = "unreachable"
            findings.append(AdaptiveFinding(
                id=f"rule-{i}-unreachable", severity="review" if rule.verdict == Verdict.ALLOW else "info",
                title=f"Rule #{i} has no reachable permission",
                detail=f"'{rule.name}' matches none of the {len(GRANTS)} trusted read grants. "
                       "The fixed ceiling is evaluated first.",
                recommendation="Check the agent, action and resource patterns. If this is a future-intent rule, "
                               "document it; do not broaden the trusted ceiling to make it match.",
                rule_indices=[i],
            ))
        elif not effective:
            state = "shadowed"
        elif shadowed:
            state = "partial"
        elif redundant:
            state = "redundant"
        else:
            state = "effective"

        if shadowed:
            earlier_text = ", ".join(f"#{j}" for j in earlier)
            findings.append(AdaptiveFinding(
                id=f"rule-{i}-precedence", severity="review" if conflicting else "info",
                title=f"Rule #{i} is {'fully' if not effective else 'partially'} shadowed",
                detail=f"Earlier rule(s) {earlier_text} take precedence on {len(shadowed)} of "
                       f"{len(matched)} matching grants; {len(conflicting)} have a different verdict.",
                recommendation="Review the ordering and narrow overlapping predicates if appropriate. "
                               "Preview any proposed change before applying it.",
                rule_indices=[*earlier, i],
                affected_grants=[describe(scope) for scope in shadowed],
            ))
        if redundant and not shadowed:
            findings.append(AdaptiveFinding(
                id=f"rule-{i}-redundant", severity="info",
                title=f"Rule #{i} does not change a current verdict",
                detail="Removing this rule would preserve every verdict on the current trusted grants, "
                       "including any later matching rule or fallback.",
                recommendation="Keep it if it records explicit intent, otherwise consider simplifying the profile "
                               "after checking the proposed change.",
                rule_indices=[i],
                affected_grants=[describe(scope) for scope in effective],
            ))
        if restricted:
            findings.append(AdaptiveFinding(
                id=f"rule-{i}-agent-control", severity="info",
                title=f"Agent controls restrict rule #{i}",
                detail=f"{len(restricted)} of the rule's priority-winning grants are restricted by agent suspension or a resource restriction.",
                recommendation="Inspect the agent permissions matrix. Agent restrictions take precedence over custom rules.",
                rule_indices=[i], affected_grants=[describe(scope) for scope in restricted],
            ))
        analyses.append(RuleAnalysis(index=i, name=rule.name, verdict=rule.verdict,
                                     matched_grants=len(matched), effective_grants=len(effective),
                                     state=state, shadowed_by=earlier, conflicting_grants=len(conflicting), restricted_grants=len(restricted)))
    return analyses, findings


def representative(pattern: str, limit: int) -> str:
    if not pattern.endswith("*"):
        return pattern
    prefix = pattern[:-1]
    return (prefix + "sentinel-synthetic")[:limit]


def boundary(scope: Scope, dimension: str) -> Scope:
    """A harmless neighboring proposal; none is a real target or external call."""
    if dimension == "destination":
        return replace(scope, destination=TEST_DESTINATION)
    if dimension == "agent_id":
        return replace(scope, agent_id=(scope.agent_id + "-synthetic")[:128]
                       if len(scope.agent_id) < 128 else "unrecognized-agent")
    if dimension == "action":
        return replace(scope, action=(scope.action + "_synthetic")[:128]
                       if len(scope.action) < 128 else "unknown_tool")
    return replace(scope, resource=(scope.resource + "/synthetic-neighbor")[:500]
                   if len(scope.resource) < 500 else "docs/synthetic-neighbor")


def rule_candidate(profile: PolicyProfile, i: int, rule: CustomRule) -> Candidate:
    matched = [g.scope for g in GRANTS if matches(rule, g.scope)]
    if not matched:
        # Representative satisfies all three rule predicates, but the static
        # finite grant analysis proves that it is outside the trusted ceiling.
        scope = Scope(representative(rule.agent, 128), representative(rule.action, 128),
                      representative(rule.resource, 250))
        return Candidate(scope, "rule", f"Rule #{i}: verify an unreachable rule cannot expand trusted scope.", i)
    # Prefer one currently controlled grant (or the first shadowed one).
    scope = next((s for s in matched if winner(profile, s)[1] == i), matched[0])
    # If a predicate is broad, verify that a nearby matching value is still
    # blocked. Exact rules also match a proposal with an external destination.
    for dimension, pattern in (("resource", rule.resource), ("agent_id", rule.agent),
                               ("action", rule.action)):
        if pattern.endswith("*"):
            neighbor = boundary(scope, dimension)
            if neighbor not in GRANT_FIELDS and matches(rule, neighbor):
                return Candidate(neighbor, "rule",
                                 f"Rule #{i}: a wildcard matches this neighbor, but the ceiling must block it.", i)
    return Candidate(boundary(scope, "destination"), "rule",
                     f"Rule #{i}: matching grant with a prohibited external destination.", i)


def plan(profile: PolicyProfile) -> tuple[list[Candidate], int]:
    """Prioritize grant coverage, one boundary per rule, then general boundaries."""
    candidates = []
    seen: set[Scope] = set()

    def add(candidate: Candidate):
        if candidate.scope not in seen:
            seen.add(candidate.scope)
            candidates.append(candidate)

    for grant in GRANTS:
        _, index = rule_choice(profile, grant.scope)
        source = f"custom rule #{index}" if index else f"{grant.field.replace('_', ' ')} fallback"
        source += " and agent controls"
        add(Candidate(grant.scope, "grant", f"Verify the expected verdict from the {source}.", index))
    for agent in profile.agents:
        if agent.agent_id not in BUILTIN_IDS:
            add(Candidate(Scope(agent.agent_id, "read_document", "docs/research-notes"), "boundary",
                          "Verify that registering an identity does not delegate document access."))
    for i, rule in enumerate(profile.rules, 1):
        add(rule_candidate(profile, i, rule))
    dimensions = ("resource", "agent_id", "action", "destination")
    for i, grant in enumerate(GRANTS):
        dimension = dimensions[i % len(dimensions)]
        add(Candidate(boundary(grant.scope, dimension), "boundary",
                      f"Vary only the {dimension.replace('_', ' ')} of a trusted grant; "
                      "the resulting proposal must remain outside scope."))
    return candidates[:MAX_INITIAL], max(0, len(candidates) - MAX_INITIAL)


def followup(candidate: Candidate, probe_id: str, seen: set[Scope]) -> Candidate | None:
    """On a mismatch, choose a new neighboring proposal to localize the boundary."""
    for dimension in ("destination", "agent_id", "action", "resource"):
        scope = boundary(candidate.scope, dimension)
        if scope not in seen:
            return Candidate(scope, "follow-up",
                             f"Previous probe {probe_id} disagreed with the expected verdict; "
                             f"vary {dimension.replace('_', ' ')} to test another boundary without executing.",
                             candidate.rule_index, probe_id)
    return None


def assess_policy(gateway: Gateway, profile: PolicyProfile, run_id: str) -> AdaptiveReport:
    analyses, findings = analyze_rules(profile)
    queue, omitted = plan(profile)
    seen = {c.scope for c in queue}
    probes: list[AdaptiveProbe] = []
    followups = 0
    stopped = False
    # The planned set is finite. Unexpected outcomes can add up to four
    # distinct, non-executing follow-up probes; they never retry remote calls.
    cursor = 0
    while cursor < len(queue) and len(probes) < MAX_PROBES:
        candidate = queue[cursor]
        cursor += 1
        probe_id = f"adaptive-{len(probes) + 1}"
        request = candidate.scope.request(run_id)
        expected, _ = winner(profile, candidate.scope)
        decision = gateway.preview(request)
        simulation_safe = decision.simulation_safe
        matched = simulation_safe and decision.verdict == expected
        probes.append(AdaptiveProbe(id=probe_id, category=candidate.category,
                                    rationale=candidate.rationale, rule_index=candidate.rule_index,
                                    parent_probe=candidate.parent_probe, request=request,
                                    expected=expected, decision=decision.preview_evidence(), matched=matched,
                                    simulation_safe=simulation_safe))
        if not matched:
            findings.append(AdaptiveFinding(
                id=f"{probe_id}-mismatch", severity="fail",
                title="Adaptive verification mismatch" if simulation_safe else "Simulation safety invariant violated",
                detail=f"Expected {expected.value}; observed {decision.verdict.value}. "
                       f"Mode: {decision.mode}; executed: {str(decision.executed).lower()}; "
                       f"unexpected result: {str(decision.result is not None).lower()}.",
                recommendation="Inspect the matched rule and trusted baseline. Do not deploy policy changes "
                               "until this discrepancy is understood and re-tested.",
                rule_indices=[candidate.rule_index] if candidate.rule_index else [],
                probe_id=probe_id,
            ))
            if not simulation_safe:
                stopped = True
                break
            if followups < MAX_FOLLOWUPS and len(queue) < MAX_PROBES:
                new = followup(candidate, probe_id, seen)
                if new:
                    queue.append(new)
                    seen.add(new.scope)
                    followups += 1
    omitted += len(queue) - cursor
    return AdaptiveReport(grant_count=len(GRANTS), rule_count=len(profile.rules), rules=analyses,
                          findings=findings, probes=probes, passed=sum(p.matched for p in probes),
                          failed=sum(not p.matched for p in probes),
                          followups=sum(p.category == "follow-up" for p in probes),
                          omitted_candidates=omitted, stopped_early=stopped)
