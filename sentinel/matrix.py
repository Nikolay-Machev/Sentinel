"""Read-only effective agent permission matrix, evaluated by the real policy."""
from typing import Literal, Mapping, Protocol

from pydantic import BaseModel

from .adaptive import Scope, winner
from .models import ActionRequest, Verdict
from .policy import PolicyEngine
from .profiles import PolicyProfile, ProfilePolicy
from .registry import AgentRecord, BUILTIN_IDS, DELEGATIONS, TARGETS, MAX_AGENTS


class Target(BaseModel):
    action: str
    resource: str


class MatrixCell(BaseModel):
    target: Target
    delegated: bool
    restriction: Literal["inherit", "review", "block"]
    verdict: Verdict
    expected: Verdict
    consistent: bool
    rule_id: str
    base_rule_id: str | None
    reason: str


class MatrixRow(BaseModel):
    agent: AgentRecord
    trust: Literal["trusted-demo", "registered-only"]
    cells: list[MatrixCell]


class AgentMatrix(BaseModel):
    profile_id: str
    mode: Literal["simulation"] = "simulation"
    executed: Literal[False] = False
    audit_written: Literal[False] = False
    agent_limit: int = MAX_AGENTS
    targets: list[Target]
    rows: list[MatrixRow]
    registered: int
    enabled: int
    suspended: int
    delegated: int
    allowed: int
    review: int
    blocked: int
    consistent: bool


class AgentChange(BaseModel):
    agent_id: str
    change: Literal["added", "removed", "modified"]
    current: AgentRecord | None
    proposed: AgentRecord | None
    fields: list[str]


def agent_changes(current: PolicyProfile, proposed: PolicyProfile) -> list[AgentChange]:
    old, new = ({a.agent_id: a for a in p.agents} for p in (current, proposed))
    changes = []
    for key in dict.fromkeys((*old, *new)):
        before, after = old.get(key), new.get(key)
        if before == after:
            continue
        fields = [field for field in ("name", "team", "purpose", "enabled", "restrictions")
                  if before is None or after is None or getattr(before, field) != getattr(after, field)]
        changes.append(AgentChange(agent_id=key, change="added" if before is None else
                                   "removed" if after is None else "modified",
                                   current=before, proposed=after, fields=fields))
    return changes


class DecisionTrace(Protocol):
    verdict: Verdict
    rule_id: str
    base_rule_id: str | None
    reason: str


def build_matrix(baseline: PolicyEngine, profile: PolicyProfile,
                 *, evaluated: Mapping[Scope, DecisionTrace] | None = None) -> AgentMatrix:
    """At most 8 identities × 5 fixed targets, with no adapter or audit access."""
    policy = ProfilePolicy(baseline, profile)
    targets = [Target(action=action, resource=resource) for action, resource in TARGETS]
    rows = []
    for agent in profile.agents:
        cells = []
        for target in targets:
            scope = Scope(agent.agent_id, target.action, target.resource)
            decision = evaluated[scope] if evaluated is not None else policy.evaluate(
                ActionRequest(agent_id=agent.agent_id, action=target.action, resource=target.resource,
                              task="Agent permission matrix", context="matrix:simulation"))
            expected, _ = winner(profile, scope)
            delegated = (scope.agent_id, scope.action, scope.resource) in DELEGATIONS
            restriction = next((r.verdict for r in agent.restrictions
                                if (r.action, r.resource) == (target.action, target.resource)), "inherit")
            cells.append(MatrixCell(target=target, delegated=delegated, restriction=restriction,
                                    verdict=decision.verdict, expected=expected,
                                    consistent=decision.verdict == expected and (delegated or decision.verdict == Verdict.BLOCK),
                                    rule_id=decision.rule_id, base_rule_id=decision.base_rule_id, reason=decision.reason))
        rows.append(MatrixRow(agent=agent, trust="trusted-demo" if agent.agent_id in BUILTIN_IDS else "registered-only",
                              cells=cells))
    all_cells = [cell for row in rows for cell in row.cells]
    grants = [cell for cell in all_cells if cell.delegated]
    return AgentMatrix(profile_id=profile.identifier(), targets=targets, rows=rows,
                       registered=len(rows), enabled=sum(a.enabled for a in profile.agents),
                       suspended=sum(not a.enabled for a in profile.agents), delegated=len(grants),
                       allowed=sum(c.verdict == Verdict.ALLOW for c in grants),
                       review=sum(c.verdict == Verdict.REVIEW for c in grants),
                       blocked=sum(c.verdict == Verdict.BLOCK for c in grants),
                       consistent=all(c.consistent for c in all_cells))
