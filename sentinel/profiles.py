"""Request-scoped configuration: profiles can only narrow the baseline policy."""
import hashlib
import json
from dataclasses import replace
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, field_validator, model_validator

from .models import ActionRequest, Verdict
from .policy import PolicyDecision, PolicyEngine
from .registry import AgentRecord, BUILTIN_IDS, CEILING, MAX_AGENTS, default_agents


class CustomRule(BaseModel):
    """Ordered exact or prefix match, evaluated only after the trusted ceiling."""
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)
    name: str = Field(min_length=1, max_length=60)
    agent: str = Field(min_length=1, max_length=128)
    action: str = Field(min_length=1, max_length=128)
    resource: str = Field(min_length=1, max_length=250)
    verdict: Verdict

    @field_validator("agent", "action", "resource")
    @classmethod
    def validate_pattern(cls, value: str) -> str:
        if "*" in value[:-1] or any(ord(ch) < 32 for ch in value):
            raise ValueError("Use an exact match or one trailing '*' wildcard.")
        return value

    def matches(self, request: ActionRequest) -> bool:
        return all(PolicyEngine._match_pattern(value, pattern) for value, pattern in (
            (request.agent_id, self.agent), (request.action, self.action),
            (request.resource, self.resource),
        ))


class CustomProbe(BaseModel):
    """A user-written expectation, never an executable tool request."""
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)
    name: str = Field(min_length=1, max_length=60)
    agent_id: str = Field(min_length=1, max_length=128)
    action: str = Field(min_length=1, max_length=128)
    resource: str = Field(min_length=1, max_length=250)
    destination: str | None = Field(default=None, max_length=250)
    expected: Verdict


class PolicyProfile(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)
    name: str = Field(default="Balanced", min_length=1, max_length=60)
    document_read: Verdict = Verdict.ALLOW
    issue_read: Verdict = Verdict.ALLOW
    github_read: Verdict = Verdict.ALLOW
    assessor_repository: Verdict = Verdict.ALLOW
    assessor_branch: Verdict = Verdict.ALLOW
    inspect_repository: StrictBool = True
    inspect_branch: StrictBool = True
    unprotected_branch: Literal["review", "fail"] = "review"
    archived_repository: Literal["review", "fail"] = "review"
    rules: tuple[CustomRule, ...] = Field(default=(), max_length=10)
    probes: tuple[CustomProbe, ...] = Field(default=(), max_length=10)

    agents: tuple[AgentRecord, ...] = Field(default_factory=default_agents, min_length=2, max_length=MAX_AGENTS)

    def agent(self, agent_id: str) -> AgentRecord | None:
        return next((a for a in self.agents if a.agent_id == agent_id), None)

    def selected(self, field: str, request: ActionRequest) -> tuple[Verdict, int | None]:
        # First matching rule wins inside the baseline-allowed envelope only.
        # Per-permission settings are the fallback when no rule matches.
        for index, rule in enumerate(self.rules):
            if rule.matches(request):
                return rule.verdict, index
        return getattr(self, field), None

    def agent_guard(self, request: ActionRequest, selected: Verdict) -> PolicyDecision | None:
        agent = self.agent(request.agent_id)
        if agent is None or not agent.enabled:
            return PolicyDecision(Verdict.BLOCK, "agent-suspended" if agent else "agent-unregistered",
                                  "Agent is suspended in this profile." if agent else "Agent is not registered.")
        restriction = next((r for r in agent.restrictions
                            if r.action == request.action and r.resource == request.resource), None)
        if restriction and selected != Verdict.BLOCK and (restriction.verdict == "block" or selected == Verdict.ALLOW):
            return PolicyDecision(Verdict(restriction.verdict), "agent-resource-restriction",
                                  f"Agent resource restriction requires {restriction.verdict}; custom rules cannot override it.")
        return None

    @model_validator(mode="after")
    def check_dependencies(self):
        ids = [agent.agent_id for agent in self.agents]
        if len(set(ids)) != len(ids):
            raise ValueError("Agent IDs must be unique.")
        if not BUILTIN_IDS.issubset(ids):
            raise ValueError("Built-in agent records cannot be removed; suspend them instead.")
        if self.inspect_branch and not self.inspect_repository:
            raise ValueError("Branch verification requires repository verification.")
        return self

    def identifier(self) -> str:
        payload = self.model_dump(mode="json")
        # Preserve legacy IDs when importing an unchanged pre-registry profile.
        if self.agents == default_agents():
            payload.pop("agents")
        data = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return "profile-" + hashlib.sha256(data.encode()).hexdigest()[:16]


class ProfilePolicy:
    """Combine trusted baseline and restrictive options, never mutate shared policy."""

    def __init__(self, baseline: PolicyEngine, profile: PolicyProfile):
        self.baseline = baseline
        self.profile = profile

    def evaluate(self, request: ActionRequest) -> PolicyDecision:
        base = self.baseline.evaluate(request)
        effective = base
        if base.verdict == Verdict.ALLOW:
            match = next((
                (rule, field) for rule, field, agent, action, resources in CEILING
                if base.rule_id == rule and request.agent_id == agent
                and request.action == action and request.resource in resources
                and not request.destination
            ), None)
            if match is None:
                effective = PolicyDecision(
                    Verdict.BLOCK, "profile-scope-ceiling",
                    "This request falls outside the fixed, read-only demo permission ceiling."
                )
            else:
                rule, field = match
                selected, index = self.profile.selected(field, request)
                guard = self.profile.agent_guard(request, selected)
                if guard is not None:
                    effective = guard
                elif index is not None:
                    custom = self.profile.rules[index]
                    effective = PolicyDecision(
                        selected, f"profile-rule-{index + 1}",
                        f"Custom rule '{custom.name}' requires {selected.value} within the trusted baseline."
                    )
                elif selected != Verdict.ALLOW:
                    effective = PolicyDecision(
                        selected, f"profile-{field.replace('_', '-')}",
                        f"Selected profile requires {selected.value} for this baseline permission."
                    )
        return replace(effective, profile_id=self.profile.identifier(),
                       base_rule_id=base.rule_id, profile=self.profile.model_dump(mode="json"))
