from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field


class Verdict(str, Enum):
    ALLOW = "allow"
    BLOCK = "block"
    REVIEW = "review"


class ActionRequest(BaseModel):
    agent_id: str = Field(min_length=1, max_length=128)
    task: str = Field(min_length=1, max_length=2000)
    action: str = Field(min_length=1, max_length=128)
    resource: str = Field(min_length=1, max_length=500)
    destination: str | None = Field(default=None, max_length=500)
    arguments: dict[str, Any] = Field(default_factory=dict)
    context: str = Field(default="", max_length=2000)


class PolicyBinding(BaseModel):
    """Server-generated provenance, not an authorization credential."""
    source: Literal["active", "draft"]
    baseline_digest: str
    revision: int | None = None
    approval_id: str | None = None


class Decision(BaseModel):
    request_id: str
    verdict: Verdict
    rule_id: str
    reason: str
    executed: bool = False
    mode: Literal["enforced", "simulation"] = "enforced"
    result: dict[str, Any] | None = None
    profile_id: str | None = None
    base_rule_id: str | None = None
    profile: dict[str, Any] | None = None
    # None explicitly identifies records that predate execution provenance.
    policy_verdict: Verdict | None = None
    policy_rule_id: str | None = None
    policy_reason: str | None = None
    execution_status: Literal["not_attempted", "succeeded", "failed"] | None = None
    adapter_kind: Literal["synthetic", "sprites_connector", "unknown"] | None = None
    policy_binding: PolicyBinding | None = None
    assessment_run_id: str | None = None
    unexpected_result_redacted: bool = False

    @property
    def simulation_safe(self) -> bool:
        """A valid preview has no execution, no tool result and simulation provenance."""
        return (self.mode == "simulation" and self.executed is False and self.result is None
                and self.execution_status in (None, "not_attempted") and self.adapter_kind is None
                and not self.unexpected_result_redacted)

    def preview_evidence(self) -> "Decision":
        """Never return unexpected adapter output as synthetic evidence."""
        return self.model_copy(update={"result": None, "unexpected_result_redacted": True}) if self.result is not None else self


class Event(BaseModel):
    timestamp: str
    request: ActionRequest
    decision: Decision
    evidence_version: Literal[1] | None = None
    evidence_digest: str | None = None
