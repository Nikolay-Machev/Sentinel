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

    @property
    def simulation_safe(self) -> bool:
        """A valid preview has no execution, no tool result and simulation provenance."""
        return self.mode == "simulation" and self.executed is False and self.result is None

    def preview_evidence(self) -> "Decision":
        """Never return unexpected adapter output as synthetic evidence."""
        return self.model_copy(update={"result": None}) if self.result is not None else self


class Event(BaseModel):
    timestamp: str
    request: ActionRequest
    decision: Decision
