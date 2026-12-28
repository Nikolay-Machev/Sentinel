"""Request-scoped configuration: profiles can only narrow the baseline policy."""
import hashlib
import json
from dataclasses import replace
from typing import Literal

from pydantic import BaseModel, ConfigDict, StrictBool, model_validator

from .models import ActionRequest, Verdict
from .policy import PolicyDecision, PolicyEngine


class PolicyProfile(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    document_read: Verdict = Verdict.ALLOW
    issue_read: Verdict = Verdict.ALLOW
    github_read: Verdict = Verdict.ALLOW
    assessor_repository: Verdict = Verdict.ALLOW
    assessor_branch: Verdict = Verdict.ALLOW
    inspect_repository: StrictBool = True
    inspect_branch: StrictBool = True
    unprotected_branch: Literal["review", "fail"] = "review"

    @model_validator(mode="after")
    def check_dependencies(self):
        if self.inspect_branch and not self.inspect_repository:
            raise ValueError("Branch verification requires repository verification.")
        return self

    def identifier(self) -> str:
        data = json.dumps(self.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
        return "profile-" + hashlib.sha256(data.encode()).hexdigest()[:16]


# Explicit, fixed ceiling independent of any client-supplied configuration.
# Tuple: baseline rule id, profile attribute, exact agent, action, allowed resources.
CEILING = (
    ("allow-demo-documents", "document_read", "research-bot", "read_document",
     ("docs/project-overview", "docs/research-notes")),
    ("allow-demo-issues", "issue_read", "research-bot", "list_issues", ("repo/demo",)),
    ("allow-sentinel-repository-read", "github_read", "research-bot", "read_repository", ("repo/sentinel",)),
    ("allow-assessor-repository-read", "assessor_repository", "sentinel-assessor", "read_repository", ("repo/sentinel",)),
    ("allow-assessor-main-branch-read", "assessor_branch", "sentinel-assessor", "read_branch", ("repo/sentinel/branches/main",)),
)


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
                selected = getattr(self.profile, field)
                if selected != Verdict.ALLOW:
                    effective = PolicyDecision(
                        selected, f"profile-{field.replace('_', '-')}",
                        f"Selected profile requires {selected.value} for this baseline permission."
                    )
        return replace(effective, profile_id=self.profile.identifier(),
                       base_rule_id=base.rule_id, profile=self.profile.model_dump(mode="json"))
