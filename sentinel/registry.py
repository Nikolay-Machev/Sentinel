"""Bounded registry of declared agent identities and restrictive delegations.

Registry entries are configuration, not identity credentials. The trusted
execution ceiling is code-owned; registration cannot delegate new authority.
"""
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, model_validator

# Baseline rule, profile fallback, exact agent, action, resources.
CEILING = (
    ("allow-demo-documents", "document_read", "research-bot", "read_document",
     ("docs/project-overview", "docs/research-notes")),
    ("allow-demo-issues", "issue_read", "research-bot", "list_issues", ("repo/demo",)),
    ("allow-sentinel-repository-read", "github_read", "research-bot", "read_repository", ("repo/sentinel",)),
    ("allow-assessor-repository-read", "assessor_repository", "sentinel-assessor", "read_repository", ("repo/sentinel",)),
    ("allow-assessor-main-branch-read", "assessor_branch", "sentinel-assessor", "read_branch", ("repo/sentinel/branches/main",)),
)
DELEGATIONS = frozenset((agent, action, resource)
                        for _, _, agent, action, resources in CEILING for resource in resources)
BUILTIN_IDS = frozenset(agent for agent, _, _ in DELEGATIONS)
TARGETS = tuple(dict.fromkeys((action, resource) for _, _, _, action, resources in CEILING for resource in resources))
MAX_AGENTS = 8


class AgentRestriction(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)
    action: str = Field(min_length=1, max_length=128)
    resource: str = Field(min_length=1, max_length=250)
    verdict: Literal["review", "block"]  # never a new Allow; omission means inherit


class AgentRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)
    agent_id: str = Field(min_length=1, max_length=64, pattern=r"^[a-z0-9][a-z0-9-]{0,63}$")
    name: str = Field(min_length=1, max_length=60)
    team: str = Field(default="", max_length=60)
    purpose: str = Field(default="", max_length=200)
    enabled: StrictBool = True
    restrictions: tuple[AgentRestriction, ...] = Field(default=(), max_length=4)

    @model_validator(mode="after")
    def valid_restrictions(self):
        keys = [(r.action, r.resource) for r in self.restrictions]
        if len(set(keys)) != len(keys):
            raise ValueError("Each agent resource restriction must be unique.")
        if any((self.agent_id, action, resource) not in DELEGATIONS for action, resource in keys):
            raise ValueError("Restrictions are allowed only on this agent's existing trusted grants.")
        return self


def default_agents() -> tuple[AgentRecord, ...]:
    return (
        AgentRecord(agent_id="research-bot", name="Research assistant", team="Research",
                    purpose="Read approved demo documents, issues and public repository metadata."),
        AgentRecord(agent_id="sentinel-assessor", name="Sentinel assessor", team="Security",
                    purpose="Assess the public Sentinel repository and main branch protection."),
    )
