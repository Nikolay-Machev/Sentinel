"""Deterministic, default-deny policy enforcement.

Policy is evaluated before any tool execution or optional AI analysis.
The caller cannot override the policy by changing its prompt or context.
"""
from dataclasses import dataclass
from pathlib import Path

import yaml

from .models import ActionRequest, Verdict

DEFAULT_POLICY = Path(__file__).resolve().parent.parent / "policies" / "default.yaml"


@dataclass(frozen=True)
class PolicyDecision:
    verdict: Verdict
    rule_id: str
    reason: str
    profile_id: str | None = None
    base_rule_id: str | None = None
    profile: dict | None = None


class PolicyEngine:
    def __init__(self, path: str | Path = DEFAULT_POLICY):
        with open(path, encoding="utf-8") as handle:
            document = yaml.safe_load(handle)
        if not isinstance(document, dict) or not isinstance(document.get("rules"), list):
            raise ValueError("Policy document must contain a rules list")
        self.rules = document["rules"]
        self.default = document.get("default", "block")
        if self.default not in {"block", "review"}:
            raise ValueError("Default policy must be block or review")

    def evaluate(self, request: ActionRequest) -> PolicyDecision:
        for rule in self.rules:
            if self._matches(rule.get("match", {}), request):
                return PolicyDecision(
                    verdict=Verdict(rule["verdict"]),
                    rule_id=rule["id"],
                    reason=rule["reason"],
                )
        return PolicyDecision(
            verdict=Verdict(self.default),
            rule_id="default-deny",
            reason="No matching permission was granted.",
        )

    @staticmethod
    def _matches(match: dict, request: ActionRequest) -> bool:
        fields = {
            "agent_id": request.agent_id,
            "action": request.action,
            "resource": request.resource,
            "destination": request.destination or "",
        }
        for key, expected in match.items():
            if key not in fields:
                return False
            candidates = expected if isinstance(expected, list) else [expected]
            if not all(isinstance(x, str) for x in candidates):
                return False
            if not any(PolicyEngine._match_pattern(fields[key], pattern) for pattern in candidates):
                return False
        return True

    @staticmethod
    def _match_pattern(value: str, pattern: str) -> bool:
        # Only an explicit trailing '*' is a prefix wildcard; otherwise exact.
        return value.startswith(pattern[:-1]) if pattern.endswith("*") else value == pattern
