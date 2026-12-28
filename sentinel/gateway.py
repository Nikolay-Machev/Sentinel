"""Security gateway: policy BEFORE execution, audit every decision."""
import uuid

from .audit import AuditLog
from .connectors import GitHubConnectorError
from .models import ActionRequest, Decision, Verdict
from .policy import PolicyEngine
from .tools import execute


class Gateway:
    def __init__(self, policy: PolicyEngine, audit: AuditLog):
        self.policy = policy
        self.audit = audit

    def handle(self, request: ActionRequest) -> Decision:
        evaluated = self.policy.evaluate(request)
        decision = Decision(
            request_id=str(uuid.uuid4()),
            verdict=evaluated.verdict,
            rule_id=evaluated.rule_id,
            reason=evaluated.reason,
        )
        if evaluated.verdict == Verdict.ALLOW:
            try:
                decision.result = execute(request)
                decision.executed = True
            except GitHubConnectorError:
                decision.verdict = Verdict.BLOCK
                decision.rule_id = "connector-unavailable"
                decision.reason = "The GitHub connector could not safely complete the read."
            except ValueError:
                # Fail closed when policy allows an action without an adapter.
                decision.verdict = Verdict.BLOCK
                decision.rule_id = "adapter-unavailable"
                decision.reason = "No trusted tool adapter implements this operation."
        self.audit.write(request, decision)
        return decision
