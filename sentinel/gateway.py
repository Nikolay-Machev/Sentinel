"""Security gateway: policy BEFORE execution, audit every decision."""
import uuid

from .audit import AuditSink
from .connectors import GitHubConnectorError
from .models import ActionRequest, Decision, Verdict
from .policy import PolicyEngine
from .profiles import ProfilePolicy
from .tools import execute


class Gateway:
    def __init__(self, policy: PolicyEngine | ProfilePolicy, audit: AuditSink, *, live_enabled: bool = True):
        self.policy = policy
        self.audit = audit
        self.live_enabled = live_enabled

    def _decision(self, request: ActionRequest) -> Decision:
        evaluated = self.policy.evaluate(request)
        return Decision(
            request_id=str(uuid.uuid4()),
            verdict=evaluated.verdict,
            rule_id=evaluated.rule_id,
            reason=evaluated.reason,
            profile_id=evaluated.profile_id,
            base_rule_id=evaluated.base_rule_id,
            profile=evaluated.profile,
        )

    def preview(self, request: ActionRequest) -> Decision:
        """Evaluate and audit a simulated proposal, without calling ANY adapter."""
        decision = self._decision(request)
        decision.mode = "simulation"
        # Defensive redaction: an unexpected result must never be published
        # through the synthetic audit path. The caller inspects the original
        # decision to detect a violated safety invariant.
        self.audit.write(request, decision.preview_evidence())
        return decision

    def handle(self, request: ActionRequest) -> Decision:
        # Public visitors can execute at most the two synthetic adapters.
        # Any other operation is a preview, irrespective of the policy verdict.
        if not self.live_enabled and request.action not in {"read_document", "list_issues"}:
            return self.preview(request)
        decision = self._decision(request)
        if decision.verdict == Verdict.ALLOW:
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
