"""Security gateway: policy BEFORE execution, audit every decision."""
import uuid

from .audit import AuditSink
from .connectors import GitHubConnectorError
from .models import ActionRequest, Decision, PolicyBinding, Verdict
from .policy import PolicyEngine
from .profiles import ProfilePolicy
from .tools import execute


class Gateway:
    def __init__(self, policy: PolicyEngine | ProfilePolicy, audit: AuditSink, *, live_enabled: bool = True, policy_binding: PolicyBinding | None = None):
        self.policy = policy
        self.audit = audit
        self.live_enabled = live_enabled
        self.policy_binding = policy_binding
        self.assessment_run_id: str | None = None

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
            policy_verdict=evaluated.verdict,
            policy_rule_id=evaluated.rule_id,
            policy_reason=evaluated.reason,
            execution_status="not_attempted",
            policy_binding=self.policy_binding,
            assessment_run_id=self.assessment_run_id,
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
        # Connector reads remain preview-only in public mode, even on Deny.
        if not self.live_enabled and request.action in {"read_repository", "read_branch"}:
            return self.preview(request)
        decision = self._decision(request)
        if not self.live_enabled and request.action not in {"read_document", "list_issues"}:
            # Policy denials are real enforcement: nothing is dispatched.
            # A surprising Allow must still never reach any nonsynthetic adapter.
            if decision.verdict == Verdict.ALLOW:
                decision.mode = "simulation"
            self.audit.write(request, decision.preview_evidence())
            return decision
        if decision.verdict == Verdict.ALLOW:
            decision.adapter_kind = (
                "synthetic" if request.action in {"read_document", "list_issues"} else
                "sprites_connector" if request.action in {"read_repository", "read_branch"} else "unknown"
            )
            decision.execution_status = "failed"  # conservative until adapter returns
            try:
                result = execute(request)
                if not isinstance(result, dict):
                    raise RuntimeError("Unexpected adapter result type.")
                decision.result = result
                decision.executed = True
                decision.execution_status = "succeeded"
            except GitHubConnectorError:
                decision.verdict = Verdict.BLOCK
                decision.rule_id = "connector-unavailable"
                decision.reason = "The GitHub connector could not safely complete the read."
            except ValueError:
                # Fail closed when policy allows an action without an adapter.
                decision.verdict = Verdict.BLOCK
                decision.rule_id = "adapter-unavailable"
                decision.reason = "No trusted tool adapter implements this operation."
            except Exception:
                # Unexpected adapter failures are still fail-closed and auditable.
                decision.verdict = Verdict.BLOCK
                decision.rule_id = "adapter-error"
                decision.reason = "The trusted adapter failed unexpectedly; no result was accepted."
                decision.result = None
        self.audit.write(request, decision)
        return decision
