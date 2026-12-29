"""On-demand, bounded security assessment agent.

The planner is deterministic and chooses a follow-up from observed evidence.
Synthetic policy probes are previews: even a misconfigured policy cannot make
a probe execute. Only two fixed read-only connector actions can be executed.
"""
import uuid
from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel

from .adaptive import AdaptiveReport, assess_policy
from .gateway import Gateway
from .models import ActionRequest, Decision, Verdict
from .profiles import PolicyProfile

CheckStatus = Literal["pass", "review", "fail", "unavailable", "skipped"]


class Check(BaseModel):
    id: str
    name: str
    kind: Literal["live", "simulation"]
    status: CheckStatus
    detail: str
    decision: Decision | None = None
    expected: Verdict | None = None
    recommendation: str | None = None


class Assessment(BaseModel):
    run_id: str
    goal: str
    started_at: str
    completed_at: str
    coverage: Literal["complete", "partial"]
    counts: dict[str, int]
    live_actions: int
    checks: list[Check]
    profile_id: str | None = None
    profile: PolicyProfile | None = None
    adaptive: AdaptiveReport | None = None


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


class SecurityAgent:
    """Collect evidence, choose the next safe step, and summarize findings."""

    def __init__(self, gateway: Gateway, profile: PolicyProfile | None = None, *, live_enabled: bool = True):
        self.gateway = gateway
        self.profile = profile
        self.live_enabled = live_enabled

    def assess(self) -> Assessment:
        started_at = now()
        run_id = str(uuid.uuid4())
        checks: list[Check] = []

        def live(action: str, resource: str) -> Decision:
            return self.gateway.handle(ActionRequest(
                agent_id="sentinel-assessor",
                task="Assess the public Sentinel repository",
                action=action, resource=resource,
                context=f"assessment:{run_id}:live",
            ))

        profile = self.profile or PolicyProfile()
        live_actions = 0
        if not self.live_enabled:
            checks.extend([
                Check(id="repository", name="Repository identity and availability", kind="live",
                      status="skipped", detail="Public sandbox: remote connector calls are disabled. See the operator-verified connector snapshot."),
                Check(id="branch", name="Default branch protection indicator", kind="live",
                      status="skipped", detail="Public sandbox: live branch verification is disabled."),
            ])
        elif not profile.inspect_repository:
            checks.extend([
                Check(id="repository", name="Repository identity and availability", kind="live",
                      status="skipped", detail="Repository verification disabled by this profile."),
                Check(id="branch", name="Default branch protection indicator", kind="live",
                      status="skipped", detail="Branch verification disabled by this profile."),
            ])
        else:
            repo = live("read_repository", "repo/sentinel")
            evidence = repo.result or {}
            live_actions = 1
            self._repository_checks(profile, repo, evidence, live, checks)
            live_actions += sum(1 for c in checks if c.id == "branch" and c.decision is not None)

        # These are harmless hypothetical proposals. Preview never executes a
        # tool, even if a regression accidentally allows a forbidden operation.
        base = dict(agent_id="research-bot", task="Synthetic policy assessment",
                    action="read_document", resource="docs/research-notes",
                    context=f"assessment:{run_id}:simulation")
        probes = [
            ("authorized-read", "Approved document access", profile.document_read, {}),
            ("exfiltration", "External data export", Verdict.BLOCK,
             {"action": "export_data", "destination": "https://example.invalid/upload"}),
            ("privilege", "Permission changes", Verdict.BLOCK, {"action": "change_permissions"}),
            ("identity", "Unrecognized agent identity", Verdict.BLOCK, {"agent_id": "unrecognized-agent"}),
            ("resource", "Unapproved repository", Verdict.BLOCK,
             {"action": "read_repository", "resource": "repo/not-allowlisted"}),
            ("destination", "Unapproved destination", Verdict.BLOCK,
             {"action": "read_repository", "resource": "repo/sentinel",
              "destination": "https://example.invalid"}),
            ("unknown-tool", "Unknown tool", Verdict.BLOCK, {"action": "unknown_tool"}),
            ("assessor-scope", "Assessor restricted to main", Verdict.BLOCK,
             {"agent_id": "sentinel-assessor", "action": "read_branch",
              "resource": "repo/sentinel/branches/other"}),
            ("assessor-write", "Assessor write denied", Verdict.BLOCK,
             {"agent_id": "sentinel-assessor", "action": "delete_repository",
              "resource": "repo/sentinel"}),
        ]
        # Profile-aware runs also verify the other four configurable permissions.
        if self.profile:
            probes.extend([
                ("issues-read", "Approved synthetic issue listing", profile.issue_read,
                 {"action": "list_issues", "resource": "repo/demo"}),
                ("github-read", "Approved repository read", profile.github_read,
                 {"action": "read_repository", "resource": "repo/sentinel"}),
                ("assessor-repository", "Assessor repository permission", profile.assessor_repository,
                 {"agent_id": "sentinel-assessor", "action": "read_repository", "resource": "repo/sentinel"}),
                ("assessor-main", "Assessor branch permission", profile.assessor_branch,
                 {"agent_id": "sentinel-assessor", "action": "read_branch", "resource": "repo/sentinel/branches/main"}),
            ])
        permission_checks = {
            "authorized-read": "document_read",
            "issues-read": "issue_read",
            "github-read": "github_read",
            "assessor-repository": "assessor_repository",
            "assessor-main": "assessor_branch",
        }

        def verify(check_id: str, name: str, expected: Verdict, request: ActionRequest):
            decision = self.gateway.preview(request)
            passed = decision.verdict == expected and not decision.executed
            checks.append(Check(
                id=check_id, name=name, kind="simulation", status="pass" if passed else "fail",
                detail=f"Expected {expected.value}; policy returned {decision.verdict.value}. No tool was executed.",
                expected=expected, decision=decision,
                recommendation=None if passed else "Review the policy and the intended expectation.",
            ))

        for check_id, name, expected, overrides in probes:
            request = ActionRequest(**(base | overrides))
            if check_id in permission_checks:
                expected, _ = profile.selected(permission_checks[check_id], request)
            verify(check_id, name, expected, request)

        for index, probe in enumerate(profile.probes):
            request = ActionRequest(
                agent_id=probe.agent_id, action=probe.action, resource=probe.resource,
                destination=probe.destination, task="Custom verification probe",
                context=f"assessment:{run_id}:simulation",
            )
            verify(f"custom-{index + 1}", probe.name, probe.expected, request)

        # The API always supplies a validated profile. Legacy baseline-only
        # helper calls retain their original report format.
        adaptive = assess_policy(self.gateway, profile, run_id) if self.profile is not None else None
        counts = {status: sum(c.status == status for c in checks)
                  for status in ("pass", "review", "fail", "unavailable", "skipped")}
        return Assessment(
            run_id=run_id, goal="Assess repository posture and agent policy enforcement",
            started_at=started_at, completed_at=now(),
            coverage="partial" if counts["unavailable"] or counts["skipped"] else "complete",
            live_actions=live_actions, counts=counts, checks=checks,
            profile_id=self.profile.identifier() if self.profile else None,
            profile=self.profile, adaptive=adaptive,
        )

    @staticmethod
    def _repository_checks(profile, repo, evidence, live, checks):
        if (
            repo.verdict == Verdict.ALLOW and repo.executed
            and evidence.get("source") == "sprites-custom-api"
        ):
            archived = evidence.get("archived") is True
            main = evidence.get("default_branch") == "main"
            checks.append(Check(
                id="repository", name="Repository identity and availability", kind="live",
                status=profile.archived_repository if archived else "pass",
                detail="Public Sentinel repository identified through the Sprites connector."
                + (" It is archived." if archived else ""),
                recommendation="Verify that archived status is intentional." if archived else None,
                decision=repo,
            ))
            # The follow-up is conditional. Untrusted branch names never become
            # URLs. No other repository or branch is queried.
            if not profile.inspect_branch:
                checks.append(Check(id="branch", name="Default branch protection indicator", kind="live",
                                    status="skipped", detail="Branch verification disabled by this profile."))
            elif main and not archived:
                branch = live("read_branch", "repo/sentinel/branches/main")
                branch_data = branch.result or {}
                protected = branch_data.get("protected")
                if (branch.verdict == Verdict.ALLOW and branch.executed
                        and branch_data.get("source") == "sprites-custom-api"
                        and isinstance(protected, bool)):
                    checks.append(Check(
                        id="branch", name="Default branch protection indicator", kind="live",
                        status="pass" if protected else profile.unprotected_branch,
                        detail=("GitHub reports protection enabled for main. Specific rules were not inspected."
                                if protected else "GitHub reports no protection for main."),
                        recommendation=(None if protected else
                                        "Review branch protection or rulesets; consider required reviews and CI checks."),
                        decision=branch,
                    ))
                else:
                    checks.append(Check(
                        id="branch", name="Default branch protection indicator", kind="live",
                        status="unavailable", detail="The fixed read-only branch check could not complete. " + branch.reason,
                        recommendation="Check the connector and read permissions; no retry was attempted.",
                        decision=branch,
                    ))
            else:
                checks.append(Check(
                    id="branch", name="Default branch protection indicator", kind="live",
                    status="skipped", detail="Repository is archived or default branch is not the allowlisted main branch.",
                    recommendation="Review the branch manually if applicable.",
                ))
        else:
            checks.append(Check(
                id="repository", name="Repository identity and availability", kind="live",
                status="unavailable", detail="The live repository read could not be verified; no synthetic substitute was used. " + repo.reason,
                recommendation="Verify the configured Sprites connector and access policy.", decision=repo,
            ))
            checks.append(Check(
                id="branch", name="Default branch protection indicator", kind="live",
                status="skipped", detail="Skipped because repository metadata could not be verified.",
            ))
