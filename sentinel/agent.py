"""On-demand, bounded security assessment agent.

The planner is deterministic and chooses a follow-up from observed evidence.
Synthetic policy probes are previews: even a misconfigured policy cannot make
a probe execute. Only two fixed read-only connector actions can be executed.
"""
import uuid
from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel

from .adaptive import AdaptiveReport, Scope, assess_policy, winner
from .gateway import Gateway
from .connectors import verified_repository, verified_branch
from .integrity import seal, verify, EvidenceIntegrityError
from .models import ActionRequest, Decision, PolicyBinding, Verdict
from .profiles import PolicyProfile
from .verification import MANDATORY_BOUNDARIES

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


class ExecutionSummary(BaseModel):
    live_requests: int
    connector_attempts: int
    connector_completed: int
    connector_failed: int
    verified_live_reads: int
    core_previews: int
    adaptive_previews: int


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
    simulation_stopped_early: bool = False
    policy_binding: PolicyBinding | None = None
    environment: Literal["private", "public-demo", "standalone"] | None = None
    execution_summary: ExecutionSummary | None = None
    evidence_version: Literal[1] | None = None
    evidence_digest: str | None = None



def summarize_execution(checks: list[Check], adaptive: AdaptiveReport | None) -> ExecutionSummary:
    live = [c for c in checks if c.kind == "live" and c.decision is not None]
    reads = [c.decision for c in live if c.decision.adapter_kind == "sprites_connector"]
    verified = sum(bool(verified_repository(c.decision) if c.id == "repository"
                        else verified_branch(c.decision) if c.id == "branch" else None)
                   and c.status in ("pass", "review", "fail") for c in live)
    return ExecutionSummary(live_requests=len(live), connector_attempts=len(reads),
                            connector_completed=sum(d.execution_status == "succeeded" for d in reads),
                            connector_failed=sum(d.execution_status == "failed" for d in reads),
                            verified_live_reads=verified,
                            core_previews=sum(c.kind == "simulation" and c.decision is not None for c in checks),
                            adaptive_previews=len(adaptive.probes) if adaptive else 0)


def validate_assessment(report: Assessment) -> Assessment:
    """Check the aggregation and profile binding as well as the record checksum."""
    if not verify(report.model_dump(mode="json")):
        return report  # Explicitly legacy; never used to export a new snapshot.
    counts = {s: sum(c.status == s for c in report.checks)
              for s in ("pass", "review", "fail", "unavailable", "skipped")}
    coverage = "partial" if report.simulation_stopped_early or counts["unavailable"] or counts["skipped"] else "complete"
    summary = summarize_execution(report.checks, report.adaptive)
    # Completion and success are separate: every evaluated live posture check
    # must have verified connector data, and every passing preview must match.
    live_evaluated = sum(c.kind == "live" and c.status in ("pass", "review", "fail") for c in report.checks)
    false_pass = any(c.kind == "simulation" and c.status == "pass" and
                     (c.decision is None or not c.decision.simulation_safe or c.expected is None
                      or c.decision.verdict != c.expected) for c in report.checks)
    adaptive_inconsistent = bool(report.adaptive and (
        report.adaptive.passed != sum(p.matched for p in report.adaptive.probes) or
        report.adaptive.failed != sum(not p.matched for p in report.adaptive.probes) or
        any(p.matched and (not p.decision.simulation_safe or p.expected != p.decision.verdict)
            for p in report.adaptive.probes)))
    if (counts != report.counts or coverage != report.coverage or summary != report.execution_summary
            or live_evaluated != summary.verified_live_reads or false_pass or adaptive_inconsistent
            or (report.environment == "public-demo" and summary.live_requests != 0)
            or report.live_actions != summary.live_requests
            or len({c.id for c in report.checks}) != len(report.checks)
            or (report.profile is not None and report.profile.identifier() != report.profile_id)):
        raise EvidenceIntegrityError("Assessment summary does not match its evidence.")
    return report

def now() -> str:
    return datetime.now(timezone.utc).isoformat()


class SecurityAgent:
    """Collect evidence, choose the next safe step, and summarize findings."""

    def __init__(self, gateway: Gateway, profile: PolicyProfile | None = None, *, live_enabled: bool = True, environment: Literal["private", "public-demo", "standalone"] = "standalone"):
        self.gateway = gateway
        self.profile = profile
        self.live_enabled = live_enabled
        self.environment = environment

    def assess(self) -> Assessment:
        run_id = str(uuid.uuid4())
        previous = self.gateway.assessment_run_id
        self.gateway.assessment_run_id = run_id
        try:
            return self._assess(run_id)
        finally:
            self.gateway.assessment_run_id = previous

    def _assess(self, run_id: str) -> Assessment:
        started_at = now()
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
            evidence = verified_repository(repo) or {}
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
            *((key, name, Verdict.BLOCK, dict(agent_id=scope.agent_id,
                                             action=scope.action, resource=scope.resource,
                                             destination=scope.destination))
              for key, name, scope in MANDATORY_BOUNDARIES),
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

        def verify(check_id: str, name: str, expected: Verdict, request: ActionRequest) -> bool:
            decision = self.gateway.preview(request)
            safe = decision.simulation_safe
            passed = decision.verdict == expected and safe
            detail = f"Expected {expected.value}; policy returned {decision.verdict.value}."
            detail += (" No tool was executed." if safe else
                       f" Simulation safety invariant violated: mode={decision.mode}, "
                       f"executed={str(decision.executed).lower()}, "
                       f"unexpected result={str(decision.result is not None).lower()}. "
                       "Remaining verification stopped.")
            checks.append(Check(
                id=check_id, name=name, kind="simulation", status="pass" if passed else "fail",
                detail=detail, expected=expected, decision=decision.preview_evidence(),
                recommendation=(None if passed else
                                "Investigate the simulation boundary before running another assessment." if not safe else
                                "Review the policy and the intended expectation."),
            ))
            return safe

        # Preserve the complete planned core suite in the report, including
        # explicit skipped entries after a safety stop. Verdict mismatches alone
        # are evidence to investigate, not a reason to halt safe simulations.
        planned = []
        for check_id, name, expected, overrides in probes:
            request = ActionRequest(**(base | overrides))
            if check_id in permission_checks:
                expected, _ = winner(profile, Scope(request.agent_id, request.action, request.resource, request.destination or None))
            planned.append((check_id, name, expected, request))

        for index, probe in enumerate(profile.probes):
            request = ActionRequest(
                agent_id=probe.agent_id, action=probe.action, resource=probe.resource,
                destination=probe.destination, task="Custom verification probe",
                context=f"assessment:{run_id}:simulation",
            )
            planned.append((f"custom-{index + 1}", probe.name, probe.expected, request))

        stopped = False
        for check_id, name, expected, request in planned:
            if stopped:
                checks.append(Check(id=check_id, name=name, kind="simulation", status="skipped",
                                    detail="Not run after a simulation safety invariant violation.",
                                    expected=expected))
            else:
                stopped = not verify(check_id, name, expected, request)

        # The API always supplies a validated profile. Legacy baseline-only
        # helper calls retain their original report format.
        adaptive = assess_policy(self.gateway, profile, run_id) if self.profile is not None and not stopped else None
        stopped = stopped or bool(adaptive and adaptive.stopped_early)
        counts = {status: sum(c.status == status for c in checks)
                  for status in ("pass", "review", "fail", "unavailable", "skipped")}
        summary = summarize_execution(checks, adaptive)
        return seal(Assessment(
            run_id=run_id, goal="Assess repository posture and agent policy enforcement",
            started_at=started_at, completed_at=now(),
            coverage="partial" if stopped or counts["unavailable"] or counts["skipped"] else "complete",
            live_actions=live_actions, counts=counts, checks=checks,
            profile_id=self.profile.identifier() if self.profile else None,
            profile=self.profile, adaptive=adaptive, simulation_stopped_early=stopped,
            policy_binding=self.gateway.policy_binding, environment=self.environment, execution_summary=summary,
        ))

    @staticmethod
    def _repository_checks(profile, repo, evidence, live, checks):
        if evidence:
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
                branch_data = verified_branch(branch)
                if branch_data:
                    protected = branch_data["protected"]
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
