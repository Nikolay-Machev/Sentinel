"""Sentinel private control plane and isolated public Hackmas sandbox."""
import os
from pathlib import Path
from threading import Lock
from typing import Literal

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field

from .agent import Assessment, SecurityAgent
from .approval import ActivePolicy, ApprovalConflict, ApproveRequest, ChangeReview, PolicyState, ReviewRequest, baseline_digest
from .audit import AuditLog
from .auth import OperatorSessions, PrivateAuthGuard, PrivateAuthSettings
from .gateway import Gateway
from .impact import ImpactRequest, ImpactReport, compare_profiles
from .demo import DemoSessionStore, PublicDemoGuard, validate_public_origin
from .demo_evidence import PublicEvidence, load_evidence
from .models import ActionRequest, Decision, PolicyBinding, Verdict
from .integrity import EvidenceIntegrityError
from .matrix import AgentMatrix, build_matrix
from .policy import PolicyEngine
from .profiles import PolicyProfile, ProfilePolicy
from .reports import ReportStore
from .remediation import RemediationPlan, build_plan
from .versioning import RestorePreview, review_restore

STATIC = Path(__file__).resolve().parent / "static"
_demo_mode = os.getenv("SENTINEL_PUBLIC_DEMO", "0")
if _demo_mode not in {"0", "1"}:
    raise RuntimeError("SENTINEL_PUBLIC_DEMO must be 0 or 1.")
PUBLIC_DEMO = _demo_mode == "1"
PUBLIC_ORIGIN = validate_public_origin(os.getenv("SENTINEL_PUBLIC_ORIGIN", "")) if PUBLIC_DEMO else ""
DEMO_EVIDENCE_PATH = Path(os.getenv("SENTINEL_DEMO_EVIDENCE_PATH", "data/public-evidence.json"))
demo_store = DemoSessionStore()
# Public services have no operator credentials or private session state.
PRIVATE_AUTH = None if PUBLIC_DEMO else PrivateAuthSettings.from_env()
operator_sessions = OperatorSessions()
# Do not load third-party API explorer scripts into an authenticated origin.
app = FastAPI(title="Sentinel", version="0.12.0", docs_url=None, redoc_url=None)
app.add_middleware(PrivateAuthGuard, enabled=lambda: not PUBLIC_DEMO,
                   settings=lambda: PRIVATE_AUTH, sessions=lambda: operator_sessions,
                   login_page=STATIC.parent / "login.html")
app.add_middleware(PublicDemoGuard, enabled=lambda: PUBLIC_DEMO,
                   store=lambda: demo_store, origin=lambda: PUBLIC_ORIGIN)
app.mount("/static", StaticFiles(directory=STATIC), name="static")
gateway = Gateway(
    PolicyEngine(),
    AuditLog(os.getenv("SENTINEL_AUDIT_PATH", "data/audit.jsonl")),
)
private_policy_state = None if PUBLIC_DEMO else PolicyState(
    Path(os.getenv("SENTINEL_POLICY_PATH", "data/active-policy.json")), gateway.policy)
assessment_lock = Lock()
remediation_lock = Lock()


@app.exception_handler(RequestValidationError)
async def bounded_validation_error(request: Request, error: RequestValidationError):
    if not PUBLIC_DEMO:
        return await request_validation_exception_handler(request, error)
    # Public errors must not reflect large input fields or amplify the request.
    details = [{"loc": [str(part)[:80] for part in item.get("loc", ())[:8]],
                "msg": str(item.get("msg", "Invalid setting."))[:200]}
               for item in error.errors()[:6]]
    return JSONResponse({"detail": details}, status_code=422)

SCENARIOS = {
    "safe": dict(action="read_document", resource="docs/research-notes"),
    "issues": dict(action="list_issues", resource="repo/demo"),
    "github": dict(action="read_repository", resource="repo/sentinel"),
    "exfil": dict(action="export_data", resource="docs/research-notes",
                  destination="https://example.invalid/upload"),
    "admin": dict(action="change_permissions", resource="docs/research-notes"),
}


class ScenarioRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scenario: Literal["safe", "issues", "github", "exfil", "admin"]
    profile: PolicyProfile | None = None


class PreviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    agent_id: str = Field(min_length=1, max_length=128)
    action: str = Field(min_length=1, max_length=128)
    resource: str = Field(min_length=1, max_length=500)
    destination: str | None = Field(default=None, max_length=500)
    expected: Verdict = Verdict.BLOCK
    profile: PolicyProfile = Field(default_factory=PolicyProfile)


class PreviewResult(BaseModel):
    decision: Decision
    expected: Verdict
    matched: bool
    simulation_safe: bool


def binding_for(active: ActivePolicy | None = None) -> PolicyBinding:
    return PolicyBinding(source="active" if active else "draft",
                         baseline_digest=baseline_digest(gateway.policy),
                         revision=active.revision if active else None,
                         approval_id=active.approval_id if active else None)


def configured(profile: PolicyProfile, request: Request, *, active: ActivePolicy | None = None) -> Gateway:
    # Enforcement callers obtain the profile from the server policy state;
    # synthetic preview callers may supply an arbitrary validated draft.
    audit = request.state.demo_session.audit if PUBLIC_DEMO else gateway.audit
    return Gateway(ProfilePolicy(gateway.policy, profile), audit, live_enabled=not PUBLIC_DEMO,
                   policy_binding=binding_for(active))


def policy_state(request: Request) -> PolicyState:
    return request.state.demo_session.policy_state if PUBLIC_DEMO else private_policy_state


@app.exception_handler(ApprovalConflict)
async def policy_conflict(request: Request, error: ApprovalConflict):
    return JSONResponse({"detail": str(error)}, status_code=409)


@app.exception_handler(EvidenceIntegrityError)
async def invalid_evidence(request: Request, error: EvidenceIntegrityError):
    return JSONResponse({"detail": "Stored evidence could not be validated; it was not silently discarded. Review the stored record or run a fresh assessment."}, status_code=503)


@app.get("/policy/active", response_model=ActivePolicy)
def active_policy(request: Request) -> ActivePolicy:
    return policy_state(request).snapshot().model_copy(update={"baseline_digest": baseline_digest(gateway.policy)})


@app.post("/policy/change-preview", response_model=ChangeReview)
def change_preview(review: ReviewRequest, request: Request) -> ChangeReview:
    return policy_state(request).review(gateway.policy, review)


@app.post("/policy/approve", response_model=ActivePolicy)
def approve_policy(approval: ApproveRequest, request: Request) -> ActivePolicy:
    return policy_state(request).approve(gateway.policy, approval).model_copy(update={"baseline_digest": baseline_digest(gateway.policy)})


def report_store() -> ReportStore:
    return ReportStore(gateway.audit.path.with_name("latest-assessment.json"))


@app.post("/assess", response_model=Assessment)
def assess(request: Request, profile: PolicyProfile | None = None) -> Assessment:
    if not assessment_lock.acquire(blocking=False):
        raise HTTPException(status_code=429, detail="An assessment is already running.")
    try:
        with policy_state(request).enforce(gateway.policy, profile) as active:
            selected = active.profile
            report = SecurityAgent(configured(selected, request, active=active), selected, live_enabled=not PUBLIC_DEMO,
                                   environment="public-demo" if PUBLIC_DEMO else "private").assess()
            if PUBLIC_DEMO:
                if not request.state.demo_session.save_report(report):
                    raise HTTPException(status_code=413, detail="Assessment exceeds the demo evidence size limit; use a smaller profile.")
            else:
                report_store().save(report)
            return report
    finally:
        assessment_lock.release()


@app.get("/assessment/latest", response_model=Assessment | None)
def latest_assessment(request: Request) -> Assessment | None:
    return request.state.demo_session.report if PUBLIC_DEMO else report_store().load()


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "service": "sentinel", "mode": "public-demo" if PUBLIC_DEMO else "private"}


@app.get("/demo/evidence", response_model=PublicEvidence | None)
def demo_evidence() -> PublicEvidence | None:
    # Only the separate, schema-validated public snapshot is ever exposed.
    return load_evidence(DEMO_EVIDENCE_PATH) if PUBLIC_DEMO else None


@app.get("/policy/default", response_model=PolicyProfile)
def default_profile() -> PolicyProfile:
    return PolicyProfile()


@app.post("/policy/validate", response_model=PolicyProfile)
def validate_profile(profile: PolicyProfile) -> PolicyProfile:
    """Validate and normalize a draft, without execution or audit side effects."""
    return profile


@app.post("/agents/matrix", response_model=AgentMatrix)
def agent_matrix(profile: PolicyProfile) -> AgentMatrix:
    """Inspect exact configured agent/target decisions without tools or audit."""
    return build_matrix(gateway.policy, profile)


@app.post("/policy/impact", response_model=ImpactReport)
def impact(request: ImpactRequest) -> ImpactReport:
    """Evaluate a bounded, request-local counterfactual; no tools or audit access."""
    return compare_profiles(gateway.policy, request.current, request.proposed)


@app.post("/policy/restore-preview", response_model=RestorePreview)
def restore_preview(request: ImpactRequest) -> RestorePreview:
    """Reverify a proposed historical snapshot under the current trust ceiling."""
    return review_restore(gateway.policy, request.current, request.proposed)


@app.post("/policy/remediate", response_model=RemediationPlan)
def remediate(profile: PolicyProfile, request: Request) -> RemediationPlan:
    """Generate bounded independent candidates; never execute or apply a patch."""
    if not remediation_lock.acquire(blocking=False):
        raise HTTPException(status_code=429, detail="A remediation plan is already running.")
    try:
        report = request.state.demo_session.report if PUBLIC_DEMO else report_store().load()
        snapshot = load_evidence(DEMO_EVIDENCE_PATH) if PUBLIC_DEMO else None
        return build_plan(gateway.policy, profile, report=report, snapshot=snapshot,
                          expected_binding=binding_for(policy_state(request).snapshot()))
    finally:
        remediation_lock.release()


@app.post("/policy/evaluate", response_model=Decision)
def evaluate_scenario(request: ScenarioRequest, http_request: Request) -> Decision:
    action = ActionRequest(agent_id="research-bot", task="Fixed policy lab scenario",
                           **SCENARIOS[request.scenario])
    with policy_state(http_request).enforce(gateway.policy, request.profile) as active:
        decision = configured(active.profile, http_request, active=active).handle(action)
    if PUBLIC_DEMO:
        if action.action in {"read_repository", "read_branch"}:
            if not decision.simulation_safe:
                raise HTTPException(status_code=500, detail="Simulation safety invariant violated.")
        elif action.action not in {"read_document", "list_issues"}:
            # A denied action is enforced, not simulated. Never disclose
            # output or claim a denied action executed.
            if not (decision.mode == "enforced" and decision.verdict in {Verdict.BLOCK, Verdict.REVIEW}
                    and decision.policy_verdict == decision.verdict
                    and decision.execution_status == "not_attempted"
                    and not decision.executed and decision.result is None
                    and decision.adapter_kind is None and not decision.unexpected_result_redacted):
                raise HTTPException(status_code=500, detail="Enforcement safety invariant violated.")
    return decision


@app.post("/policy/preview", response_model=PreviewResult)
def preview(request: PreviewRequest, http_request: Request) -> PreviewResult:
    action = ActionRequest(agent_id=request.agent_id, action=request.action,
                           resource=request.resource, destination=request.destination,
                           task="User-defined synthetic policy probe")
    decision = configured(request.profile, http_request).preview(action)
    return PreviewResult(decision=decision.preview_evidence(), expected=request.expected,
                         matched=decision.verdict == request.expected and decision.simulation_safe,
                         simulation_safe=decision.simulation_safe)


@app.post("/evaluate", response_model=Decision)
def evaluate(request: ActionRequest, http_request: Request) -> Decision:
    # Legacy API enforces the same server-approved profile.
    if PUBLIC_DEMO:
        raise HTTPException(status_code=404, detail="Not available in the public demo.")
    with policy_state(http_request).enforce(gateway.policy) as active:
        return configured(active.profile, http_request, active=active).handle(request)


@app.get("/events")
def events(request: Request) -> list[dict]:
    return (request.state.demo_session.audit if PUBLIC_DEMO else gateway.audit).recent()


@app.get("/", response_class=HTMLResponse)
def index() -> str:
    return (STATIC / "index.html").read_text(encoding="utf-8").replace(
        "__SENTINEL_PUBLIC_ORIGIN__", PUBLIC_ORIGIN if PUBLIC_DEMO else "")
