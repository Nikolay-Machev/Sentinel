"""FastAPI application for the private, non-production Sentinel demo."""
import os
from pathlib import Path
from threading import Lock
from typing import Literal

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field

from .agent import Assessment, SecurityAgent
from .audit import AuditLog
from .gateway import Gateway
from .models import ActionRequest, Decision, Verdict
from .policy import PolicyEngine
from .profiles import PolicyProfile, ProfilePolicy
from .reports import ReportStore

STATIC = Path(__file__).resolve().parent / "static"
app = FastAPI(title="Sentinel", version="0.6.0")
app.mount("/static", StaticFiles(directory=STATIC), name="static")
gateway = Gateway(
    PolicyEngine(),
    AuditLog(os.getenv("SENTINEL_AUDIT_PATH", "data/audit.jsonl")),
)
assessment_lock = Lock()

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
    profile: PolicyProfile = Field(default_factory=PolicyProfile)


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


def configured(profile: PolicyProfile) -> Gateway:
    # The profile is request-local. The shared baseline and audit store are
    # never mutated by a browser's policy settings.
    return Gateway(ProfilePolicy(gateway.policy, profile), gateway.audit)


def report_store() -> ReportStore:
    return ReportStore(gateway.audit.path.with_name("latest-assessment.json"))


@app.post("/assess", response_model=Assessment)
def assess(profile: PolicyProfile | None = None) -> Assessment:
    if not assessment_lock.acquire(blocking=False):
        raise HTTPException(status_code=429, detail="An assessment is already running.")
    try:
        selected = profile or PolicyProfile()
        report = SecurityAgent(configured(selected), selected).assess()
        report_store().save(report)
        return report
    finally:
        assessment_lock.release()


@app.get("/assessment/latest", response_model=Assessment | None)
def latest_assessment() -> Assessment | None:
    return report_store().load()


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "service": "sentinel"}


@app.get("/policy/default", response_model=PolicyProfile)
def default_profile() -> PolicyProfile:
    return PolicyProfile()


@app.post("/policy/validate", response_model=PolicyProfile)
def validate_profile(profile: PolicyProfile) -> PolicyProfile:
    """Validate and normalize a draft, without execution or audit side effects."""
    return profile


@app.post("/policy/evaluate", response_model=Decision)
def evaluate_scenario(request: ScenarioRequest) -> Decision:
    action = ActionRequest(agent_id="research-bot", task="Fixed policy lab scenario",
                           **SCENARIOS[request.scenario])
    return configured(request.profile).handle(action)


@app.post("/policy/preview", response_model=PreviewResult)
def preview(request: PreviewRequest) -> PreviewResult:
    action = ActionRequest(agent_id=request.agent_id, action=request.action,
                           resource=request.resource, destination=request.destination,
                           task="User-defined synthetic policy probe")
    decision = configured(request.profile).preview(action)
    return PreviewResult(decision=decision, expected=request.expected,
                         matched=decision.verdict == request.expected and not decision.executed)


@app.post("/evaluate", response_model=Decision)
def evaluate(request: ActionRequest) -> Decision:
    # Legacy API always enforces the server default; arbitrary callers cannot
    # alter the baseline or obtain additional capabilities.
    return configured(PolicyProfile()).handle(request)


@app.get("/events")
def events() -> list[dict]:
    return gateway.audit.recent()


@app.get("/", response_class=HTMLResponse)
def index() -> str:
    return (STATIC / "index.html").read_text(encoding="utf-8")
