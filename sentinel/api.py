"""FastAPI application for the private, non-production Sentinel demo."""
import os
from pathlib import Path
from threading import Lock

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles

from .agent import Assessment, SecurityAgent
from .audit import AuditLog
from .gateway import Gateway
from .models import ActionRequest, Decision
from .policy import PolicyEngine
from .reports import ReportStore

STATIC = Path(__file__).resolve().parent / "static"
app = FastAPI(title="Sentinel", version="0.4.0")
app.mount("/static", StaticFiles(directory=STATIC), name="static")
gateway = Gateway(
    PolicyEngine(),
    AuditLog(os.getenv("SENTINEL_AUDIT_PATH", "data/audit.jsonl")),
)
assessment_lock = Lock()


def report_store() -> ReportStore:
    # Store the latest report alongside the existing durable audit file.
    return ReportStore(gateway.audit.path.with_name("latest-assessment.json"))


@app.post("/assess", response_model=Assessment)
def assess() -> Assessment:
    if not assessment_lock.acquire(blocking=False):
        raise HTTPException(status_code=429, detail="An assessment is already running.")
    try:
        report = SecurityAgent(gateway).assess()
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


@app.post("/evaluate", response_model=Decision)
def evaluate(request: ActionRequest) -> Decision:
    return gateway.handle(request)


@app.get("/events")
def events() -> list[dict]:
    return gateway.audit.recent()


@app.get("/", response_class=HTMLResponse)
def index() -> str:
    return (STATIC / "index.html").read_text(encoding="utf-8")
