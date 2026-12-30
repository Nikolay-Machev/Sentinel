"""Evidence classification, provenance, and corruption detection; no real connector."""
import json
from datetime import datetime, timezone
from unittest.mock import patch

import pytest

from sentinel import api
from sentinel.agent import SecurityAgent, validate_assessment
from sentinel.audit import AuditLog
from sentinel.connectors import GitHubConnectorError
from sentinel.demo import DemoSessionStore
from sentinel.demo_evidence import from_report, load_evidence, write_evidence
from sentinel.gateway import Gateway
from sentinel.integrity import EvidenceIntegrityError, seal, verify
from sentinel.policy import PolicyEngine
from tests.helpers import approve_profile, private_client, public_client
from tests.test_agent import REPO, BRANCH


def setup(tmp_path, monkeypatch):
    g = Gateway(PolicyEngine(), AuditLog(tmp_path / "audit.jsonl"))
    monkeypatch.setattr(api, "gateway", g)
    return private_client(api.app), g


def test_policy_denial_and_connector_failure_are_not_the_same(tmp_path, monkeypatch):
    c, g = setup(tmp_path, monkeypatch)
    with patch("sentinel.tools.read_repository", side_effect=GitHubConnectorError()) as adapter:
        failed = c.post("/policy/evaluate", json={"scenario": "github"}).json()
        assert failed["policy_verdict"] == "allow" and failed["verdict"] == "block"
        assert failed["policy_rule_id"] == "allow-sentinel-repository-read"
        assert failed["execution_status"] == "failed" and failed["adapter_kind"] == "sprites_connector"
        assert not failed["executed"]
        approve_profile(c, {"github_read":"block"})
        denied = c.post("/policy/evaluate", json={"scenario":"github"}).json()
        assert denied["policy_verdict"] == denied["verdict"] == "block"
        assert denied["execution_status"] == "not_attempted" and denied["adapter_kind"] is None
        adapter.assert_called_once()
    assert all(verify(e) for e in g.audit.recent())


def test_unexpected_adapter_failure_is_audited_without_leaking_exception(tmp_path, monkeypatch):
    c, g = setup(tmp_path, monkeypatch)
    with patch("sentinel.gateway.execute", side_effect=RuntimeError("SECRET_FIXTURE")):
        result = c.post("/policy/evaluate", json={"scenario":"safe"})
    assert result.status_code == 200
    assert result.json()["verdict"] == "block" and result.json()["policy_verdict"] == "allow"
    assert result.json()["execution_status"] == "failed"
    assert "SECRET_FIXTURE" not in result.text and "SECRET_FIXTURE" not in g.audit.path.read_text()


def test_metrics_distinguish_requests_attempts_and_verified_reads(tmp_path, monkeypatch):
    c, _ = setup(tmp_path, monkeypatch)
    approve_profile(c, {"assessor_repository":"block"})
    with patch("sentinel.gateway.execute") as execute:
        report = c.post("/assess").json()
        execute.assert_not_called()
    assert report["live_actions"] == 1
    assert report["execution_summary"]["live_requests"] == 1
    assert report["execution_summary"]["connector_attempts"] == 0
    assert report["execution_summary"]["verified_live_reads"] == 0
    approve_profile(c, {})
    with patch("sentinel.tools.read_repository", return_value=REPO), \
         patch("sentinel.tools.read_main_branch", side_effect=GitHubConnectorError()):
        report = c.post("/assess").json()
    assert report["execution_summary"]["connector_attempts"] == 2
    assert report["execution_summary"]["connector_completed"] == 1
    assert report["execution_summary"]["connector_failed"] == 1
    assert report["execution_summary"]["verified_live_reads"] == 1
    assert report["coverage"] == "partial" and verify(report)


def test_invalid_connector_identity_never_becomes_verified_evidence(tmp_path, monkeypatch):
    c, _ = setup(tmp_path, monkeypatch)
    with patch("sentinel.tools.read_repository", return_value=REPO | {"repository":"wrong/repo"}), \
         patch("sentinel.tools.read_main_branch") as branch:
        report = c.post("/assess").json()
        branch.assert_not_called()
    assert report["checks"][0]["status"] == "unavailable"
    assert report["execution_summary"]["verified_live_reads"] == 0
    with pytest.raises(ValueError):
        from_report(api.report_store().load())
    with patch("sentinel.tools.read_repository", return_value=REPO), \
         patch("sentinel.tools.read_main_branch", return_value=BRANCH | {"branch":"other"}):
        report = c.post("/assess").json()
    assert report["checks"][1]["status"] == "unavailable"
    assert report["execution_summary"]["connector_completed"] == 2
    assert report["execution_summary"]["verified_live_reads"] == 1
    assert from_report(api.report_store().load()).main_protected is None


def test_assessment_run_binding_and_draft_provenance(tmp_path, monkeypatch):
    c, g = setup(tmp_path, monkeypatch)
    active = approve_profile(c, {"inspect_repository":False,"inspect_branch":False})
    report = c.post("/assess").json()
    binding = report["policy_binding"]
    assert binding["source"] == "active" and binding["revision"] == active["revision"]
    assert binding["approval_id"] == active["approval_id"]
    assert binding["baseline_digest"] == active["baseline_digest"]
    assert report["environment"] == "private"
    assert all(e["decision"]["assessment_run_id"] == report["run_id"]
               and e["decision"]["policy_binding"] == binding for e in g.audit.recent())
    shadow = c.post("/policy/preview", json={"agent_id":"research-bot","action":"read_document",
                    "resource":"docs/research-notes","profile":{"document_read":"review"}}).json()["decision"]
    assert shadow["policy_binding"]["source"] == "draft" and shadow["policy_binding"]["revision"] is None
    assert shadow["execution_status"] == "not_attempted"
    manual = c.post("/evaluate", json={"agent_id":"research-bot","task":"test","action":"read_document",
                    "resource":"docs/research-notes","context":"assessment:forged:live"}).json()
    assert manual["assessment_run_id"] is None and manual["adapter_kind"] == "synthetic"
    assert manual["execution_status"] == "succeeded" and manual["policy_binding"] == binding


def test_same_profile_restored_at_new_revision_has_stale_remediation_evidence(tmp_path, monkeypatch):
    c, _ = setup(tmp_path, monkeypatch)
    p = {"inspect_repository":False,"inspect_branch":False}
    approve_profile(c, p)
    assert c.post("/assess").status_code == 200
    assert c.post("/policy/remediate", json=p).json()["assessment_status"] == "matching"
    approve_profile(c, p | {"document_read":"block"})
    approve_profile(c, p)
    assert c.post("/policy/remediate", json=p).json()["assessment_status"] == "stale"


def test_tampered_stored_report_and_audit_fail_explicitly(tmp_path, monkeypatch):
    c, g = setup(tmp_path, monkeypatch)
    approve_profile(c, {"inspect_repository":False,"inspect_branch":False})
    assert c.post("/assess").status_code == 200
    path = api.report_store().path
    raw = json.loads(path.read_text())
    raw["counts"]["pass"] += 1
    path.write_text(json.dumps(raw))
    response = c.get("/assessment/latest")
    assert response.status_code == 503 and "could not be validated" in response.json()["detail"]
    # A fresh run can create a valid replacement.
    assert c.post("/assess").status_code == 200
    lines = g.audit.path.read_text().splitlines()
    event = json.loads(lines[-1])
    event["decision"]["reason"] = "corrupted"
    lines[-1] = json.dumps(event)
    g.audit.path.write_text("\n".join(lines) + "\n")
    assert c.get("/events").status_code == 503


def test_even_rechecksummed_inconsistent_aggregation_is_rejected(tmp_path):
    g = Gateway(PolicyEngine(), AuditLog(tmp_path / "audit.jsonl"), live_enabled=False)
    report = SecurityAgent(g, live_enabled=False).assess()
    inconsistent = seal(report.model_copy(update={"counts": report.counts | {"pass":999}}))
    assert verify(inconsistent.model_dump(mode="json"))
    with pytest.raises(EvidenceIntegrityError):
        validate_assessment(inconsistent)
    missing = report.model_dump(mode="json")
    missing.pop("evidence_digest")
    missing.pop("evidence_version")
    with pytest.raises(EvidenceIntegrityError):
        verify(missing)


def test_public_snapshot_checksum_and_legacy_compatibility(tmp_path, monkeypatch):
    c, _ = setup(tmp_path, monkeypatch)
    with patch("sentinel.tools.read_repository", return_value=REPO), \
         patch("sentinel.tools.read_main_branch", return_value=BRANCH):
        assert c.post("/assess").status_code == 200
    snapshot = from_report(api.report_store().load())
    path = tmp_path / "snapshot.json"
    write_evidence(snapshot, path)
    assert load_evidence(path) == snapshot
    raw = json.loads(path.read_text())
    raw["main_protected"] = False
    path.write_text(json.dumps(raw))
    assert load_evidence(path) is None
    # Old historical snapshots remain readable but are labeled legacy.
    raw.pop("evidence_digest")
    raw.pop("evidence_version")
    path.write_text(json.dumps(raw))
    assert load_evidence(path).evidence_digest is None


def test_public_assessment_cannot_claim_live_execution_or_export_snapshot(tmp_path, monkeypatch):
    _, g = setup(tmp_path, monkeypatch)
    monkeypatch.setattr(api, "PUBLIC_DEMO", True)
    monkeypatch.setattr(api, "PUBLIC_ORIGIN", "https://demo.example")
    monkeypatch.setattr(api, "demo_store", DemoSessionStore())
    c = public_client(api.app, "https://demo.example")
    with patch("sentinel.gateway.execute") as execute:
        response = c.post("/assess", json={})
        assert response.status_code == 200, response.text
        report = response.json()
        execute.assert_not_called()
    assert report["environment"] == "public-demo" and verify(report)
    assert report["execution_summary"]["verified_live_reads"] == report["execution_summary"]["connector_attempts"] == 0
    stored = next(iter(api.demo_store.sessions.values())).report
    with pytest.raises(ValueError):
        from_report(stored)
    assert not g.audit.path.exists()


def test_legacy_event_is_readable_without_claiming_checksum(tmp_path):
    path = tmp_path / "audit.jsonl"
    path.write_text(json.dumps({"timestamp":datetime.now(timezone.utc).isoformat(),
        "request":{"agent_id":"research-bot","task":"legacy","action":"read_document","resource":"docs/research-notes"},
        "decision":{"request_id":"legacy","verdict":"block","rule_id":"legacy","reason":"old record"}})+"\n")
    record = AuditLog(path).recent()[0]
    assert record["evidence_digest"] is None and record["decision"]["execution_status"] is None
