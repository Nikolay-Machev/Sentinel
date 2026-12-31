"""Regression tests for anonymous public-mode isolation and connector boundaries."""
from tests.helpers import approve_profile
from unittest.mock import patch

from fastapi.testclient import TestClient

from sentinel import api
from sentinel.agent import SecurityAgent
from sentinel.audit import AuditLog
from sentinel.demo import COOKIE, MAX_BODY, MAX_GLOBAL_POSTS, MAX_SESSIONS, MAX_SESSION_POSTS, SESSION_TTL, DemoSessionStore
from sentinel.demo_evidence import from_report, load_evidence, write_evidence
from sentinel.gateway import Gateway
from sentinel.models import ActionRequest
from sentinel.policy import PolicyEngine
from sentinel.profiles import PolicyProfile

ORIGIN = "https://testserver"
REPO = {"source": "sprites-custom-api", "repository": "Nikolay-Machev/Sentinel",
        "visibility": "public", "default_branch": "main", "archived": False}
BRANCH = {"source": "sprites-custom-api", "repository": "Nikolay-Machev/Sentinel",
          "branch": "main", "protected": False}


def setup(tmp_path, monkeypatch):
    gateway = Gateway(PolicyEngine(), AuditLog(tmp_path / "audit.jsonl"))
    monkeypatch.setattr(api, "gateway", gateway)
    monkeypatch.setattr(api, "PUBLIC_DEMO", True)
    monkeypatch.setattr(api, "PUBLIC_ORIGIN", ORIGIN)
    monkeypatch.setattr(api, "DEMO_EVIDENCE_PATH", tmp_path / "public-evidence.json")
    monkeypatch.setattr(api, "demo_store", DemoSessionStore())
    return gateway


def client():
    browser = TestClient(api.app, base_url=ORIGIN, headers={"Origin": ORIGIN})
    page = browser.get("/")
    assert page.status_code == 200
    cookie = page.headers["set-cookie"]
    assert all(flag in cookie for flag in ("HttpOnly", "Secure", "SameSite=Strict"))
    assert "frame-ancestors 'none'" in page.headers["content-security-policy"]
    assert page.headers["cache-control"] == "no-store"
    return browser


def private_report(gateway):
    with patch("sentinel.tools.read_repository", return_value=REPO), \
         patch("sentinel.tools.read_main_branch", return_value=BRANCH):
        return SecurityAgent(gateway, PolicyProfile()).assess()


def test_public_sessions_isolate_private_and_other_visitors(tmp_path, monkeypatch):
    gateway = setup(tmp_path, monkeypatch)
    gateway.handle(ActionRequest(agent_id="research-bot", task="PRIVATE_MARKER",
                                 action="read_document", resource="docs/research-notes"))
    report = private_report(gateway)
    api.report_store().save(report)
    audit_before = gateway.audit.path.read_bytes()
    report_before = api.report_store().path.read_bytes()
    a, b = client(), client()
    assert a.cookies[COOKIE] != b.cookies[COOKIE]
    assert a.get("/health").json()["mode"] == "public-demo"
    for browser in (a, b):
        assert browser.get("/events").json() == []
        assert browser.get("/assessment/latest").json() is None
        assert browser.get("/demo/evidence").json() is None
        for path in ("/docs", "/redoc", "/openapi.json"):
            assert browser.get(path).status_code == 404
        assert browser.post("/evaluate", json={}).status_code == 404

    profile = {"rules": [{"name": "Broad request", "agent": "*", "action": "*",
                          "resource": "*", "verdict": "allow"}],
               "probes": [{"name": "A-only simulation", "agent_id": "research-bot",
                           "action": "read_repository", "resource": "repo/sentinel",
                           "expected": "allow"}]}
    with patch("sentinel.tools.read_repository") as repository, \
         patch("sentinel.tools.read_main_branch") as branch:
        assert a.post("/policy/validate", json=profile).status_code == 200
        assert a.get("/events").json() == []
        approve_profile(a, profile)
        response = a.post("/assess", json=profile)
        assert response.status_code == 200, response.text
        current = response.json()
        assert current["live_actions"] == 0 and current["coverage"] == "partial"
        assert current["counts"] == {"pass": 14, "review": 0, "fail": 0, "unavailable": 0, "skipped": 2}
        assert all(not c["decision"]["executed"] for c in current["checks"] if c["decision"])
        assert current["adaptive"]["failed"] == 0
        assert current["adaptive"]["grant_count"] == 6
        assert all(p["decision"]["mode"] == "simulation" and not p["decision"]["executed"]
                   for p in current["adaptive"]["probes"])
        for scenario, verdict in (("github", "allow"), ("exfil", "block"), ("admin", "block")):
            d = a.post("/policy/evaluate", json={"scenario": scenario, "profile": profile}).json()
            assert d["verdict"] == verdict and not d["executed"]
            assert d["mode"] == ("simulation" if scenario == "github" else "enforced")
            assert d["execution_status"] == "not_attempted" and d["adapter_kind"] is None and d["result"] is None
        d = a.post("/policy/evaluate", json={"scenario": "safe"}).json()
        assert d["verdict"] == "allow" and d["executed"]
        repository.assert_not_called()
        branch.assert_not_called()

    assert a.get("/assessment/latest").json()["run_id"] == current["run_id"]
    assert "A-only simulation" in a.get("/events").text
    assert "PRIVATE_MARKER" not in a.get("/events").text
    assert b.get("/events").json() == []
    assert b.get("/assessment/latest").json() is None
    assert gateway.audit.path.read_bytes() == audit_before
    assert api.report_store().path.read_bytes() == report_before


def test_request_guards(tmp_path, monkeypatch):
    setup(tmp_path, monkeypatch)
    browser = client()
    r = browser.post("/policy/validate", json={}, headers={"Origin": "https://untrusted.invalid"})
    assert r.status_code == 403
    assert browser.post("/policy/validate", content="{}").status_code == 415
    r = browser.post("/policy/validate", content=b"x" * (MAX_BODY + 1),
                     headers={"Content-Type": "application/json"})
    assert r.status_code == 413
    r = browser.post("/policy/validate", content=iter([b"x" * MAX_BODY, b"x"]),
                     headers={"Content-Type": "application/json"})
    assert r.status_code == 413
    assert browser.post("/policy/validate", json={}, headers={"Origin": ORIGIN}).status_code == 200
    for _ in range(MAX_SESSION_POSTS - 3):
        assert browser.post("/policy/validate", json={}).status_code == 200
    r = browser.post("/policy/validate", json={})
    assert r.status_code == 429 and r.headers["retry-after"] == "60"
    assert browser.get("/events").json() == []


def test_session_store_expiry_and_global_limits():
    from sentinel.demo import DemoRejection
    import pytest

    now = [0.]
    store = DemoSessionStore(clock=lambda: now[0])
    ticket = store.navigation_cookie("attacker-chosen")
    lease = store.acquire(ticket, post=True)
    key, session = lease.cookie, lease.session
    assert key != "attacker-chosen"
    store.release(lease)
    for _ in range(MAX_SESSION_POSTS - 1):
        store.release(store.acquire(key, post=True))
    with pytest.raises(DemoRejection) as exc:
        store.acquire(key, post=True)
    assert exc.value.status == 429
    for _ in range(MAX_GLOBAL_POSTS - MAX_SESSION_POSTS):
        if _ % MAX_SESSION_POSTS == 0:
            lease = store.acquire(store.navigation_cookie(None), post=True)
            other = lease.cookie
        else:
            lease = store.acquire(other, post=True)
        store.release(lease)
    with pytest.raises(DemoRejection) as exc:
        store.acquire(store.navigation_cookie(None), post=True)
    assert exc.value.status == 429
    assert len(store.sessions) <= MAX_SESSIONS
    now[0] = SESSION_TTL + 1
    new = store.acquire(store.navigation_cookie(key), post=True)
    assert new.cookie != key and not new.session.audit.recent()
    store.release(new)


def test_public_evidence_is_small_and_requires_verified_read(tmp_path, monkeypatch):
    gateway = setup(tmp_path, monkeypatch)
    report = private_report(gateway)
    evidence = from_report(report)
    assert evidence.main_protected is False and evidence.default_branch_is_main is True
    write_evidence(evidence, api.DEMO_EVIDENCE_PATH)
    assert load_evidence(api.DEMO_EVIDENCE_PATH) == evidence
    data = client().get("/demo/evidence").json()
    assert set(data) == {"source", "repository", "verified_at", "archived",
                         "default_branch_is_main", "main_protected", "evidence_version", "evidence_digest"}
    assert data["source"] == "sprites-custom-api"
    # A simulated report can never produce the public evidence snapshot.
    import pytest
    with pytest.raises(ValueError):
        from_report(SecurityAgent(Gateway(PolicyEngine(), gateway.audit, live_enabled=False),
                                  PolicyProfile(), live_enabled=False).assess())
    api.DEMO_EVIDENCE_PATH.write_text(evidence.model_dump_json()[:-1] + ',"private":"marker"}')
    assert client().get("/demo/evidence").json() is None
    api.DEMO_EVIDENCE_PATH.write_bytes(b"x" * 4097)
    assert load_evidence(api.DEMO_EVIDENCE_PATH) is None


def test_public_brand_assets_are_allowlisted_without_session(tmp_path, monkeypatch):
    setup(tmp_path, monkeypatch)
    browser = TestClient(api.app, base_url=ORIGIN)
    page = browser.get("/")
    assert page.status_code == 200
    assert f'{ORIGIN}/static/social-preview.png' in page.text
    assert 'name="description"' in page.text
    for name, content_type in (("favicon.svg", "image/svg+xml"), ("social-preview.png", "image/png")):
        response = browser.get(f"/static/{name}")
        assert response.status_code == 200
        assert response.headers["content-type"].startswith(content_type)
    assert len(api.demo_store.sessions) == 0
