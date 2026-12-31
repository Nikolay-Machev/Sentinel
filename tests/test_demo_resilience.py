"""Exercise public resource and isolation boundaries entirely in-process."""
from tests.helpers import approve_profile
import asyncio
import os
import subprocess
import sys
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from sentinel import api, demo
from sentinel.demo import (
    COOKIE, MAX_ADMISSIONS, MAX_GLOBAL_HEAVY, MAX_IN_FLIGHT,
    MAX_IN_FLIGHT_POSTS, MAX_JSON_DEPTH, MAX_JSON_DELIMITERS, MAX_SESSIONS,
    MAX_SESSION_HEAVY, MAX_SESSION_READS, POST_WINDOW, SESSION_MAX_AGE, SESSION_TTL,
    DemoRejection, DemoSessionStore, MemoryAudit, PublicDemoGuard, validate_public_origin,
)
from sentinel.models import ActionRequest, Decision, Verdict
from sentinel.profiles import PolicyProfile
from tests.test_public_demo import ORIGIN, setup, client


def issue(store):
    lease = store.acquire(store.navigation_cookie(None), post=True)
    result = lease.cookie, lease.session
    store.release(lease)
    return result


def assert_rejected(call, status):
    with pytest.raises(DemoRejection) as caught:
        call()
    assert caught.value.status == status
    return caught.value


@pytest.mark.parametrize("value", ["", "http://demo.example", "https://demo.example:443",
    "https://demo.example/path", "https://demo.example?x=1", "https://demo.example#x",
    "https://user@demo.example", "https://demo.example:0", "https://*.example",
    "https://demo.example\n"])
def test_public_origin_rejects_unsafe_or_missing_values(value):
    with pytest.raises(RuntimeError, match="SENTINEL_PUBLIC_ORIGIN"):
        validate_public_origin(value)


def test_canonical_https_origin():
    assert validate_public_origin("https://demo.example/") == "https://demo.example"
    assert validate_public_origin("https://demo.example:8443") == "https://demo.example:8443"


def test_api_requests_without_session_never_mint_or_execute(tmp_path, monkeypatch):
    setup(tmp_path, monkeypatch)
    anonymous = TestClient(api.app, base_url=ORIGIN, headers={"Origin": ORIGIN})
    with patch.object(api, "configured") as configured:
        for path in ("/events", "/assessment/latest", "/demo/evidence", "/policy/default"):
            r = anonymous.get(path)
            assert r.status_code == 409 and "set-cookie" not in r.headers
            assert r.headers["x-sentinel-demo-session"] == "required"
        r = anonymous.post("/policy/evaluate", json={"scenario": "safe"},
                           headers={"Cookie": f"{COOKIE}={'x' * 43}"})
        assert r.status_code == 409 and "set-cookie" not in r.headers
        configured.assert_not_called()
    assert not api.demo_store.sessions
    assert anonymous.get("/health").status_code == 200
    assert anonymous.get("/static/dashboard.js").status_code == 200
    assert not api.demo_store.sessions


def test_exact_route_origin_host_and_method_allowlist(tmp_path, monkeypatch):
    setup(tmp_path, monkeypatch)
    visitor = client()
    for method, path in [("GET", "/login"), ("POST", "/auth/login"), ("GET", "/static/login.js"),
                         ("GET", "/openapi.json"), ("GET", "/evaluate/"), ("POST", "/evaluate"),
                         ("PUT", "/policy/validate"), ("POST", "/policy/validate/"),
                         ("GET", "/static/../login")]:
        assert visitor.request(method, path).status_code == 404
    assert visitor.post("/policy/validate", json={}).status_code == 200
    session = next(iter(api.demo_store.sessions.values()))
    before = (len(session.posts), len(session.reads), session.last_seen)
    for header in [[], [("Origin", "null")], [("Origin", "https://evil.example")],
                   [("Origin", ORIGIN), ("Origin", ORIGIN)]]:
        # Use the cookie but no automatic default Origin for these cases.
        raw = TestClient(api.app, base_url=ORIGIN, cookies=visitor.cookies)
        assert raw.post("/policy/validate", json={}, headers=header).status_code == 403
    assert visitor.post("/policy/validate", json={}, headers={"Host": "other.example",
                        "X-Forwarded-Host": "testserver"}).status_code == 403
    assert visitor.get("/events", headers={"Sec-Fetch-Site": "same-site"}).status_code == 403
    assert visitor.get("/events", headers={"Origin": "https://other.example"}).status_code == 403
    assert (len(session.posts), len(session.reads), session.last_seen) == before


def test_admissions_saturate_without_evicting_live_sessions(tmp_path, monkeypatch):
    setup(tmp_path, monkeypatch)
    now = [0.]
    store = DemoSessionStore(clock=lambda: now[0])
    monkeypatch.setattr(api, "demo_store", store)
    original = client()
    assert original.post("/policy/evaluate", json={"scenario": "safe"}).status_code == 200
    old_cookie = original.cookies[COOKIE]
    for _ in range(MAX_ADMISSIONS - 1):
        issue(store)
    waiting = client()
    assert waiting.get("/").status_code == 200
    blocked = waiting.post("/policy/evaluate", json={"scenario": "safe"})
    assert blocked.status_code == 429
    assert "set-cookie" not in blocked.headers
    assert len(store.sessions) == MAX_ADMISSIONS
    now[0] += POST_WINDOW
    for _ in range(MAX_SESSIONS - MAX_ADMISSIONS):
        issue(store)
    assert_rejected(lambda: store.acquire(store.navigation_cookie(None), post=True), 429)
    assert len(store.sessions) == MAX_SESSIONS and old_cookie in store.sessions
    assert len(original.get("/events").json()) == 1
    assert original.get("/").status_code == 200
    assert original.cookies[COOKIE] == old_cookie


def test_idle_expiry_restart_and_absolute_lifetime(tmp_path, monkeypatch):
    setup(tmp_path, monkeypatch)
    now = [0.]
    store = DemoSessionStore(clock=lambda: now[0])
    monkeypatch.setattr(api, "demo_store", store)
    browser = client()
    assert browser.post("/policy/evaluate", json={"scenario": "safe"}).status_code == 200
    old = browser.cookies[COOKIE]
    now[0] = SESSION_TTL
    r = browser.get("/events")
    assert r.status_code == 409 and r.headers["x-sentinel-demo-session"] == "required"
    assert "set-cookie" not in r.headers
    assert browser.get("/").status_code == 200 and browser.cookies[COOKIE] != old
    assert browser.get("/events").json() == []
    assert not store.sessions
    assert browser.post("/policy/validate", json={}).status_code == 200
    key = browser.cookies[COOKIE]
    for _ in range(7):
        now[0] += SESSION_TTL / 2
        store.release(store.acquire(key))
    now[0] += SESSION_TTL / 2
    assert_rejected(lambda: store.acquire(key), 409)
    monkeypatch.setattr(api, "demo_store", DemoSessionStore())
    assert browser.post("/assess", json={}).status_code == 409
    assert browser.get("/").status_code == 200


def test_rejected_and_expired_pinned_leases_do_not_extend_or_escape_capacity():
    now = [0.]
    store = DemoSessionStore(clock=lambda: now[0])
    key, session = issue(store)
    for _ in range(MAX_SESSION_READS):
        store.release(store.acquire(key))
    now[0] = 1
    assert_rejected(lambda: store.acquire(key), 429)
    assert session.last_seen == 0
    now[0] = POST_WINDOW
    lease = store.acquire(key, post=True)
    now[0] = POST_WINDOW + SESSION_TTL
    assert_rejected(lambda: store.acquire(key), 409)
    assert key in store.sessions and store.in_flight_posts == 1
    store.release(lease)
    assert key not in store.sessions and store.in_flight_posts == 0


def test_concurrent_writes_are_bounded_and_reads_have_capacity():
    store = DemoSessionStore()
    keys = [issue(store)[0] for _ in range(MAX_IN_FLIGHT_POSTS + 1)]
    first = store.acquire(keys[0], post=True)
    assert_rejected(lambda: store.acquire(keys[0], post=True), 429)
    posts = [first] + [store.acquire(k, post=True) for k in keys[1:MAX_IN_FLIGHT_POSTS]]
    assert_rejected(lambda: store.acquire(keys[-1], post=True), 429)
    reads = [store.acquire(keys[-1]) for _ in range(MAX_IN_FLIGHT - MAX_IN_FLIGHT_POSTS)]
    assert_rejected(lambda: store.acquire(keys[-1]), 429)
    for lease in posts + reads:
        store.release(lease)
    assert store.in_flight == store.in_flight_posts == 0
    store.release(store.acquire(keys[-1], post=True))


def test_heavy_work_budget_is_separate_from_ordinary_post_budget():
    store = DemoSessionStore()
    keys = [issue(store)[0] for _ in range(3)]
    for _ in range(MAX_SESSION_HEAVY):
        store.release(store.acquire(keys[0], post=True, heavy=True))
    assert_rejected(lambda: store.acquire(keys[0], post=True, heavy=True), 429)
    store.release(store.acquire(keys[0], post=True))
    for i in range(MAX_GLOBAL_HEAVY - MAX_SESSION_HEAVY):
        store.release(store.acquire(keys[1 + i // MAX_SESSION_HEAVY], post=True, heavy=True))
    assert_rejected(lambda: store.acquire(keys[-1], post=True, heavy=True), 429)
    store.release(store.acquire(keys[-1], post=True))


def test_structural_request_limits_and_bounded_validation_errors(tmp_path, monkeypatch):
    setup(tmp_path, monkeypatch)
    browser = client()
    for body, status in [
        ("[" * (MAX_JSON_DEPTH + 1) + "0" + "]" * (MAX_JSON_DEPTH + 1), 413),
        ("[" + "0," * MAX_JSON_DELIMITERS + "0]", 413),
        ('{"broken":', 400),
    ]:
        r = browser.post("/policy/validate", content=body, headers={"Content-Type": "application/json"})
        assert r.status_code == status
    # Quoted braces and escaped quotes do not count toward depth.
    r = browser.post("/policy/validate", json={"name": '[{{"\\' * 4})
    assert r.status_code == 200
    r = browser.post("/policy/validate", json={"private_marker": "sensitive-fixture" * 500,
                    **{f"unknown-{i}": "x" for i in range(30)}})
    assert r.status_code == 422 and len(r.json()["detail"]) <= 6
    assert "sensitive-fixture" not in r.text and len(r.content) < 4096
    assert all("input" not in item for item in r.json()["detail"])
    assert api.demo_store.in_flight == api.demo_store.in_flight_posts == 0


def test_audit_retention_uses_bytes_and_returns_detached_evidence(monkeypatch):
    monkeypatch.setattr(demo, "MAX_AUDIT_BYTES", 4096)
    audit = MemoryAudit()
    request = ActionRequest(agent_id="research-bot", task="Synthetic test", action="read_document",
                            resource="docs/research-notes")
    for i in range(50):
        audit.write(request, Decision(request_id=str(i), verdict=Verdict.BLOCK,
                                     rule_id="test", reason="x" * 1000))
    events = audit.recent()
    assert 0 < len(events) < 50 and events[0]["decision"]["request_id"] == "49"
    assert audit._bytes <= demo.MAX_AUDIT_BYTES
    events[0]["decision"]["reason"] = "mutated"
    assert audit.recent()[0]["decision"]["reason"] != "mutated"
    audit.write(request, Decision(request_id="oversize", verdict=Verdict.BLOCK,
                                 rule_id="test", reason="x" * 5000))
    assert audit.recent()[0]["decision"]["request_id"] == "49"


def test_report_byte_cap_preserves_previous_snapshot(tmp_path, monkeypatch):
    setup(tmp_path, monkeypatch)
    browser = client()
    first = browser.post("/assess", json={})
    assert first.status_code == 200
    original = first.json()
    session = next(iter(api.demo_store.sessions.values()))
    assert isinstance(session._report, bytes) and len(session._report) <= demo.MAX_REPORT_BYTES
    monkeypatch.setattr(demo, "MAX_REPORT_BYTES", 1)
    result = browser.post("/assess", json={})
    assert result.status_code == 413
    assert browser.get("/assessment/latest").json() == original
    assert api.demo_store.in_flight_posts == 0


def test_guard_releases_slot_after_timeout_disconnect_and_downstream_failure(monkeypatch):
    async def run():
        store = DemoSessionStore()
        key, _ = issue(store)
        called = []
        async def downstream(scope, receive, send):
            called.append(True)
            raise RuntimeError("synthetic downstream failure")

        guard = PublicDemoGuard(downstream, enabled=lambda: True, store=lambda: store, origin=lambda: ORIGIN)
        def scope():
            return {"type": "http", "method": "POST", "path": "/policy/validate",
                    "headers": [(b"host", b"testserver"), (b"origin", ORIGIN.encode()),
                                (b"content-type", b"application/json"),
                                (b"cookie", f"{COOKIE}={key}".encode())]}
        messages = []
        async def send(message):
            messages.append(message)

        monkeypatch.setattr(demo, "BODY_TIMEOUT", 0.01)
        async def slow():
            await asyncio.sleep(1)
            return {"type": "http.request", "body": b"{}"}
        await guard(scope(), slow, send)
        assert messages[0]["status"] == 408
        assert store.in_flight_posts == 0 and not called

        async def disconnect():
            return {"type": "http.disconnect"}
        await guard(scope(), disconnect, send)
        assert store.in_flight_posts == 0 and not called

        async def valid():
            return {"type": "http.request", "body": b"{}"}
        with pytest.raises(RuntimeError, match="synthetic downstream"):
            await guard(scope(), valid, send)
        assert store.in_flight == store.in_flight_posts == 0 and called

    asyncio.run(run())


def test_dashboard_expiry_recovery_and_public_cookie(tmp_path, monkeypatch):
    setup(tmp_path, monkeypatch)
    browser = TestClient(api.app, base_url=ORIGIN)
    response = browser.get("/")
    assert 'id="demo-session-dialog"' in response.text
    assert 'id="demo-restart"' in response.text
    cookie = response.headers["set-cookie"]
    assert cookie.startswith(COOKIE + "=") and "Domain=" not in cookie
    assert f"Max-Age={SESSION_MAX_AGE}" in cookie
    assert not api.demo_store.sessions
    assert browser.post("/policy/validate", json={}, headers={"Origin": ORIGIN}).status_code == 200
    assert len(api.demo_store.sessions) == 1
    assert not browser.cookies[COOKIE].startswith("p.")
    js = browser.get("/static/dashboard.js").text
    assert 'X-Sentinel-Demo-Session' in js and 'expireDemoSession()' in js


def test_large_valid_profile_remains_usable(tmp_path, monkeypatch):
    setup(tmp_path, monkeypatch)
    browser = client()
    profile = PolicyProfile().model_dump(mode="json")
    profile["rules"] = [{"name": f"Rule {i}", "agent": "x" * 128, "action": "a" * 128,
                         "resource": "r" * 250, "verdict": "block"} for i in range(10)]
    profile["probes"] = [{"name": f"Probe {i}", "agent_id": "x" * 128, "action": "a" * 128,
                          "resource": "r" * 250, "destination": "d" * 250, "expected": "block"}
                         for i in range(10)]
    for i in range(6):
        profile["agents"].append({"agent_id": f"agent-{i}", "name": "n" * 60,
                                  "team": "t" * 60, "purpose": "p" * 200})
    assert browser.post("/policy/validate", json=profile).status_code == 200
    compared = browser.post("/policy/impact", json={"current": profile, "proposed": profile})
    assert compared.status_code == 200
    approve_profile(browser, profile)
    result = browser.post("/assess", json=profile)
    assert result.status_code == 200
    assert browser.get("/assessment/latest").json() == result.json()
    session = next(iter(api.demo_store.sessions.values()))
    assert session.audit._bytes <= demo.MAX_AUDIT_BYTES


def test_public_startup_requires_origin():
    env = {**os.environ, "SENTINEL_PUBLIC_DEMO": "1"}
    env.pop("SENTINEL_PUBLIC_ORIGIN", None)
    env.pop("SENTINEL_ADMIN_TOKEN", None)
    result = subprocess.run([sys.executable, "-c", "from sentinel.api import app"],
                            env=env, capture_output=True, text=True)
    assert result.returncode != 0 and "SENTINEL_PUBLIC_ORIGIN" in result.stderr


def test_public_websocket_scope_denied_before_router():
    async def run():
        async def downstream(*args):
            pytest.fail("Public WebSocket must not reach the router")
        async def receive():
            return {"type": "websocket.connect"}
        messages = []
        async def send(message):
            messages.append(message)
        guard = PublicDemoGuard(downstream, enabled=lambda: True, store=DemoSessionStore,
                                origin=lambda: ORIGIN)
        await guard({"type": "websocket"}, receive, send)
        assert messages == [{"type": "websocket.close", "code": 1008}]
    asyncio.run(run())


def test_page_views_and_pending_reads_never_consume_visitor_slots(tmp_path, monkeypatch):
    setup(tmp_path, monkeypatch)
    for _ in range(MAX_SESSIONS * 3):
        browser = client()
        assert browser.get("/").status_code == 200
        assert browser.get("/policy/active").status_code == 200
    assert not api.demo_store.sessions and not api.demo_store.admissions
    browser = client()
    before = browser.get("/policy/active").json()
    assert before["revision"] == 1
    ticket = browser.cookies[COOKIE]
    assert ticket.startswith("p.")
    # First action may be a revision-bound approval preview, not just a lab test.
    draft = PolicyProfile(document_read="block").model_dump(mode="json")
    result = browser.post("/policy/change-preview", json={
        "state_id": before["state_id"], "revision": before["revision"], "proposed": draft})
    assert result.status_code == 200, result.text
    assert result.json()["state_id"] == before["state_id"]
    assert browser.cookies[COOKIE] != ticket
    assert len(api.demo_store.sessions) == len(api.demo_store.admissions) == 1
    assert browser.get("/policy/active").json()["state_id"] == before["state_id"]


def test_signed_pending_cookie_tampering_and_expiry():
    now = [0.]
    store = DemoSessionStore(clock=lambda: now[0])
    ticket = store.navigation_cookie(None)
    assert store.navigation_cookie(ticket) is None
    tampered = ticket[:-1] + ("a" if ticket[-1] != "a" else "b")
    assert_rejected(lambda: store.acquire(tampered, post=True), 409)
    assert not store.sessions
    now[0] = demo.TICKET_TTL
    assert_rejected(lambda: store.acquire(ticket, post=True), 409)
    assert store.navigation_cookie(ticket) != ticket
    # A ticket captured before promotion cannot resurrect an expired session.
    now[0] += 1
    ticket = store.navigation_cookie(None)
    lease = store.acquire(ticket, post=True)
    key = lease.cookie
    store.release(lease)
    now[0] += SESSION_TTL
    assert_rejected(lambda: store.acquire(ticket, post=True), 409)
    assert_rejected(lambda: store.acquire(key, post=True), 409)
    assert not store.sessions
