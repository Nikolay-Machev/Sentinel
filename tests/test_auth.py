"""Test the operator boundary without touching a live connector."""
import os
import subprocess
import sys
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from sentinel import api
from sentinel.auth import LOGIN_WINDOW, MAX_LOGIN_ATTEMPTS, MAX_SESSIONS, SESSION_TTL, OperatorSessions, PrivateAuthSettings
from sentinel.demo import DemoSessionStore
from tests.helpers import TEST_ORIGIN, TEST_TOKEN, private_client, public_client


@pytest.fixture(autouse=True)
def auth_state(monkeypatch):
    monkeypatch.setattr(api, "PUBLIC_DEMO", False)
    monkeypatch.setattr(api, "PRIVATE_AUTH", PrivateAuthSettings.from_env())
    monkeypatch.setattr(api, "operator_sessions", OperatorSessions())


def browser():
    return TestClient(api.app, base_url=TEST_ORIGIN, follow_redirects=False)


def sign_in(client, value=TEST_TOKEN, origin=TEST_ORIGIN):
    return client.post("/auth/login", json={"token": value}, headers={"Origin": origin})


def test_private_routes_deny_before_execution_or_audit():
    c = browser()
    assert c.get("/").status_code == 303
    assert c.get("/").headers["location"] == "/login"
    assert c.get("/health").json()["mode"] == "private"
    with patch.object(api, "configured") as configured, patch.object(api, "report_store") as reports:
        for method, path in [
            ("GET", "/events"), ("GET", "/assessment/latest"), ("GET", "/policy/default"),
            ("GET", "/demo/evidence"), ("GET", "/openapi.json"), ("GET", "/static/dashboard.js"),
            ("POST", "/evaluate"), ("POST", "/assess"), ("POST", "/policy/evaluate"),
            ("POST", "/policy/preview"), ("POST", "/policy/validate"), ("POST", "/policy/impact"),
            ("POST", "/policy/restore-preview"), ("POST", "/policy/remediate"), ("POST", "/agents/matrix"),
        ]:
            r = c.request(method, path)
            assert r.status_code == 401, path
            assert r.headers["www-authenticate"] == "Bearer"
            assert r.headers["cache-control"] == "no-store"
        configured.assert_not_called()
        reports.assert_not_called()


def test_bearer_credential_and_wrong_or_duplicate_token():
    c = browser()
    for auth in ("Bearer incorrect", "Basic " + TEST_TOKEN, "Bearer " + TEST_TOKEN + " "):
        assert c.get("/policy/default", headers={"Authorization": auth}).status_code == 401
    assert c.get("/policy/default", headers=[("Authorization", "Bearer " + TEST_TOKEN),
                                             ("Authorization", "Bearer wrong")]).status_code == 401
    a = private_client(api.app)
    assert a.get("/policy/default").status_code == 200
    assert a.post("/policy/validate", json={}).status_code == 200
    assert a.post("/policy/validate", json={}, headers={"Origin": "https://evil.example"}).status_code == 403
    assert a.get("/openapi.json").status_code == 200
    assert a.get("/docs").status_code == 404


def test_login_session_cookie_logout_and_rotation():
    c = browser()
    login = c.get("/login")
    assert login.status_code == 200 and "Operator sign in" in login.text
    assert TEST_TOKEN not in login.text
    for path in ("/static/login.css", "/static/login.js"):
        assert c.get(path).status_code == 200
    r = sign_in(c)
    assert r.status_code == 200 and TEST_TOKEN not in r.text
    cookie = r.headers["set-cookie"]
    for part in ("__Host-sentinel_operator=", "HttpOnly", "Secure", "SameSite=strict", "Path=/", "Max-Age=3600"):
        assert part.lower() in cookie.lower()
    assert TEST_TOKEN not in cookie
    old = c.cookies.get("__Host-sentinel_operator")
    assert c.get("/").status_code == 200
    assert c.get("/login").status_code == 303
    assert c.get("/policy/default").status_code == 200
    assert sign_in(c).status_code == 200
    new = c.cookies.get("__Host-sentinel_operator")
    assert new != old
    assert not api.operator_sessions.valid(old)
    assert c.post("/auth/logout", headers={"Origin": TEST_ORIGIN}).status_code == 200
    assert not api.operator_sessions.valid(new)
    assert c.get("/policy/default").status_code == 401
    assert c.get("/").status_code == 303


def test_origin_validation_for_cookie_and_login():
    c = browser()
    for headers in ({}, {"Origin": "null"}, {"Origin": "https://evil.example"}):
        assert c.post("/auth/login", json={"token": TEST_TOKEN}, headers=headers).status_code == 403
    assert sign_in(c).status_code == 200
    for headers in ({}, {"Origin": "null"}, {"Origin": "https://evil.example"}):
        r = c.post("/policy/validate", json={}, headers=headers)
        assert r.status_code == 403
        assert c.post("/auth/logout", headers=headers).status_code == 403
    assert c.post("/policy/validate", json={}, headers={"Origin": TEST_ORIGIN}).status_code == 200
    assert c.get("/policy/default", headers={"Authorization": "Bearer bad"}).status_code == 401


def test_invalid_login_never_echoes_credentials_and_is_rate_limited():
    c = browser()
    secret = "fixture-sensitive-invalid"
    assert sign_in(c, secret).status_code == 401
    r = sign_in(c, secret)
    assert secret not in r.text and r.status_code == 401
    assert c.post("/auth/login", content="a" * 1025, headers={
        "Origin": TEST_ORIGIN, "Content-Type": "application/json"}).status_code == 413
    assert c.post("/auth/login", data={"token": TEST_TOKEN}, headers={"Origin": TEST_ORIGIN}).status_code == 415
    remaining = MAX_LOGIN_ATTEMPTS - 3
    for _ in range(remaining):
        assert sign_in(c, secret).status_code == 401
    assert sign_in(c).status_code == 429
    assert private_client(api.app).get("/policy/default").status_code == 200


def test_sessions_expire_and_memory_is_bounded(monkeypatch):
    now = [100.]
    store = OperatorSessions(clock=lambda: now[0])
    monkeypatch.setattr(api, "operator_sessions", store)
    c = browser()
    assert sign_in(c).status_code == 200
    first = c.cookies.get("__Host-sentinel_operator")
    assert store.valid(first)
    now[0] += SESSION_TTL
    assert c.get("/policy/default").status_code == 401
    values = [store.issue() for _ in range(MAX_SESSIONS + 1)]
    assert not store.valid(values[0])
    assert store.valid(values[-1]) and len(store.sessions) == MAX_SESSIONS
    for _ in range(MAX_LOGIN_ATTEMPTS):
        assert store.allow_login()
    assert not store.allow_login()
    now[0] += LOGIN_WINDOW
    assert store.allow_login()
    monkeypatch.setattr(api, "operator_sessions", OperatorSessions())
    assert c.get("/policy/default").status_code == 401


def test_private_transport_requires_actual_https_and_exact_host():
    headers = {"Authorization": "Bearer " + TEST_TOKEN}
    assert TestClient(api.app, base_url="http://testserver").get(
        "/policy/default", headers={**headers, "X-Forwarded-Proto": "https"}).status_code == 403
    assert browser().get("/policy/default", headers={**headers, "Host": "evil.example"}).status_code == 403
    assert browser().get("/policy/default", headers={**headers, "Host": "testserver"}).status_code == 200


def test_loopback_http_is_only_accepted_from_loopback(monkeypatch):
    origin = "http://127.0.0.1:8000"
    monkeypatch.setenv("SENTINEL_PRIVATE_ORIGIN", origin)
    monkeypatch.setattr(api, "PRIVATE_AUTH", PrivateAuthSettings.from_env())
    outside = TestClient(api.app, base_url=origin, client=("192.0.2.1", 5000))
    assert outside.get("/login").status_code == 403
    inside = TestClient(api.app, base_url=origin, client=("127.0.0.1", 5000))
    r = sign_in(inside, origin=origin)
    assert r.status_code == 200
    assert "sentinel_operator_local=" in r.headers["set-cookie"]
    assert "Secure" not in r.headers["set-cookie"]
    assert inside.get("/policy/default").status_code == 200


@pytest.mark.parametrize("origin", ["", "http://example.com", "https://example.com/path",
    "https://user@example.com", "https://example.com?secret", "https://example.com#fragment",
    "https://example.com:443", "https://example.com:bad", "https://example.com\\evil",
    "ftp://example.com", "https://example.com:0", "https://example.com\n"])
def test_invalid_origin_fails_closed(monkeypatch, origin):
    monkeypatch.setenv("SENTINEL_PRIVATE_ORIGIN", origin)
    with pytest.raises(RuntimeError, match="SENTINEL_PRIVATE_ORIGIN"):
        PrivateAuthSettings.from_env()


@pytest.mark.parametrize("value", ["", "short", "x" * 42, "x" * 129, "!" * 43])
def test_invalid_secret_fails_closed_without_leaking(monkeypatch, value):
    monkeypatch.setenv("SENTINEL_ADMIN_TOKEN", value)
    with pytest.raises(RuntimeError, match="SENTINEL_ADMIN_TOKEN") as error:
        PrivateAuthSettings.from_env()
    if value:
        assert value not in str(error.value)


def test_startup_requires_private_secret_but_public_does_not():
    env = dict(os.environ)
    env.pop("SENTINEL_ADMIN_TOKEN", None)
    command = [sys.executable, "-c", "from sentinel.api import app"]
    private = subprocess.run(command, env=env, capture_output=True, text=True)
    assert private.returncode != 0 and "SENTINEL_ADMIN_TOKEN" in private.stderr
    env["SENTINEL_PUBLIC_DEMO"] = "1"
    env["SENTINEL_PUBLIC_ORIGIN"] = TEST_ORIGIN
    public = subprocess.run(command, env=env, capture_output=True, text=True)
    assert public.returncode == 0, public.stderr


def test_public_sandbox_ignores_operator_token_and_keeps_private_routes_closed(monkeypatch):
    monkeypatch.setattr(api, "PUBLIC_DEMO", True)
    monkeypatch.setattr(api, "PUBLIC_ORIGIN", TEST_ORIGIN)
    monkeypatch.setattr(api, "demo_store", DemoSessionStore())
    c = public_client(api.app)
    c.headers["Authorization"] = "Bearer " + TEST_TOKEN
    assert c.get("/").status_code == 200
    assert c.get("/health").json()["mode"] == "public-demo"
    assert c.post("/auth/login", json={"token": TEST_TOKEN}, headers={"Origin": TEST_ORIGIN}).status_code == 404
    assert c.post("/auth/logout").status_code == 404
    assert c.get("/login").status_code == 404
    assert c.get("/openapi.json").status_code == 404
    assert c.post("/evaluate", json={}).status_code == 404
    with patch("sentinel.gateway.execute") as execute:
        r = c.post("/policy/evaluate", json={"scenario": "github"})
        assert r.status_code == 200
        assert not r.json()["executed"]
        execute.assert_not_called()
