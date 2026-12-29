"""Fail-closed, single-operator authentication for private deployments."""
import asyncio
import hashlib
import hmac
import ipaddress
import json
import os
import re
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from pathlib import Path
from secrets import token_urlsafe
from threading import Lock
from time import monotonic
from urllib.parse import urlsplit

from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse

TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_-]{43,128}", re.ASCII)
SESSION_PATTERN = re.compile(r"[A-Za-z0-9_-]{43}", re.ASCII)
SESSION_TTL = 3600
MAX_SESSIONS = 8
LOGIN_WINDOW = 60
MAX_LOGIN_ATTEMPTS = 10
MAX_LOGIN_BODY = 1024
LOGIN_ASSETS = {"/static/login.css", "/static/login.js"}
CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
    "connect-src 'self'; img-src 'self' data:; object-src 'none'; "
    "base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
)


def _digest(value: str) -> bytes:
    return hashlib.sha256(value.encode("ascii")).digest()


def _loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


@dataclass(frozen=True)
class PrivateAuthSettings:
    token_digest: bytes = field(repr=False)
    origin: str
    host: str
    secure: bool

    @classmethod
    def from_env(cls):
        token = os.getenv("SENTINEL_ADMIN_TOKEN", "")
        if not TOKEN_PATTERN.fullmatch(token):
            raise RuntimeError(
                "Private mode requires SENTINEL_ADMIN_TOKEN (43–128 URL-safe ASCII characters). "
                "Generate it with secrets.token_urlsafe(32)."
            )
        raw = os.getenv("SENTINEL_PRIVATE_ORIGIN", "")
        try:
            url = urlsplit(raw)
            port = url.port
            host = url.hostname
            canonical_host = f"[{host}]" if host and ":" in host else host
            authority = f"{canonical_host}:{port}" if port is not None else canonical_host
            if (not host or url.scheme not in {"https", "http"} or url.username is not None
                    or url.password is not None or url.path not in {"", "/"}
                    or url.query or url.fragment or raw != f"{url.scheme}://{authority}{url.path}"
                    or port == 0 or any(c.isspace() for c in raw)
                    or not re.fullmatch(r"[a-z0-9.-]+(?::[0-9]+)?|\[[a-f0-9:]+\](?::[0-9]+)?", authority or "")):
                raise ValueError
            if url.scheme == "http" and host not in {"localhost", "127.0.0.1", "::1"}:
                raise ValueError
            if (url.scheme == "https" and port == 443) or (url.scheme == "http" and port == 80):
                raise ValueError  # browser Origin/Host omit the default port
        except (ValueError, TypeError):
            raise RuntimeError(
                "Set SENTINEL_PRIVATE_ORIGIN to the exact canonical HTTPS origin "
                "or an HTTP loopback origin for local use."
            ) from None
        return cls(_digest(token), f"{url.scheme}://{authority}", authority, url.scheme == "https")

    @property
    def cookie(self):
        return "__Host-sentinel_operator" if self.secure else "sentinel_operator_local"

    def matches(self, token):
        return (isinstance(token, str) and TOKEN_PATTERN.fullmatch(token) is not None
                and hmac.compare_digest(self.token_digest, _digest(token)))

    def accepts_transport(self, scope, request):
        hosts = request.headers.getlist("host")
        if len(hosts) != 1 or hosts[0].lower() != self.host:
            return False
        if self.secure:
            return scope.get("scheme") == "https"
        client = scope.get("client")
        return scope.get("scheme") == "http" and bool(client and _loopback(client[0]))


class OperatorSessions:
    """Opaque sessions with absolute expiry, bounded memory and revocation."""
    def __init__(self, clock=monotonic):
        self.clock = clock
        self.sessions = OrderedDict()
        self.attempts = deque()
        self.lock = Lock()

    def _prune(self, now):
        while self.sessions and next(iter(self.sessions.values())) <= now:
            self.sessions.popitem(last=False)

    def valid(self, value):
        if not isinstance(value, str) or not SESSION_PATTERN.fullmatch(value):
            return False
        with self.lock:
            self._prune(self.clock())
            return _digest(value) in self.sessions

    def _revoke(self, value):
        if isinstance(value, str) and SESSION_PATTERN.fullmatch(value):
            self.sessions.pop(_digest(value), None)

    def issue(self, previous=None):
        value = token_urlsafe(32)
        with self.lock:
            now = self.clock()
            self._prune(now)
            self._revoke(previous)
            if len(self.sessions) >= MAX_SESSIONS:
                self.sessions.popitem(last=False)
            self.sessions[_digest(value)] = now + SESSION_TTL
        return value

    def revoke(self, value):
        with self.lock:
            self._revoke(value)

    def allow_login(self):
        with self.lock:
            now = self.clock()
            while self.attempts and now - self.attempts[0] >= LOGIN_WINDOW:
                self.attempts.popleft()
            if len(self.attempts) >= MAX_LOGIN_ATTEMPTS:
                return False
            self.attempts.append(now)
            return True


class PrivateAuthGuard:
    """All private HTTP routes are protected unless explicitly exempted."""
    def __init__(self, app, *, enabled, settings, sessions, login_page: Path):
        self.app = app
        self.enabled = enabled
        self.settings = settings
        self.sessions = sessions
        self.login_page = login_page

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not self.enabled():
            await self.app(scope, receive, send)
            return

        request = Request(scope)
        path, method = scope["path"], scope["method"].upper()

        async def safe_send(message):
            if message["type"] == "http.response.start":
                headers = message.setdefault("headers", [])
                headers[:] = [(k, v) for k, v in headers if k.lower() != b"cache-control"]
                headers.extend([
                    (b"cache-control", b"no-store"),
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"),
                    (b"referrer-policy", b"no-referrer"),
                    (b"content-security-policy", CSP.encode("ascii")),
                ])
            await send(message)

        async def reply(response):
            await response(scope, receive, safe_send)

        async def reject(status, detail, headers=None):
            await reply(JSONResponse({"detail": detail}, status_code=status, headers=headers))

        # The liveness endpoint reveals only service status and deployment mode.
        if path == "/health" and method == "GET":
            await self.app(scope, receive, safe_send)
            return

        cfg = self.settings()
        if cfg is None or not cfg.accepts_transport(scope, request):
            await reject(403, "Private origin or secure transport required.")
            return

        if path in LOGIN_ASSETS and method in {"GET", "HEAD"}:
            await self.app(scope, receive, safe_send)
            return

        store = self.sessions()
        cookie = request.cookies.get(cfg.cookie)
        origins = request.headers.getlist("origin")
        same_origin = origins == [cfg.origin]

        if path == "/auth/login" and method == "POST":
            if not same_origin:
                await reject(403, "Same-origin login required.")
                return
            if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
                await reject(415, "Send application/json.")
                return
            if not store.allow_login():
                await reject(429, "Too many login attempts. Try again in a minute.", {"Retry-After": "60"})
                return
            body = bytearray()
            try:
                async with asyncio.timeout(5):
                    while True:
                        message = await receive()
                        if message["type"] == "http.disconnect":
                            return
                        chunk = message.get("body", b"")
                        if len(body) + len(chunk) > MAX_LOGIN_BODY:
                            await reject(413, "Login request too large.")
                            return
                        body.extend(chunk)
                        if not message.get("more_body", False):
                            break
            except TimeoutError:
                await reject(408, "Login request timed out.")
                return
            try:
                payload = json.loads(body)
            except (ValueError, UnicodeError, RecursionError):
                payload = None
            if not isinstance(payload, dict) or set(payload) != {"token"} or not cfg.matches(payload["token"]):
                await reject(401, "Invalid operator credentials.")
                return
            response = JSONResponse({"status": "ok"})
            response.set_cookie(cfg.cookie, store.issue(cookie), max_age=SESSION_TTL,
                                httponly=True, secure=cfg.secure, samesite="strict", path="/")
            await reply(response)
            return

        authorization = request.headers.getlist("authorization")
        bearer = (
            len(authorization) == 1 and authorization[0].startswith("Bearer ")
            and cfg.matches(authorization[0][7:])
        )
        session = not authorization and store.valid(cookie)

        if path == "/login" and method == "GET":
            if bearer or session:
                await reply(RedirectResponse("/", status_code=303))
            else:
                await reply(HTMLResponse(self.login_page.read_text(encoding="utf-8")))
            return

        if not bearer and not session:
            if path == "/" and method == "GET":
                await reply(RedirectResponse("/login", status_code=303))
            else:
                await reject(401, "Operator authentication required.", {"WWW-Authenticate": "Bearer"})
            return

        if method not in {"GET", "HEAD", "OPTIONS"}:
            if (session and not same_origin) or (origins and not same_origin):
                await reject(403, "Same-origin request required.")
                return

        if path == "/auth/logout" and method == "POST":
            store.revoke(cookie)
            response = JSONResponse({"status": "ok"})
            response.delete_cookie(cfg.cookie, path="/", secure=cfg.secure,
                                   httponly=True, samesite="strict")
            await reply(response)
            return

        await self.app(scope, receive, safe_send)
