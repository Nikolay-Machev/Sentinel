"""Bounded, anonymous public-demo sessions. No private filesystem access."""
import asyncio
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from secrets import token_urlsafe
from threading import Lock
from time import monotonic
from typing import Callable

from starlette.requests import Request
from starlette.responses import JSONResponse

from .agent import Assessment
from .models import ActionRequest, Decision, Event

COOKIE = "sentinel_demo_session"
SESSION_TTL = 30 * 60
MAX_SESSIONS = 16
MAX_BODY = 64 * 1024
POST_WINDOW = 60
MAX_SESSION_POSTS = 12
MAX_GLOBAL_POSTS = 40
MAX_SESSION_READS = 30
MAX_GLOBAL_READS = 120
SESSION_PATHS = {"/", "/assess", "/assessment/latest", "/events",
                 "/policy/evaluate", "/policy/preview", "/policy/validate", "/policy/impact", "/agents/matrix", "/policy/remediate", "/policy/restore-preview"}
PRIVATE_PATHS = {"/evaluate", "/docs", "/docs/oauth2-redirect", "/redoc", "/openapi.json"}
POST_PATHS = {"/assess", "/policy/evaluate", "/policy/preview", "/policy/validate", "/policy/impact", "/agents/matrix", "/policy/remediate", "/policy/restore-preview"}


class MemoryAudit:
    """Session-only audit log; a bounded number of events survive until expiry."""
    def __init__(self):
        self._events = deque(maxlen=50)
        self._lock = Lock()

    def write(self, request: ActionRequest, decision: Decision) -> None:
        event = Event(timestamp=datetime.now(timezone.utc).isoformat(), request=request, decision=decision)
        with self._lock:
            self._events.append(event.model_dump(mode="json"))

    def recent(self, limit: int = 50) -> list[dict]:
        with self._lock:
            return list(reversed(self._events))[:limit]


@dataclass
class DemoSession:
    last_seen: float
    audit: MemoryAudit = field(default_factory=MemoryAudit)
    report: Assessment | None = None
    posts: deque = field(default_factory=deque)
    reads: deque = field(default_factory=deque)


class DemoSessionStore:
    """Random server-issued IDs, expiration, bounded LRU and shared rate budgets."""
    def __init__(self, *, clock: Callable[[], float] = monotonic):
        self.clock = clock
        self.sessions: OrderedDict[str, DemoSession] = OrderedDict()
        self.global_posts: deque = deque()
        self.global_reads: deque = deque()
        self.lock = Lock()

    def get(self, cookie: str | None) -> tuple[str, DemoSession, bool]:
        now = self.clock()
        with self.lock:
            for key in list(self.sessions):
                if now - self.sessions[key].last_seen >= SESSION_TTL:
                    del self.sessions[key]
            if cookie and cookie in self.sessions:
                session = self.sessions[cookie]
                session.last_seen = now
                self.sessions.move_to_end(cookie)
                return cookie, session, False
            if len(self.sessions) >= MAX_SESSIONS:
                self.sessions.popitem(last=False)
            key = token_urlsafe(32)
            session = DemoSession(last_seen=now)
            self.sessions[key] = session
            return key, session, True

    def _allow(self, global_history, session_history, global_limit, session_limit) -> bool:
        now = self.clock()
        with self.lock:
            for history in (global_history, session_history):
                while history and now - history[0] >= POST_WINDOW:
                    history.popleft()
            if len(global_history) >= global_limit or len(session_history) >= session_limit:
                return False
            global_history.append(now)
            session_history.append(now)
            return True

    def allow_post(self, session: DemoSession) -> bool:
        return self._allow(self.global_posts, session.posts, MAX_GLOBAL_POSTS, MAX_SESSION_POSTS)

    def allow_read(self, session: DemoSession) -> bool:
        return self._allow(self.global_reads, session.reads, MAX_GLOBAL_READS, MAX_SESSION_READS)


class PublicDemoGuard:
    """ASGI guard: inhibit private routes, cap body streaming and limit POSTs."""
    def __init__(self, app, *, enabled, store, origin):
        self.app = app
        self.enabled = enabled
        self.store = store
        self.origin = origin

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not self.enabled():
            await self.app(scope, receive, send)
            return

        request = Request(scope)
        path = scope.get("path", "")
        method = scope.get("method", "").upper()
        new_cookie = None

        async def safe_send(message):
            if message["type"] == "http.response.start":
                headers = message.setdefault("headers", [])
                headers.extend([
                    (b"x-content-type-options", b"nosniff"),
                    (b"referrer-policy", b"no-referrer"),
                    (b"x-frame-options", b"DENY"),
                    (b"content-security-policy",
                     b"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                     b"connect-src 'self'; img-src 'self' data:; object-src 'none'; "
                     b"base-uri 'none'; frame-ancestors 'none'; form-action 'self'"),
                    (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
                ])
                if not path.startswith("/static/"):
                    headers.append((b"cache-control", b"no-store"))
                if new_cookie:
                    headers.append((b"set-cookie", (
                        f"{COOKIE}={new_cookie}; Path=/; Max-Age={SESSION_TTL}; "
                        "HttpOnly; Secure; SameSite=Strict"
                    ).encode("ascii")))
            await send(message)

        async def reject(status, detail, headers=None):
            await JSONResponse({"detail": detail}, status_code=status, headers=headers)(scope, receive, safe_send)

        if path in PRIVATE_PATHS or (method == "POST" and path not in POST_PATHS):
            await reject(404, "Not available in the public demo.")
            return

        session = None
        if path in SESSION_PATHS:
            key, session, fresh = self.store().get(request.cookies.get(COOKIE))
            scope.setdefault("state", {})["demo_session"] = session
            if fresh:
                new_cookie = key

        if method != "POST":
            if path in {"/events", "/assessment/latest"} and session and not self.store().allow_read(session):
                await reject(429, "Demo request limit reached. Try again in a minute.", {"Retry-After": "60"})
                return
            await self.app(scope, receive, safe_send)
            return

        if session is None or not self.store().allow_post(session):
            await reject(429, "Demo request limit reached. Try again in a minute.", {"Retry-After": "60"})
            return
        expected_origin = self.origin()
        received_origin = request.headers.get("origin")
        if expected_origin and received_origin and received_origin != expected_origin:
            await reject(403, "Cross-origin demo requests are not permitted.")
            return
        if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
            await reject(415, "Send application/json.")
            return
        length = request.headers.get("content-length")
        if length:
            try:
                if int(length) < 0 or int(length) > MAX_BODY:
                    await reject(413, "Demo request exceeds the size limit.")
                    return
            except ValueError:
                await reject(400, "Invalid content length.")
                return

        # Do not let the framework buffer an unbounded/chunked request.
        body = bytearray()
        try:
            async with asyncio.timeout(5):
                while True:
                    message = await receive()
                    if message["type"] == "http.disconnect":
                        return
                    chunk = message.get("body", b"")
                    if len(body) + len(chunk) > MAX_BODY:
                        await reject(413, "Demo request exceeds the size limit.")
                        return
                    body.extend(chunk)
                    if not message.get("more_body", False):
                        break
        except TimeoutError:
            await reject(408, "Demo request body timed out.")
            return
        replayed = False

        async def replay():
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            return await receive()

        await self.app(scope, replay, safe_send)
