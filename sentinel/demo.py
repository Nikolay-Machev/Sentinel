"""Bounded anonymous sessions; admission precedes body buffering and execution."""
import asyncio
import hashlib
import hmac
import json
import re
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from secrets import token_bytes, token_urlsafe
from threading import Lock
from time import monotonic
from typing import Callable
from urllib.parse import urlsplit

from starlette.requests import Request
from starlette.responses import JSONResponse

from .approval import PolicyState
from .integrity import seal, read_record
from .agent import Assessment, validate_assessment
from .models import ActionRequest, Decision, Event

COOKIE = "__Host-sentinel_demo_session"
SESSION_ID = re.compile(r"[A-Za-z0-9_-]{43}", re.ASCII)
SESSION_TTL = 15 * 60
# A pending ticket expires no later than an activated session could expire.
TICKET_TTL = SESSION_TTL
PENDING_TICKET = re.compile(r"p\.([A-Za-z0-9_-]{43})\.([0-9]{1,18})\.([a-f0-9]{64})", re.ASCII)
SESSION_MAX_AGE = 60 * 60
MAX_SESSIONS = 16
MAX_ADMISSIONS = 12
MAX_BODY = 64 * 1024
BODY_TIMEOUT = 5
MAX_JSON_DEPTH = 16
MAX_JSON_DELIMITERS = 4096
POST_WINDOW = 60
MAX_SESSION_POSTS = 12
MAX_GLOBAL_POSTS = 40
MAX_SESSION_READS = 30
MAX_GLOBAL_READS = 120
MAX_SESSION_HEAVY = 6
MAX_GLOBAL_HEAVY = 16
MAX_IN_FLIGHT = 12
MAX_IN_FLIGHT_POSTS = 4
MAX_AUDIT_EVENTS = 50
MAX_AUDIT_BYTES = 1024 * 1024
MAX_REPORT_BYTES = 3 * 1024 * 1024

STATIC_PATHS = {"/static/dashboard.css", "/static/dashboard.js", "/static/versions.js", "/static/tour.js", "/static/favicon.svg", "/static/social-preview.png"}
GET_PATHS = {"/", "/assessment/latest", "/events", "/demo/evidence", "/policy/default", "/policy/active"}
POST_PATHS = {"/assess", "/policy/evaluate", "/policy/preview", "/policy/validate",
              "/policy/impact", "/agents/matrix", "/policy/remediate", "/policy/restore-preview", "/policy/change-preview", "/policy/approve"}
HEAVY_PATHS = {"/assess", "/policy/impact", "/agents/matrix", "/policy/remediate",
               "/policy/restore-preview", "/policy/change-preview", "/policy/approve"}


def validate_public_origin(raw: str) -> str:
    """Require the actual HTTPS browser origin, not a path or a wildcard."""
    try:
        url = urlsplit(raw)
        host, port = url.hostname, url.port
        authority = f"{host}:{port}" if port is not None else host
        if (url.scheme != "https" or not authority or port in {0, 443}
                or not re.fullmatch(r"[a-z0-9.-]+(?::[0-9]+)?", authority)
                or url.path not in {"", "/"} or url.query or url.fragment
                or url.username is not None or url.password is not None
                or raw != f"https://{authority}{url.path}"):
            raise ValueError
        return f"https://{authority}"
    except (ValueError, TypeError):
        raise RuntimeError("Set SENTINEL_PUBLIC_ORIGIN to the exact canonical HTTPS origin.") from None


def within_json_budget(body: bytearray) -> bool:
    """Bound nesting and structural complexity before the framework parses JSON."""
    depth = delimiters = 0
    quoted = escaped = False
    for value in body:
        if quoted:
            if escaped:
                escaped = False
            elif value == 92:  # backslash
                escaped = True
            elif value == 34:  # quote
                quoted = False
            continue
        if value == 34:
            quoted = True
        elif value in (91, 123):  # [ {
            depth += 1
            delimiters += 1
        elif value in (93, 125):  # ] }
            depth -= 1
        elif value in (44, 58):  # comma, colon
            delimiters += 1
        if depth < 0 or depth > MAX_JSON_DEPTH or delimiters > MAX_JSON_DELIMITERS:
            return False
    return True


class MemoryAudit:
    """Retain only bounded immutable serialized evidence, newest first on read."""
    def __init__(self):
        self._events = deque()
        self._bytes = 0
        self._lock = Lock()

    def write(self, request: ActionRequest, decision: Decision) -> None:
        event = Event(timestamp=datetime.now(timezone.utc).isoformat(), request=request, decision=decision)
        payload = seal(event).model_dump_json().encode("utf-8")
        with self._lock:
            # Never retain an individual entry exceeding the total byte budget.
            if len(payload) > MAX_AUDIT_BYTES:
                return
            while self._events and (len(self._events) >= MAX_AUDIT_EVENTS
                                    or self._bytes + len(payload) > MAX_AUDIT_BYTES):
                self._bytes -= len(self._events.popleft())
            self._events.append(payload)
            self._bytes += len(payload)

    def recent(self, limit: int = MAX_AUDIT_EVENTS) -> list[dict]:
        with self._lock:
            entries = list(reversed(self._events))[:max(0, limit)]
        # A caller cannot mutate retained evidence by editing a returned dict.
        return [read_record(entry, Event).model_dump(mode="json") for entry in entries]


@dataclass
class DemoSession:
    created_at: float
    last_seen: float
    policy_state: PolicyState = field(default_factory=PolicyState)
    audit: MemoryAudit = field(default_factory=MemoryAudit)
    _report: bytes | None = field(default=None, repr=False)
    posts: deque = field(default_factory=deque)
    reads: deque = field(default_factory=deque)
    heavy: deque = field(default_factory=deque)
    in_flight: int = 0
    writing: bool = False

    @property
    def report(self) -> Assessment | None:
        payload = self._report
        return validate_assessment(read_record(payload, Assessment)) if payload else None

    def save_report(self, report: Assessment) -> bool:
        validate_assessment(report)
        payload = report.model_dump_json().encode("utf-8")
        if len(payload) > MAX_REPORT_BYTES:
            return False
        # Replacing the immutable byte string is atomic in the single process.
        self._report = payload
        return True


class DemoRejection(Exception):
    def __init__(self, status: int, detail: str, *, retry_after: int | None = None):
        super().__init__(detail)
        self.status = status
        self.detail = detail
        self.retry_after = retry_after


@dataclass
class Lease:
    session: DemoSession
    cookie: str | None
    post: bool


class DemoSessionStore:
    """Atomic admission/rate/concurrency checks; never evict an active visitor."""
    def __init__(self, *, clock: Callable[[], float] = monotonic):
        self.clock = clock
        self.sessions: dict[str, DemoSession] = {}
        self.admissions = deque()
        self.global_posts = deque()
        self.global_reads = deque()
        self.pending_reads = deque()
        self._ticket_secret = token_bytes(32)
        self.global_heavy = deque()
        self.in_flight = 0
        self.in_flight_posts = 0
        self.lock = Lock()

    def _expired(self, session, now):
        return (now - session.last_seen >= SESSION_TTL
                or now - session.created_at >= SESSION_MAX_AGE)

    @staticmethod
    def _prune_history(history, now):
        while history and now - history[0] >= POST_WINDOW:
            history.popleft()

    def _prune_sessions(self, now):
        for key, session in list(self.sessions.items()):
            # Pending work remains counted until the ASGI handler exits.
            if not session.in_flight and self._expired(session, now):
                del self.sessions[key]

    @staticmethod
    def _limited():
        return DemoRejection(429, "Demo request limit reached. Try again in a minute.", retry_after=60)

    def _sign(self, value: str) -> str:
        return hmac.new(self._ticket_secret, value.encode("ascii"), hashlib.sha256).hexdigest()

    def _pending_key(self, cookie: str | None, now: float) -> str | None:
        match = PENDING_TICKET.fullmatch(cookie or "")
        if not match:
            return None
        key, issued, signature = match.groups()
        age = now - int(issued) / 1000
        if not (0 <= age < TICKET_TTL) or not hmac.compare_digest(
                signature, self._sign(f"ticket:{key}:{issued}")):
            return None
        return key

    def _new_session(self, key: str, now: float) -> DemoSession:
        # The policy revision is bound to the visitor before admission without
        # exposing the cookie key as part of the public policy snapshot.
        state_id = self._sign(f"policy:{key}")[:48]
        return DemoSession(now, now, policy_state=PolicyState(state_id=state_id))

    def navigation_cookie(self, cookie: str | None) -> str | None:
        """GET / may issue a signed ticket, but never consumes a session slot."""
        now = self.clock()
        with self.lock:
            self._prune_sessions(now)
            if cookie and SESSION_ID.fullmatch(cookie):
                session = self.sessions.get(cookie)
                if session is not None and not self._expired(session, now):
                    return None
            if self._pending_key(cookie, now):
                return None
            key = token_urlsafe(32)
            issued = str(int(now * 1000))
            return f"p.{key}.{issued}.{self._sign(f'ticket:{key}:{issued}')}"

    def acquire(self, cookie: str | None, *, post: bool = False, heavy: bool = False) -> Lease:
        now = self.clock()
        with self.lock:
            self._prune_sessions(now)
            pending_key = self._pending_key(cookie, now)
            key = pending_key or (cookie if cookie and SESSION_ID.fullmatch(cookie) else None)
            session = self.sessions.get(key) if key else None
            if session is not None and self._expired(session, now):
                raise DemoRejection(409, "Demo session ended. Open the dashboard to start a new session.")
            fresh = session is None
            if fresh and not pending_key:
                raise DemoRejection(409, "Demo session ended. Open the dashboard to start a new session.")
            if self.in_flight >= MAX_IN_FLIGHT or (post and self.in_flight_posts >= MAX_IN_FLIGHT_POSTS):
                raise DemoRejection(429, "Demo is busy. Try again shortly.", retry_after=2)
            if post and session is not None and session.writing:
                raise DemoRejection(429, "An operation is already running in this browser session.", retry_after=2)

            if fresh:
                if post:
                    self._prune_history(self.admissions, now)
                    if len(self.admissions) >= MAX_ADMISSIONS or len(self.sessions) >= MAX_SESSIONS:
                        raise DemoRejection(429, "The demo is at visitor capacity. Please try again soon.", retry_after=60)
                session = self._new_session(key, now)

            # Pending reads expose only default/empty data in a transient
            # session, with a separate read budget from active visitors.
            limits = ([(self.global_posts, MAX_GLOBAL_POSTS), (session.posts, MAX_SESSION_POSTS)]
                      if post else [(self.pending_reads if fresh else self.global_reads, MAX_GLOBAL_READS),
                                    (session.reads, MAX_SESSION_READS)])
            if heavy:
                limits += [(self.global_heavy, MAX_GLOBAL_HEAVY), (session.heavy, MAX_SESSION_HEAVY)]
            for history, limit in limits:
                self._prune_history(history, now)
                if len(history) >= limit:
                    raise self._limited()

            new_cookie = key if post and pending_key else None
            if fresh and post:
                self.sessions[key] = session
                self.admissions.append(now)
            for history, _ in limits:
                history.append(now)
            # Rejected attempts do not refresh the session's inactivity timer.
            session.last_seen = now
            session.in_flight += 1
            self.in_flight += 1
            if post:
                session.writing = True
                self.in_flight_posts += 1
            return Lease(session, new_cookie, post)

    def release(self, lease: Lease):
        with self.lock:
            lease.session.in_flight -= 1
            self.in_flight -= 1
            if lease.post:
                lease.session.writing = False
                self.in_flight_posts -= 1
            self._prune_sessions(self.clock())


class PublicDemoGuard:
    """Exact public route/method allowlist and bounded request lifetime."""
    def __init__(self, app, *, enabled, store, origin):
        self.app = app
        self.enabled = enabled
        self.store = store
        self.origin = origin

    async def __call__(self, scope, receive, send):
        if not self.enabled():
            await self.app(scope, receive, send)
            return
        if scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": 1008})
            return
        if scope["type"] != "http":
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
                if path not in STATIC_PATHS:
                    headers[:] = [(k, v) for k, v in headers if k.lower() != b"cache-control"]
                    headers.append((b"cache-control", b"no-store"))
                if new_cookie:
                    headers.append((b"set-cookie", (
                        f"{COOKIE}={new_cookie}; Path=/; Max-Age={SESSION_MAX_AGE}; "
                        "HttpOnly; Secure; SameSite=Strict"
                    ).encode("ascii")))
            await send(message)

        async def reject(status, detail, headers=None):
            await JSONResponse({"detail": detail}, status_code=status, headers=headers)(scope, receive, safe_send)

        # Infrastructure liveness is intentionally stateless. No session,
        # connector call, or dynamic evidence read occurs on this endpoint.
        if method == "GET" and path == "/health":
            await self.app(scope, receive, safe_send)
            return

        is_static = method in {"GET", "HEAD"} and path in STATIC_PATHS
        post = method == "POST" and path in POST_PATHS
        read = method == "GET" and path in GET_PATHS
        if not (is_static or post or read):
            await reject(404, "Not available in the public demo.")
            return

        expected_origin = self.origin()
        # Fly terminates TLS at ingress; match the configured browser-visible
        # Host and never infer trust from caller-controlled forwarded headers.
        expected_host = urlsplit(expected_origin).netloc
        if not expected_host or request.headers.getlist("host") != [expected_host]:
            await reject(403, "Public demo origin does not match this host.")
            return
        if is_static:
            await self.app(scope, receive, safe_send)
            return

        if read and path != "/":
            origins = request.headers.getlist("origin")
            fetch_site = request.headers.get("sec-fetch-site")
            if (origins and origins != [expected_origin]) or fetch_site in {"cross-site", "same-site"}:
                await reject(403, "Cross-origin demo data requests are not permitted.")
                return

        if post:
            if request.headers.getlist("origin") != [expected_origin]:
                await reject(403, "Same-origin demo requests are required.")
                return
            if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
                await reject(415, "Send application/json.")
                return

        store = self.store()
        if read and path == "/":
            # Public HTML is stateless even at full visitor capacity; issuing
            # a short-lived signed ticket does not allocate policy/audit state.
            new_cookie = store.navigation_cookie(request.cookies.get(COOKIE))
            await self.app(scope, receive, safe_send)
            return
        try:
            lease = store.acquire(request.cookies.get(COOKIE),
                                  post=post, heavy=post and path in HEAVY_PATHS)
        except DemoRejection as error:
            headers = {"Retry-After": str(error.retry_after)} if error.retry_after else {}
            if error.status == 409:
                headers["X-Sentinel-Demo-Session"] = "required"
            await reject(error.status, error.detail, headers)
            return

        new_cookie = lease.cookie
        scope.setdefault("state", {})["demo_session"] = lease.session
        try:
            if not post:
                await self.app(scope, receive, safe_send)
                return
            length = request.headers.get("content-length")
            if length is not None:
                try:
                    if int(length) < 0 or int(length) > MAX_BODY:
                        await reject(413, "Demo request exceeds the size limit.")
                        return
                except ValueError:
                    await reject(400, "Invalid content length.")
                    return

            # Admission holds a bounded work slot throughout streaming, schema
            # validation, handler execution and response delivery.
            body = bytearray()
            try:
                async with asyncio.timeout(BODY_TIMEOUT):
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
            if not within_json_budget(body):
                await reject(413, "Demo JSON exceeds the structural complexity limit.")
                return
            try:
                json.loads(body.decode("utf-8"))
            except (ValueError, UnicodeError, RecursionError):
                await reject(400, "Invalid JSON request.")
                return
            replayed = False

            async def replay():
                nonlocal replayed
                if not replayed:
                    replayed = True
                    return {"type": "http.request", "body": bytes(body), "more_body": False}
                return await receive()

            await self.app(scope, replay, safe_send)
        finally:
            store.release(lease)
