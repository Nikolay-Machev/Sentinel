"""Server-owned policy revisions and single-use, scope-bound approvals.

One process owns the policy file in private mode. Public sessions own only
in-memory revisions. A preview never invokes tools or changes the active state.
"""
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import secrets
import tempfile
from threading import Lock
import time
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StrictBool

from .impact import ImpactReport
from .policy import PolicyEngine
from .profiles import PolicyProfile
from .versioning import review_restore

REVIEW_TTL = 300
MAX_STATE_BYTES = 256_000


class ApprovalConflict(Exception):
    """Safe message about stale or unapproved policy state."""


class ReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    state_id: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_-]+$")
    revision: int = Field(ge=1, strict=True)
    proposed: PolicyProfile


class ApproveRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    state_id: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_-]+$")
    revision: int = Field(ge=1, strict=True)
    review_id: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_-]+$")
    confirm: StrictBool
    acknowledgements: list[Annotated[str, Field(max_length=500)]] = Field(max_length=12)


class StoredPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")
    revision: int = Field(ge=1, strict=True)
    profile: PolicyProfile
    baseline_digest: str
    profile_digest: str
    approved_at: str | None = None
    approval_id: str | None = None


class ActivePolicy(BaseModel):
    state_id: str
    revision: int
    profile: PolicyProfile
    profile_id: str
    baseline_digest: str | None = None
    approved_at: str | None = None
    approval_id: str | None = None


class ChangeReview(BaseModel):
    state_id: str
    revision: int
    ready: bool
    review_id: str | None = None
    expires_in_seconds: int = 0
    blockers: list[str]
    warnings: list[str]
    required_acknowledgements: list[str]
    comparison: ImpactReport


def digest(value) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                    ensure_ascii=True).encode()).hexdigest()


def baseline_digest(baseline: PolicyEngine) -> str:
    return digest({"default": baseline.default, "rules": baseline.rules})


def profile_digest(profile: PolicyProfile) -> str:
    return digest(profile.model_dump(mode="json"))


def verified_review(baseline, current, proposed):
    # Reuse the independent rollback verifier for every change, not only restores.
    result = review_restore(baseline, current, proposed)
    result.blockers = [s.replace("historical", "proposed").replace("Historical", "Proposed")
                       .replace("restoring a version", "approving changes") for s in result.blockers]
    result.warnings = [s.replace("restored", "proposed").replace("historical", "proposed")
                       for s in result.warnings]
    return result


class PolicyState:
    def __init__(self, path: Path | None = None, baseline: PolicyEngine | None = None, *, state_id: str | None = None):
        self.path = path
        self._lock = Lock()
        self._state_id = state_id or secrets.token_urlsafe(18)
        self._pending = None
        self._active = ActivePolicy(state_id=self._state_id, revision=1,
                                    profile=PolicyProfile(), profile_id=PolicyProfile().identifier())
        self._saved_baseline = None
        if path is not None and path.exists():
            try:
                with path.open("rb") as handle:
                    raw = handle.read(MAX_STATE_BYTES + 1)
                if len(raw) > MAX_STATE_BYTES:
                    raise ValueError("Oversize")
                saved = StoredPolicy.model_validate_json(raw)
                if (saved.profile_digest != profile_digest(saved.profile) or baseline is None or
                        saved.baseline_digest != baseline_digest(baseline)):
                    raise ValueError("Policy binding mismatch")
                self._active = ActivePolicy(state_id=self._state_id, revision=saved.revision,
                                            profile=saved.profile, profile_id=saved.profile.identifier(),
                                            approved_at=saved.approved_at, approval_id=saved.approval_id)
                self._saved_baseline = saved.baseline_digest
            except Exception as exc:
                raise RuntimeError("Stored active policy invalid or baseline changed; restore a verified policy file before starting.") from exc

    def snapshot(self):
        return self._active.model_copy(deep=True)

    @contextmanager
    def _operation(self):
        if not self._lock.acquire(blocking=False):
            raise ApprovalConflict("Another policy operation is running; retry shortly.")
        try:
            yield
        finally:
            self._lock.release()

    def _check_baseline(self, baseline):
        if self._saved_baseline is not None and self._saved_baseline != baseline_digest(baseline):
            raise ApprovalConflict("Approved policy baseline changed; operator intervention required.")

    def _check_revision(self, state_id, revision):
        if state_id != self._state_id or revision != self._active.revision:
            raise ApprovalConflict("Active policy changed; reload and preview again.")

    @contextmanager
    def enforce(self, baseline, asserted_profile=None):
        # Keep the approval lock through the protected action, including tool
        # execution, so a revision cannot change midway through an assessment.
        with self._operation():
            self._check_baseline(baseline)
            if asserted_profile is not None and asserted_profile != self._active.profile:
                raise ApprovalConflict("Only the server's active approved profile can be enforced; preview and approve changes first.")
            yield self.snapshot()

    def review(self, baseline, request: ReviewRequest):
        with self._operation():
            self._check_revision(request.state_id, request.revision)
            self._check_baseline(baseline)
            self._pending = None
            result = verified_review(baseline, self._active.profile, request.proposed)
            token = secrets.token_urlsafe(32) if result.ready else None
            if token:
                self._pending = (token, time.monotonic() + REVIEW_TTL,
                                 request.proposed.model_copy(deep=True),
                                 baseline_digest(baseline), tuple(result.warnings))
            return ChangeReview(state_id=self._state_id, revision=self._active.revision,
                                ready=result.ready, review_id=token,
                                expires_in_seconds=REVIEW_TTL if token else 0,
                                blockers=result.blockers, warnings=result.warnings,
                                required_acknowledgements=result.warnings, comparison=result.comparison)

    def approve(self, baseline, request: ApproveRequest):
        with self._operation():
            self._check_revision(request.state_id, request.revision)
            self._check_baseline(baseline)
            if self._pending is None:
                raise ApprovalConflict("No pending approval; preview again.")
            token, deadline, proposed, binding, warnings = self._pending
            if not secrets.compare_digest(token, request.review_id):
                raise ApprovalConflict("Review is not current; preview again.")
            if time.monotonic() >= deadline or binding != baseline_digest(baseline):
                self._pending = None
                raise ApprovalConflict("Review expired or policy baseline changed; preview again.")
            if not request.confirm or tuple(request.acknowledgements) != warnings:
                raise ApprovalConflict("Explicit confirmation and all listed risk acknowledgements are required.")
            self._pending = None
            result = verified_review(baseline, self._active.profile, proposed)
            if not result.ready or tuple(result.warnings) != warnings:
                raise ApprovalConflict("Independent verification changed; preview again.")
            saved = StoredPolicy(revision=self._active.revision + 1, profile=proposed,
                                 baseline_digest=binding, profile_digest=profile_digest(proposed),
                                 approved_at=datetime.now(timezone.utc).isoformat(),
                                 approval_id=secrets.token_hex(16))
            if self.path is not None:
                self._persist(saved)
                self._saved_baseline = binding
            self._active = ActivePolicy(state_id=self._state_id, revision=saved.revision,
                                        profile=proposed, profile_id=proposed.identifier(),
                                        approved_at=saved.approved_at, approval_id=saved.approval_id)
            return self.snapshot()

    def _persist(self, saved):
        temporary = None
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd, temporary = tempfile.mkstemp(prefix=".policy-", dir=self.path.parent)
            with os.fdopen(fd, "wb") as handle:
                handle.write(saved.model_dump_json().encode())
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, self.path)
            temporary = None
        except OSError:
            raise ApprovalConflict("Active policy could not be saved; no change applied.") from None
        finally:
            if temporary is not None:
                try:
                    os.unlink(temporary)
                except OSError:
                    pass
