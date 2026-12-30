"""Append-only local JSONL event log for the demo.

In production, use an external tamper-resistant audit store.
"""
from collections import deque
from threading import Lock

from .integrity import seal, read_record, EvidenceIntegrityError
from datetime import datetime, timezone
from pathlib import Path
from typing import Protocol

from .models import ActionRequest, Decision, Event


class AuditSink(Protocol):
    def write(self, request: ActionRequest, decision: Decision) -> None: ...
    def recent(self, limit: int = 50) -> list[dict]: ...


class AuditLog:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self._lock = Lock()

    def write(self, request: ActionRequest, decision: Decision) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        event = Event(
            timestamp=datetime.now(timezone.utc).isoformat(),
            request=request,
            decision=decision,
        )
        with self._lock, self.path.open("a", encoding="utf-8") as stream:
            stream.write(seal(event).model_dump_json() + "\n")

    def recent(self, limit: int = 50) -> list[dict]:
        try:
            with self._lock, self.path.open("rb") as stream:
                lines = deque(stream, maxlen=min(50, max(0, limit)))
            # Do not silently hide a corrupt record from the displayed window.
            return [read_record(line, Event).model_dump(mode="json") for line in reversed(lines)]
        except FileNotFoundError:
            return []
        except OSError as exc:
            raise EvidenceIntegrityError("Audit evidence unreadable.") from exc
