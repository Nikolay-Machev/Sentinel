"""Append-only local JSONL event log for the demo.

In production, use an external tamper-resistant audit store.
"""
import json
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

    def write(self, request: ActionRequest, decision: Decision) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        event = Event(
            timestamp=datetime.now(timezone.utc).isoformat(),
            request=request,
            decision=decision,
        )
        with self.path.open("a", encoding="utf-8") as stream:
            stream.write(event.model_dump_json() + "\n")

    def recent(self, limit: int = 50) -> list[dict]:
        if not self.path.exists():
            return []
        with self.path.open(encoding="utf-8") as stream:
            lines = stream.readlines()
        events = []
        for line in lines[-limit:]:
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return list(reversed(events))
