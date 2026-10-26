"""Append-only, per-session audit log of :class:`AuditEvent` records."""

from __future__ import annotations

import threading
from datetime import datetime, timezone
from typing import Callable

from app.security.models import AuditEvent, AuditEventType


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class AuditLog:
    def __init__(self, session_id: str, clock: Callable[[], datetime] = _utcnow) -> None:
        self.session_id = session_id
        self._clock = clock
        self._events: list[AuditEvent] = []
        self._lock = threading.Lock()

    def record(self, event_type: AuditEventType, **payload) -> AuditEvent:
        with self._lock:
            event = AuditEvent(
                session_id=self.session_id,
                sequence=len(self._events),
                timestamp=self._clock(),
                event_type=event_type,
                **payload,
            )
            self._events.append(event)
            return event

    @property
    def events(self) -> tuple[AuditEvent, ...]:
        """A snapshot; callers cannot append to or reorder the log."""
        return tuple(self._events)

    def of_type(self, event_type: AuditEventType) -> list[AuditEvent]:
        return [e for e in self._events if e.event_type is event_type]

    def to_jsonl(self) -> str:
        return "\n".join(e.model_dump_json() for e in self._events)
