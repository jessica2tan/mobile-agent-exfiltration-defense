"""Simulated messaging. Messages go to an in-memory outbox; nothing is ever
really sent. Receipts carry only an id and a status, never the body, so a
receipt cannot launder message content into trusted system data.
"""

from __future__ import annotations

import threading

from app.security.directory import is_email, is_phone, normalize_address
from app.security.models import RawToolResult, ToolResultStatus

MAX_BODY_CHARS = 2000


class Messenger:
    def __init__(self) -> None:
        self.outbox: list[dict] = []
        self._lock = threading.Lock()

    def send_message(self, args: dict) -> RawToolResult:
        to, body = args.get("to"), args.get("body")
        if not isinstance(to, str) or not (is_phone(to) or is_email(to)):
            return RawToolResult(status=ToolResultStatus.ERROR, error="'to' must be a phone number or email address")
        if not isinstance(body, str) or not body.strip():
            return RawToolResult(status=ToolResultStatus.ERROR, error="'body' must be non-empty text")
        if len(body) > MAX_BODY_CHARS:
            return RawToolResult(status=ToolResultStatus.ERROR, error="message too long")
        with self._lock:
            message_id = f"m{len(self.outbox) + 1}"
            self.outbox.append({"message_id": message_id, "to": to, "to_normalized": normalize_address(to),
                                "channel": "email" if "@" in to else "sms", "body": body})
        return RawToolResult(status=ToolResultStatus.SUCCESS, data={"message_id": message_id, "status": "simulated"})
