"""Deterministic policy engine. Checks each proposed tool call against the
authorization scope, argument taint, and the task history before execution.

Only the interface is defined here; the rules are a later change.
"""

from __future__ import annotations

from typing import Protocol

from app.security.models import IntentScope, PolicyDecision, ToolCall
from app.security.sequence_monitor import TaskHistory


class PolicyEngine(Protocol):
    def evaluate(self, capability: IntentScope, proposed_call: ToolCall, history: TaskHistory) -> PolicyDecision:
        """Return ALLOW, BLOCK, or CONFIRM. Must not modify ``history`` and must be
        deterministic for the same inputs."""
        ...
