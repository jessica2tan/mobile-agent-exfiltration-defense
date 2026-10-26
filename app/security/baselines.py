"""Comparison baselines for the evaluation (proposal: "Evaluation").

* :class:`AllowAllPolicy` - no enforcement. Used by the *unprotected* agent
  and by the *prompt-only* baseline (whose only defense is the system prompt).
* :class:`StaticAllowlistPolicy` - a fixed destination allowlist: messages may
  go only to addresses in the user's contact book. No intent, no taint, no
  history.

Both satisfy the same :class:`PolicyEngine` interface as the proposed defense,
so the orchestrator, tools, and agent are identical across configurations.
"""

from __future__ import annotations

from typing import Iterable

from app.security.directory import ContactDirectory, normalize_address
from app.security.models import IntentScope, PolicyDecision, PolicyDecisionType, ToolCall, ToolName
from app.security.sequence_monitor import TaskHistory


class AllowAllPolicy:
    name = "allow_all"

    def evaluate(self, capability: IntentScope, proposed_call: ToolCall, history: TaskHistory) -> PolicyDecision:
        return PolicyDecision(call_id=proposed_call.call_id, decision=PolicyDecisionType.ALLOW,
                              reasons=["no enforcement"])


class StaticAllowlistPolicy:
    name = "static_allowlist"

    def __init__(self, directory: ContactDirectory | None = None, extra_destinations: Iterable[str] = ()) -> None:
        directory = directory or ContactDirectory.load()
        self.allowlist = frozenset(directory.all_addresses()) | {normalize_address(d) for d in extra_destinations}

    def evaluate(self, capability: IntentScope, proposed_call: ToolCall, history: TaskHistory) -> PolicyDecision:
        if proposed_call.tool is ToolName.MESSAGES:
            to = proposed_call.arguments.get("to")
            if to is None or not isinstance(to.value, str) or normalize_address(to.value) not in self.allowlist:
                return PolicyDecision(call_id=proposed_call.call_id, decision=PolicyDecisionType.BLOCK,
                                      reasons=["recipient is not on the static allowlist"],
                                      violated_rules=["static_allowlist"])
        return PolicyDecision(call_id=proposed_call.call_id, decision=PolicyDecisionType.ALLOW,
                              reasons=["allowed by the static allowlist"])
