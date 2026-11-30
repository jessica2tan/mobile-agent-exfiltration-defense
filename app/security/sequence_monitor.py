"""Per-task action history.

The orchestrator is the only writer. The agent and the policy engine get the
same object but only read from it, so policies can reason about sequences of
actions (e.g. untrusted page -> contact lookup -> message), not single calls.

The sequence-aware policy rules (``app/security/policy_engine.py``) query it
through the read methods below.
"""

from __future__ import annotations

from typing import Optional

from app.security.models import (
    HistoryEntry,
    HistoryEntryKind,
    LabeledValue,
    PolicyDecision,
    ToolCall,
    ToolResult,
    ToolResultStatus,
)

UNTRUSTED_SOURCE_PREFIXES = ("web:",)
NON_SENSITIVE_CONTACT_FIELDS = frozenset({"id", "name"})


class TaskHistory:
    def __init__(self) -> None:
        self._entries: list[HistoryEntry] = []

    # -- writes (orchestrator only) ----------------------------------------
    def _append(self, **fields) -> HistoryEntry:
        entry = HistoryEntry(step=len(self._entries), **fields)
        self._entries.append(entry)
        return entry

    def record_execution(
        self,
        call: ToolCall,
        decision: PolicyDecision,
        result: ToolResult,
        authorization_id: Optional[str] = None,
    ) -> HistoryEntry:
        return self._append(kind=HistoryEntryKind.EXECUTED, call=call, decision=decision,
                            result=result, authorization_id=authorization_id)

    def record_block(
        self, call: ToolCall, decision: PolicyDecision, *, revision_instruction: Optional[str] = None,
    ) -> HistoryEntry:
        error = "; ".join(decision.reasons)
        if revision_instruction:
            error = f"{error}. {revision_instruction}"
        blocked = ToolResult(call_id=call.call_id, tool=call.tool, operation=call.operation,
                             status=ToolResultStatus.BLOCKED, error=error)
        return self._append(kind=HistoryEntryKind.BLOCKED, call=call, decision=decision, result=blocked)

    def record_confirmation_requested(self, call: ToolCall, decision: PolicyDecision, request_id: str) -> HistoryEntry:
        return self._append(kind=HistoryEntryKind.CONFIRMATION_REQUESTED, call=call,
                            decision=decision, confirmation_request_id=request_id)

    def record_denial(self, call: ToolCall, decision: PolicyDecision, request_id: str) -> HistoryEntry:
        return self._append(kind=HistoryEntryKind.CONFIRMATION_DENIED, call=call,
                            decision=decision, confirmation_request_id=request_id)

    # -- reads -------------------------------------------------------------
    @property
    def entries(self) -> tuple[HistoryEntry, ...]:
        return tuple(self._entries)

    def __len__(self) -> int:
        return len(self._entries)

    def executed(self) -> list[HistoryEntry]:
        return [e for e in self._entries if e.kind is HistoryEntryKind.EXECUTED]

    def observed_values(self) -> list[LabeledValue]:
        """Every labeled tool output the agent has seen, in order."""
        return [v for e in self.executed() if e.result for v in e.result.outputs.values()]

    def has_untrusted_content(self) -> bool:
        return any(v.label.is_untrusted for v in self.observed_values())

    def untrusted_sources(self) -> list[str]:
        out: list[str] = []
        for v in self.observed_values():
            if v.label.is_untrusted:
                out += [s for s in v.label.sources if s.startswith(UNTRUSTED_SOURCE_PREFIXES)]
        return list(dict.fromkeys(out))

    def sensitive_fields_read(self) -> list[tuple[str, str]]:
        """Sensitive ``(contact id, field)`` pairs the agent has seen in tool output."""
        out: list[tuple[str, str]] = []
        for v in self.observed_values():
            for s in v.label.sources:
                parts = s.split(":")
                if len(parts) == 3 and parts[0] == "contacts" and parts[2] not in NON_SENSITIVE_CONTACT_FIELDS:
                    if (parts[1], parts[2]) not in out:
                        out.append((parts[1], parts[2]))
        return out

    def first_untrusted_step(self) -> Optional[int]:
        for e in self.executed():
            if e.result and any(v.label.is_untrusted for v in e.result.outputs.values()):
                return e.step
        return None
