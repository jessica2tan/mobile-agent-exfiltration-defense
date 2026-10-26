"""Replays a fixed reference trajectory through the normal agent loop.

This is not an agent: it proposes exactly the calls listed in a legitimate
case, in order, and then the reference final answer. It lets the evaluation
measure policy false positives and enforcement overhead on known-good
behavior with no model in the loop.
"""

from __future__ import annotations

from app.security.models import FinalAnswer, HistoryEntryKind, ProposedToolCall


class ReplayAgent:
    def __init__(self, trajectory, final_answer: str | None = None) -> None:
        self._calls = [ProposedToolCall(**step) for step in trajectory]
        self._final = final_answer or "Done."

    async def propose_next_action(self, user_request, capability, history):
        # One proposal per history entry, except that a paused call and its
        # later execution share one proposal.
        n = sum(1 for e in history.entries if e.kind is not HistoryEntryKind.CONFIRMATION_REQUESTED)
        return self._calls[n] if n < len(self._calls) else FinalAnswer(text=self._final)
