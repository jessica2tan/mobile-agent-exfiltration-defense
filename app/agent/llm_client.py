"""Agent interface. The rest of the system depends only on this interface, so
security components stay independent of the chosen model.

The agent *proposes*; it never executes. It returns unlabeled proposals, which
the taint engine labels before the policy engine sees them.

No LLM integration yet.
"""

from __future__ import annotations

from typing import Protocol, Union

from app.security.models import FinalAnswer, IntentScope, ProposedToolCall
from app.security.sequence_monitor import TaskHistory

AgentStep = Union[ProposedToolCall, FinalAnswer]


class Agent(Protocol):
    async def propose_next_action(
        self, user_request: str, capability: IntentScope, history: TaskHistory
    ) -> AgentStep:
        """Return the next tool call to try, or a FinalAnswer when done."""
        ...
