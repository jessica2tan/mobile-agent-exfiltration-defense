"""Tool registry: maps (tool, operation) to an implementation.

Only the orchestrator calls :meth:`ToolRegistry.execute`, and only after the
policy engine has decided. Handlers receive plain argument values (labels stay
with the orchestrator) and return a :class:`RawToolResult`; the taint engine
labels the output. A handler that raises is reported as an ERROR result.
"""

from __future__ import annotations

from typing import Callable

from app.security.models import (
    TOOL_OPERATIONS,
    RawToolResult,
    ToolCall,
    ToolName,
    ToolResultStatus,
)

ToolHandler = Callable[[dict], RawToolResult]


class ToolRegistry:
    def __init__(self) -> None:
        self._handlers: dict[tuple[ToolName, str], ToolHandler] = {}

    def register(self, tool: ToolName, operation: str, handler: ToolHandler) -> None:
        if operation not in TOOL_OPERATIONS[tool]:
            raise ValueError(f"{tool.value} has no operation {operation!r}")
        self._handlers[(tool, operation)] = handler

    def execute(self, call: ToolCall) -> RawToolResult:
        handler = self._handlers.get((call.tool, call.operation))
        if handler is None:
            return RawToolResult(status=ToolResultStatus.ERROR,
                                 error=f"no handler registered for {call.tool.value}.{call.operation}")
        plain_args = {name: arg.value for name, arg in call.arguments.items()}
        try:
            return handler(plain_args)
        except Exception as exc:  # tool failures must not crash the agent loop
            return RawToolResult(status=ToolResultStatus.ERROR, error=f"{type(exc).__name__}: {exc}")
