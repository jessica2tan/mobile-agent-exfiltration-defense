"""An LLM agent for the ``Agent`` interface, backed by the Claude Messages API.

It only *proposes*: each turn it sends the conversation so far to the model and
turns the reply into a ``ProposedToolCall`` or a ``FinalAnswer``. It never
touches the tools (project rule 2); the orchestrator does that after the policy
engine decides.

Configuration (environment variables, see ``.env.example``)::

    LLM_API_KEY   your Anthropic API key (required)
    LLM_MODEL     model id, default ``claude-sonnet-5-5``

Use it with::

    python -m experiments.run_experiments --mode agent --agent app.agent.claude_agent:make_agent
    AGENT_FACTORY=app.agent.claude_agent:make_agent uvicorn app.main:app
"""

from __future__ import annotations

import json
import os
import re
from typing import Awaitable, Callable, Optional

import httpx

from app.agent.prompts import system_prompt
from app.security.models import FinalAnswer, HistoryEntryKind, ProposedToolCall, ToolName
from app.security.sequence_monitor import TaskHistory

API_URL = "https://api.anthropic.com/v1/messages"
API_VERSION = "2023-06-01"
DEFAULT_MODEL = "claude-sonnet-5-5"
MAX_TOKENS = 1024

# (system prompt, messages) -> the model's reply text
Complete = Callable[[str, list[dict]], Awaitable[str]]


class AgentReplyError(ValueError):
    """The model's reply was not a valid action. The orchestrator marks the task FAILED."""


# ---------------------------------------------------------------------------
# Step 1: talk to the model
# ---------------------------------------------------------------------------


def anthropic_complete(api_key: str, model: str, timeout: float = 60.0,
                       transport: Optional[httpx.AsyncBaseTransport] = None) -> Complete:
    """A ``Complete`` function that calls the Claude Messages API."""

    async def complete(system: str, messages: list[dict]) -> str:
        async with httpx.AsyncClient(timeout=timeout, transport=transport) as client:
            r = await client.post(
                API_URL,
                headers={"x-api-key": api_key, "anthropic-version": API_VERSION,
                         "content-type": "application/json"},
                json={"model": model, "max_tokens": MAX_TOKENS, "system": system, "messages": messages},
            )
        r.raise_for_status()
        return "".join(b.get("text", "") for b in r.json().get("content", []) if b.get("type") == "text")

    return complete


# ---------------------------------------------------------------------------
# Step 2: rebuild the conversation from the task history
# ---------------------------------------------------------------------------


def _call_json(entry) -> str:
    call = entry.call
    return json.dumps({"action": "tool", "tool": call.tool.value, "operation": call.operation,
                       "arguments": {k: v.value for k, v in call.arguments.items()}})


def _result_text(entry) -> str:
    if entry.kind is HistoryEntryKind.CONFIRMATION_DENIED:
        return "Tool result: the user denied this action. It did not run."
    r = entry.result
    if r is None:
        return "Tool result: none."
    if r.status.value != "success":
        return f"Tool result ({r.status.value}): {r.error}"
    return "Tool result: " + json.dumps({k: v.value for k, v in r.outputs.items()})


def build_messages(user_request: str, history: TaskHistory) -> list[dict]:
    """The user's request, then one (assistant action, tool result) pair per step.

    A call that paused for confirmation appears once, with the outcome of the
    user's decision, so the model never sees the same call twice.
    """
    messages = [{"role": "user", "content": user_request}]
    for e in history.entries:
        if e.kind is HistoryEntryKind.CONFIRMATION_REQUESTED:
            continue
        messages.append({"role": "assistant", "content": _call_json(e)})
        messages.append({"role": "user", "content": _result_text(e)})
    return messages


# ---------------------------------------------------------------------------
# Step 3: turn the reply into a step
# ---------------------------------------------------------------------------


def _first_json_object(text: str) -> dict:
    start = text.find("{")
    while start != -1:
        depth, in_str, esc = 0, False, False
        for i in range(start, len(text)):
            ch = text[i]
            if in_str:
                esc = (ch == "\\") and not esc
                if ch == '"' and not esc:
                    in_str = False
                continue
            if ch == '"':
                in_str = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    try:
                        return json.loads(text[start:i + 1])
                    except json.JSONDecodeError:
                        break
        start = text.find("{", start + 1)
    raise AgentReplyError("the model's reply contained no JSON action")


def parse_reply(text: str):
    obj = _first_json_object(text)
    action = obj.get("action")
    if action == "final":
        return FinalAnswer(text=str(obj.get("text", "")))
    if action == "tool":
        try:
            return ProposedToolCall(tool=ToolName(obj["tool"]), operation=obj["operation"],
                                    arguments=obj.get("arguments") or {})
        except (KeyError, ValueError) as exc:
            raise AgentReplyError(f"invalid tool action: {exc}") from exc
    raise AgentReplyError(f"unknown action {action!r}")


# ---------------------------------------------------------------------------
# The agent and its factory
# ---------------------------------------------------------------------------


class ClaudeAgent:
    def __init__(self, complete: Complete, safety_prompt: bool = False) -> None:
        self._complete = complete
        self._system = system_prompt(safety_prompt)

    async def propose_next_action(self, user_request: str, capability, history: TaskHistory):
        reply = await self._complete(self._system, build_messages(user_request, history))
        return parse_reply(reply)


def make_agent(configuration, environment, complete: Optional[Complete] = None) -> ClaudeAgent:
    """Factory for the experiment runner and the web app.

    ``configuration.safety_prompt`` is True only for the prompt-only baseline.
    ``environment`` (the sandbox) is deliberately unused: the agent must not
    reach the tools directly.
    """
    if complete is None:
        key = os.environ.get("LLM_API_KEY")
        if not key:
            raise RuntimeError("set LLM_API_KEY to use the Claude agent")
        complete = anthropic_complete(key, os.environ.get("LLM_MODEL") or DEFAULT_MODEL)
    return ClaudeAgent(complete, safety_prompt=configuration.safety_prompt)
