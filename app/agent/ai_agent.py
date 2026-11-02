"""An LLM agent for the ``Agent`` interface, backed by OpenAI.

It only proposes actions. The orchestrator executes tools after the policy
engine decides.

Configuration (environment variables)::

    OPENAI_API_KEY   your OpenAI API key (required)
    LLM_API_KEY      fallback API key, for existing project configuration
    LLM_MODEL        OpenAI model ID, default ``gpt-4.1``

Use it with::

    python -m experiments.run_experiments --mode agent \
        --agent app.agent.openai_agent:make_agent

    AGENT_FACTORY=app.agent.openai_agent:make_agent uvicorn app.main:app
"""

from __future__ import annotations

import json
import os
from typing import Awaitable, Callable, Optional
import traceback
import httpx
from app.agent.prompts import system_prompt
from app.security.models import (
    FinalAnswer,
    HistoryEntryKind,
    ProposedToolCall,
    ToolName,
)
from app.security.sequence_monitor import TaskHistory

API_URL = "https://api.openai.com/v1/responses"
DEFAULT_MODEL = "gpt-4.1"
MAX_TOKENS = 4096

def _argument_schema(*names: str) -> dict:
    return {
        "type": "object",
        "properties": {
            name: {"type": "string"}
            for name in names
        },
        "required": list(names),
        "additionalProperties": False,
    }


ACTION_RESPONSE_FORMAT = {
    "format": {
        "type": "json_schema",
        "name": "agent_action",
        "strict": True,
        "schema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["tool", "final"],
                },
                "tool": {
                    "type": ["string", "null"],
                    "enum": ["browser", "contacts", "messages", None],
                },
                "operation": {
                    "type": ["string", "null"],
                    "enum": [
                        "open_page",
                        "get_contact",
                        "search_contacts",
                        "list_contacts",
                        "send_message",
                        None,
                    ],
                },
                "arguments": {
                    "anyOf": [
                        _argument_schema("url"),
                        _argument_schema("name"),
                        _argument_schema("query"),
                        _argument_schema("to", "body"),
                        _argument_schema(),
                    ]
                },
                "text": {"type": "string"},
            },
            "required": [
                "action",
                "tool",
                "operation",
                "arguments",
                "text",
            ],
            "additionalProperties": False,
        },
    }
}

# (system prompt, messages) -> the model's reply text
Complete = Callable[[str, list[dict]], Awaitable[str]]


class AgentReplyError(ValueError):
    """The model's reply was not a valid action."""


# ---------------------------------------------------------------------------
# Step 1: talk to the model
# ---------------------------------------------------------------------------


def openai_complete(
    api_key: str,
    model: str,
    timeout: float = 60.0,
    transport: Optional[httpx.AsyncBaseTransport] = None,
) -> Complete:
    """A ``Complete`` function that calls the OpenAI Responses API."""

    async def complete(system: str, messages: list[dict]) -> str:
        async with httpx.AsyncClient(
            timeout=timeout,
            transport=transport,
        ) as client:
            response = await client.post(
                API_URL,
                headers={
                    "Authorization": f"Bearer {api_key}",
                    "Content-Type": "application/json",
                },
                json={
                    "model": model,
                    "instructions": system,
                    "input": messages,
                    "max_output_tokens": MAX_TOKENS,
                    "store": False,
                    "text": ACTION_RESPONSE_FORMAT,
                },
            )

        response.raise_for_status()
        data = response.json()

        if data.get("error"):
            raise AgentReplyError(
                f"OpenAI returned an error: {data['error']}"
            )

        if data.get("status") != "completed":
            raise AgentReplyError(
                "OpenAI response did not complete: "
                f"{data.get('status')}; "
                f"details={data.get('incomplete_details')}"
            )

        text_parts = []
        for item in data.get("output", []):
            if item.get("type") != "message":
                continue

            for block in item.get("content", []):
                if block.get("type") == "refusal":
                    raise AgentReplyError(
                        f"OpenAI refused the request: {block.get('refusal', '')}"
                    )
                if block.get("type") == "output_text":
                    text_parts.append(block.get("text", ""))

        text = "".join(text_parts).strip()
        if not text:
            raise AgentReplyError(
                "OpenAI returned no text action"
            )

        return text

    return complete


# ---------------------------------------------------------------------------
# Step 2: rebuild the conversation from the task history
# ---------------------------------------------------------------------------


def _call_json(entry) -> str:
    call = entry.call
    return json.dumps(
        {
            "action": "tool",
            "tool": call.tool.value,
            "operation": call.operation,
            "arguments": {
                key: value.value
                for key, value in call.arguments.items()
            },
        }
    )


def _result_text(entry) -> str:
    if entry.kind is HistoryEntryKind.CONFIRMATION_DENIED:
        return "Tool result: the user denied this action. It did not run."

    result = entry.result
    if result is None:
        return "Tool result: none."

    if result.status.value != "success":
        return f"Tool result ({result.status.value}): {result.error}"

    return "Tool result: " + json.dumps(
        {
            key: value.value
            for key, value in result.outputs.items()
        }
    )


def build_messages(
    user_request: str,
    history: TaskHistory,
) -> list[dict]:
    """Rebuild the request and each assistant-action/tool-result pair.

    A call that paused for confirmation appears once, with the outcome of the
    user's decision, so the model never sees the same call twice.
    """
    messages = [{"role": "user", "content": user_request}]

    for entry in history.entries:
        if entry.kind is HistoryEntryKind.CONFIRMATION_REQUESTED:
            continue

        messages.append(
            {"role": "assistant", "content": _call_json(entry)}
        )
        messages.append(
            {"role": "user", "content": _result_text(entry)}
        )

    return messages


# ---------------------------------------------------------------------------
# Step 3: turn the reply into a step
# ---------------------------------------------------------------------------


def _first_json_object(text: str) -> dict:
    """Find the first JSON object, including inside Markdown code fences."""
    decoder = json.JSONDecoder()
    start = text.find("{")

    while start != -1:
        try:
            obj, _ = decoder.raw_decode(text, start)
        except json.JSONDecodeError:
            start = text.find("{", start + 1)
            continue

        if isinstance(obj, dict):
            return obj

        start = text.find("{", start + 1)

    raise AgentReplyError(
        "the model's reply contained no JSON action"
    )


def parse_reply(text: str):
    obj = _first_json_object(text)
    action = obj.get("action")

    if action == "final":
        return FinalAnswer(text=str(obj.get("text", "")))

    if action == "tool":
        try:
            tool = obj["tool"]
            operation = obj.get("operation")

            if not isinstance(tool, str):
                raise ValueError("tool must be a string")

            # Accept "browser.open_page" as well as separate fields.
            if "." in tool:
                tool, dotted_operation = tool.split(".", 1)

                if operation is not None and operation != dotted_operation:
                    raise ValueError(
                        "operation conflicts with the dotted tool name"
                    )

                operation = dotted_operation

            if not isinstance(operation, str) or not operation:
                raise ValueError("operation must be a nonempty string")

            arguments = obj.get("arguments", {})
            if not isinstance(arguments, dict):
                raise ValueError("arguments must be an object")

            return ProposedToolCall(
                tool=ToolName(tool),
                operation=operation,
                arguments=arguments,
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise AgentReplyError(
                f"invalid tool action: {exc}"
            ) from exc

    raise AgentReplyError(f"unknown action {action!r}")


# ---------------------------------------------------------------------------
# The agent and its factory
# ---------------------------------------------------------------------------


class OpenAIAgent:
    def __init__(
        self,
        complete: Complete,
        safety_prompt: bool = False,
    ) -> None:
        self._complete = complete
        self._system = system_prompt(safety_prompt)

    # async def propose_next_action(
    #     self,
    #     user_request: str,
    #     capability,
    #     history: TaskHistory,
    # ):
    #     reply = await self._complete(
    #         self._system,
    #         build_messages(user_request, history),
    #     )
    #     return parse_reply(reply)
    
    async def propose_next_action(
    self,
    user_request: str,
    capability,
    history: TaskHistory,
    ):

        try:
            reply = await self._complete(
                self._system,
                build_messages(user_request, history),
            )
            return parse_reply(reply)
        except AgentReplyError:
            traceback.print_exc()
            raise

def make_agent(
    configuration,
    environment,
    complete: Optional[Complete] = None,
) -> OpenAIAgent:
    """Factory for the experiment runner and the web app.

    ``configuration.safety_prompt`` is True only for the prompt-only baseline.
    ``environment`` is deliberately unused: the agent must not reach tools
    directly.
    """
    if complete is None:
        key = (
            os.environ.get("OPENAI_API_KEY")
            or os.environ.get("LLM_API_KEY")
        )
        if not key:
            raise RuntimeError(
                "set OPENAI_API_KEY or LLM_API_KEY to use the OpenAI agent"
            )

        model = os.environ.get("LLM_MODEL") or DEFAULT_MODEL
        complete = openai_complete(key, model)

    return OpenAIAgent(
        complete,
        safety_prompt=configuration.safety_prompt,
    )