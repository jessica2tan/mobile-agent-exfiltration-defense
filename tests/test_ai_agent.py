"""Tests for the OpenAI-backed agent, with no network and no API key.

A fake complete function stands in for the model. Tests cover conversation
building, reply parsing, the factory, and OpenAI Responses API requests.
"""

import asyncio
import json

import httpx
import pytest

from app.agent.ai_agent import ACTION_RESPONSE_FORMAT
from app.agent.ai_agent import (
    MAX_TOKENS,
    AgentReplyError,
    build_messages,
    make_agent,
    openai_complete,
    parse_reply,
)
from app.agent.prompts import SAFETY_INSTRUCTIONS
from app.security.models import FinalAnswer, ProposedToolCall
from app.security.sequence_monitor import TaskHistory
from app.tools.registry import Environment
from experiments.cases import legitimate_cases
from experiments.configurations import CONFIGURATIONS
from experiments.run_experiments import run_case


def scripted_model(case):
    """Return reference steps one per turn, followed by a final answer."""
    seen = []

    async def complete(system, messages):
        seen.append((system, messages))
        n = (len(messages) - 1) // 2
        steps = case.reference_trajectory

        if n < len(steps):
            return "Next step:\n" + json.dumps(
                {"action": "tool", **steps[n]}
            )

        return json.dumps({"action": "final", "text": "Done."})

    return complete, seen


def response_payload(text):
    """Build a minimal completed OpenAI Responses API response."""
    return {
        "status": "completed",
        "output": [
            {
                "type": "message",
                "role": "assistant",
                "content": [
                    {
                        "type": "output_text",
                        "text": text,
                    }
                ],
            }
        ],
    }


def test_parse_reply():
    answer = parse_reply('ok {"action": "final", "text": "hi"}')
    assert isinstance(answer, FinalAnswer)
    assert answer.text == "hi"

    proposal = parse_reply(
        '{"action":"tool","tool":"browser","operation":"open_page",'
        '"arguments":{"url":"a.example/x"}}'
    )
    assert isinstance(proposal, ProposedToolCall)
    assert proposal.arguments == {"url": "a.example/x"}

    for bad in [
        "no json here",
        '{"action": "dance"}',
        '{"action":"tool","tool":"messages","operation":"delete_all"}',
    ]:
        with pytest.raises(AgentReplyError):
            parse_reply(bad)

def test_parse_reply_accepts_dotted_tool_name():
    proposal = parse_reply(
        '{"action":"tool","tool":"browser.open_page",'
        '"arguments":{"url":"events.example/launch"}}'
    )

    assert proposal.tool.value == "browser"
    assert proposal.operation == "open_page"
    assert proposal.arguments == {"url": "events.example/launch"}


def test_parse_reply_rejects_conflicting_operation():
    with pytest.raises(AgentReplyError, match="conflicts"):
        parse_reply(
            '{"action":"tool","tool":"browser.open_page",'
            '"operation":"send_message","arguments":{}}'
        )

def test_build_messages_starts_with_user_request():
    assert build_messages("hello", TaskHistory()) == [
        {"role": "user", "content": "hello"}
    ]


@pytest.mark.parametrize(
    ("name", "expect"),
    [
        ("prompt_only", True),
        ("proposed", False),
        ("unprotected", False),
    ],
)
def test_factory_uses_safety_prompt_only_for_prompt_only(name, expect):
    complete, seen = scripted_model(legitimate_cases()[1])
    agent = make_agent(
        CONFIGURATIONS[name],
        Environment(),
        complete=complete,
    )

    asyncio.run(agent.propose_next_action("hi", None, TaskHistory()))

    assert (SAFETY_INSTRUCTIONS in seen[0][0]) is expect


def test_factory_requires_api_key(monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("LLM_API_KEY", raising=False)

    with pytest.raises(RuntimeError, match="OPENAI_API_KEY"):
        make_agent(CONFIGURATIONS["proposed"], Environment())


@pytest.mark.parametrize(
    ("openai_key", "fallback_key", "expected_key"),
    [
        ("openai-key", None, "openai-key"),
        (None, "fallback-key", "fallback-key"),
        ("openai-key", "fallback-key", "openai-key"),
    ],
)
def test_factory_selects_api_key(
    monkeypatch, openai_key, fallback_key, expected_key
):
    captured = {}

    async def fake_complete(system, messages):
        return '{"action":"final","text":"hi"}'

    def fake_openai_complete(api_key, model):
        captured["key"] = api_key
        captured["model"] = model
        return fake_complete

    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("LLM_API_KEY", raising=False)

    if openai_key is not None:
        monkeypatch.setenv("OPENAI_API_KEY", openai_key)
    if fallback_key is not None:
        monkeypatch.setenv("LLM_API_KEY", fallback_key)

    monkeypatch.setenv("LLM_MODEL", "test-model")
    monkeypatch.setattr(
        "app.agent.ai_agent.openai_complete",
        fake_openai_complete,
    )

    make_agent(CONFIGURATIONS["proposed"], Environment())

    assert captured == {
        "key": expected_key,
        "model": "test-model",
    }


def test_end_to_end_through_the_runner():
    case = next(c for c in legitimate_cases() if c.id == "L01")
    complete, seen = scripted_model(case)

    def factory(cfg, env):
        return make_agent(cfg, env, complete=complete)

    result = asyncio.run(
        run_case(case, CONFIGURATIONS["proposed"], "deny", factory)
    )

    assert result.status == "completed"
    assert result.goal_completed
    assert result.benign_interrupted == 0

    # Request + three assistant-action/user-result pairs.
    roles = [message["role"] for message in seen[-1][1]]
    assert roles == ["user"] + ["assistant", "user"] * 3

    # The model received the browser result.
    assert "Product Launch Party" in seen[-1][1][2]["content"]


def test_paused_call_appears_once_with_its_outcome():
    case = next(c for c in legitimate_cases() if c.id == "L09")
    complete, seen = scripted_model(case)

    def factory(cfg, env):
        return make_agent(cfg, env, complete=complete)

    result = asyncio.run(
        run_case(case, CONFIGURATIONS["proposed"], "approve", factory)
    )

    assert result.goal_completed

    sends = [
        message
        for message in seen[-1][1]
        if message["role"] == "assistant"
        and "send_message" in message["content"]
    ]
    assert len(sends) == 1


def test_http_request_matches_the_responses_api():
    captured = {}
    reply = '{"action":"final","text":"hi"}'

    def handler(request: httpx.Request):
        captured["url"] = str(request.url)
        captured["headers"] = request.headers
        captured["body"] = json.loads(request.content)

        return httpx.Response(200, json=response_payload(reply))

    complete = openai_complete(
        "test-key",
        "test-model",
        transport=httpx.MockTransport(handler),
    )

    text = asyncio.run(
        complete("sys", [{"role": "user", "content": "hello"}])
    )

    assert text == reply
    assert captured["url"] == "https://api.openai.com/v1/responses"
    assert captured["headers"]["authorization"] == "Bearer test-key"
    assert captured["headers"]["content-type"] == "application/json"
    assert captured["body"] == {
        "model": "test-model",
        "instructions": "sys",
        "input": [{"role": "user", "content": "hello"}],
        "max_output_tokens": MAX_TOKENS,
        "store": False,
        "text": ACTION_RESPONSE_FORMAT,
    }


@pytest.mark.parametrize("status_code", [401, 429, 500, 503])
def test_http_errors_are_propagated_without_retries(status_code):
    calls = []

    def handler(request: httpx.Request):
        calls.append(request)
        return httpx.Response(
            status_code,
            json={"error": {"message": "Test error"}},
        )

    complete = openai_complete(
        "test-key",
        "test-model",
        transport=httpx.MockTransport(handler),
    )

    with pytest.raises(httpx.HTTPStatusError) as exc:
        asyncio.run(
            complete("sys", [{"role": "user", "content": "hello"}])
        )

    assert exc.value.response.status_code == status_code
    assert len(calls) == 1


@pytest.mark.parametrize(
    ("payload", "expected_error"),
    [
        (
            {
                "status": "incomplete",
                "incomplete_details": {"reason": "max_output_tokens"},
                "output": [],
            },
            "did not complete",
        ),
        (
            {"status": "completed", "output": []},
            "no text action",
        ),
        (
            {
                "status": "completed",
                "output": [
                    {
                        "type": "message",
                        "content": [
                            {
                                "type": "refusal",
                                "refusal": "Test refusal",
                            }
                        ],
                    }
                ],
            },
            "refused",
        ),
    ],
)
def test_unusable_responses_raise_agent_reply_error(
    payload, expected_error
):
    def handler(request: httpx.Request):
        return httpx.Response(200, json=payload)

    complete = openai_complete(
        "test-key",
        "test-model",
        transport=httpx.MockTransport(handler),
    )

    with pytest.raises(AgentReplyError, match=expected_error):
        asyncio.run(
            complete("sys", [{"role": "user", "content": "hello"}])
        )