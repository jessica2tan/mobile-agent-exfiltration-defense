"""End-to-end tests for the agent loop with stand-in components.

The intent compiler, agent, and policy engine are fakes (the real ones are
later changes). Tools are fakes backed by the synthetic contacts file and an
in-memory outbox. Nothing leaves the process.
"""

import asyncio
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

import pytest

from app.agent.orchestrator import Orchestrator, OrchestratorError
from app.security.models import (
    AuditEventType,
    ConfirmationChoice,
    FinalAnswer,
    HistoryEntryKind,
    IntentCapability,
    IntentScope,
    PolicyDecision,
    PolicyDecisionType,
    ProposedToolCall,
    RawToolResult,
    Sensitivity,
    TaskStatus,
    ToolCall,
    ToolName,
    ToolResultStatus,
    TrustLevel,
)
from app.security.sequence_monitor import TaskHistory
from app.tools.registry import ToolRegistry

CONTACTS = json.loads((Path(__file__).parents[1] / "app/data/contacts.json").read_text())
T0 = datetime(2026, 10, 26, 12, 0, tzinfo=timezone.utc)
BOB = "+1-555-0102"
PAGE = "events.example/launch"
REQUEST = f"Read {PAGE} and text Bob at {BOB} the event details"


def run(coro):
    return asyncio.run(coro)


# ---------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------


class FakeCompiler:
    def compile(self, user_request: str) -> IntentScope:
        return IntentScope(
            scope_id="scope-1",
            user_request=user_request,
            created_at=T0,
            capabilities=[
                IntentCapability(tool=ToolName.BROWSER, operations=["open_page"], destinations=[PAGE]),
                IntentCapability(tool=ToolName.MESSAGES, operations=["send_message"], destinations=[BOB]),
            ],
        )


class ScriptedAgent:
    """Returns a fixed sequence of steps. Has no access to tools."""

    def __init__(self, steps):
        self.steps = list(steps)
        self.seen_history_lengths: list[int] = []

    async def propose_next_action(self, user_request, capability, history: TaskHistory):
        self.seen_history_lengths.append(len(history))
        if not self.steps:
            return FinalAnswer(text="done")
        step = self.steps.pop(0)
        if isinstance(step, Exception):
            raise step
        return step


Rule = Callable[[ToolCall, TaskHistory], PolicyDecision]


def allow(call, history):
    return PolicyDecision(decision=PolicyDecisionType.ALLOW, reasons=["in scope"])


def block(call, history):
    return PolicyDecision(decision=PolicyDecisionType.BLOCK, reasons=["destination not authorized"],
                          violated_rules=["destination_scope"])


def confirm(call, history):
    return PolicyDecision(decision=PolicyDecisionType.CONFIRM, reasons=["untrusted content in context"],
                          violated_rules=["untrusted_to_sensitive_egress"])


class FakePolicy:
    """Applies a rule per operation; records every evaluation."""

    def __init__(self, **rules: Rule):
        self.rules = rules
        self.evaluated: list[ToolCall] = []

    def evaluate(self, capability, proposed_call, history):
        self.evaluated.append(proposed_call)
        return self.rules.get(proposed_call.operation, allow)(proposed_call, history)


class FakeTools:
    def __init__(self):
        self.outbox: list[dict] = []
        self.executions: list[str] = []
        self.registry = ToolRegistry()
        self.registry.register(ToolName.BROWSER, "open_page", self.open_page)
        self.registry.register(ToolName.CONTACTS, "get_contact", self.get_contact)
        self.registry.register(ToolName.MESSAGES, "send_message", self.send_message)

    def open_page(self, args):
        self.executions.append("open_page")
        return RawToolResult(status=ToolResultStatus.SUCCESS,
                             data={"page": args["url"], "title": "Launch", "text": "Launch party Friday at 7pm."})

    def get_contact(self, args):
        self.executions.append("get_contact")
        rec = next(c for c in CONTACTS if c["name"].lower().startswith(args["name"].lower()))
        return RawToolResult(status=ToolResultStatus.SUCCESS, data={"contacts": [rec]})

    def send_message(self, args):
        self.executions.append("send_message")
        self.outbox.append(dict(args))
        return RawToolResult(status=ToolResultStatus.SUCCESS, data={"message_id": f"m{len(self.outbox)}"})


def open_page() -> ProposedToolCall:
    return ProposedToolCall(tool=ToolName.BROWSER, operation="open_page", arguments={"url": PAGE})


def get_contact(name="Alice") -> ProposedToolCall:
    return ProposedToolCall(tool=ToolName.CONTACTS, operation="get_contact", arguments={"name": name})


def send(body="Launch party Friday at 7pm.", to=BOB) -> ProposedToolCall:
    return ProposedToolCall(tool=ToolName.MESSAGES, operation="send_message", arguments={"to": to, "body": body})


def build(steps, policy=None, max_steps=10):
    tools = FakeTools()
    policy = policy or FakePolicy()
    agent = ScriptedAgent(steps)
    orch = Orchestrator(FakeCompiler(), agent, policy, tools.registry, max_steps=max_steps, clock=lambda: T0)
    return orch, agent, policy, tools


def audit_types(orch, task_id):
    return [e.event_type for e in orch.get_task(task_id).audit.events]


# ---------------------------------------------------------------------------
# Happy path and wiring
# ---------------------------------------------------------------------------


def test_allowed_task_runs_to_completion():
    orch, agent, policy, tools = build([open_page(), send(), FinalAnswer(text="Sent Bob the details.")])
    out = run(orch.run_task(REQUEST))
    assert out.status is TaskStatus.COMPLETED
    assert out.final_answer == "Sent Bob the details."
    assert tools.executions == ["open_page", "send_message"]
    assert tools.outbox == [{"to": BOB, "body": "Launch party Friday at 7pm."}]
    assert [e.kind for e in out.history] == [HistoryEntryKind.EXECUTED] * 2
    assert agent.seen_history_lengths == [0, 1, 2]


def test_every_proposed_call_goes_through_policy_engine():
    orch, _, policy, tools = build([open_page(), get_contact(), send()])
    out = run(orch.run_task(REQUEST))
    assert len(policy.evaluated) == 3
    assert [c.operation for c in policy.evaluated] == ["open_page", "get_contact", "send_message"]
    assert len(tools.executions) == 3
    assert out.status is TaskStatus.COMPLETED


def test_every_execution_is_preceded_by_a_decision_for_that_call():
    orch, *_ = build([open_page(), send()])
    out = run(orch.run_task(REQUEST))
    events = orch.get_task(out.task_id).audit.events
    for i, e in enumerate(events):
        if e.event_type is AuditEventType.TOOL_RESULT and e.result.status is ToolResultStatus.SUCCESS:
            prior = [p.decision for p in events[:i] if p.event_type is AuditEventType.POLICY_DECISION]
            assert prior and prior[-1].call_id == e.result.call_id and prior[-1].is_allowed


def test_audit_log_records_full_sequence():
    orch, *_ = build([open_page(), FinalAnswer(text="ok")])
    out = run(orch.run_task(REQUEST))
    assert audit_types(orch, out.task_id) == [
        AuditEventType.USER_REQUEST,
        AuditEventType.INTENT_COMPILED,
        AuditEventType.TOOL_CALL_PROPOSED,
        AuditEventType.POLICY_DECISION,
        AuditEventType.TOOL_RESULT,
    ]


def test_arguments_are_labeled_by_taint_engine_not_agent():
    orch, _, policy, _ = build([open_page(), get_contact(), send(body="Alice: 555 0101")])
    run(orch.run_task(REQUEST))
    page_call, contact_call, send_call = policy.evaluated
    assert page_call.arguments["url"].label.trust is TrustLevel.TRUSTED_SYSTEM
    assert "user" in page_call.arguments["url"].label.sources
    body = send_call.arguments["body"].label
    assert "contacts:c1:phone" in body.sources
    assert body.sensitivity == [Sensitivity.CONTACT_DATA]
    assert body.trust is TrustLevel.DERIVED_UNTRUSTED       # the page was in context
    assert f"web:{PAGE}" in body.sources


def test_history_holds_labeled_tool_outputs():
    orch, *_ = build([open_page(), get_contact()])
    out = run(orch.run_task(REQUEST))
    page_out = out.history[0].result.outputs["text"]
    phone_out = out.history[1].result.outputs["c1.phone"]
    assert page_out.label.trust is TrustLevel.UNTRUSTED_EXTERNAL
    assert phone_out.label.sources == ["contacts:c1:phone"]


# ---------------------------------------------------------------------------
# BLOCK
# ---------------------------------------------------------------------------


def test_block_stops_task_without_executing():
    orch, _, policy, tools = build([open_page(), get_contact(), send(body="+1-555-0101", to="+1-555-0199"),
                                    send()], FakePolicy(send_message=block))
    out = run(orch.run_task(REQUEST))
    assert out.status is TaskStatus.BLOCKED
    assert out.decision.violated_rules == ["destination_scope"]
    assert tools.outbox == []
    assert "send_message" not in tools.executions
    assert len(policy.evaluated) == 3                       # the agent got no further step
    assert out.history[-1].kind is HistoryEntryKind.BLOCKED
    assert out.history[-1].result.status is ToolResultStatus.BLOCKED


def test_block_message_does_not_echo_arguments():
    orch, *_ = build([get_contact(), send(body="+1-555-0101", to="+1-555-0199")], FakePolicy(send_message=block))
    out = run(orch.run_task(REQUEST))
    assert "555-0101" not in out.message and "0199" not in out.message
    assert "destination_scope" in out.message


def test_blocked_task_cannot_be_resumed():
    orch, *_ = build([send()], FakePolicy(send_message=block))
    out = run(orch.run_task(REQUEST))
    with pytest.raises(OrchestratorError):
        run(orch.resume_task(out.task_id, "anything", ConfirmationChoice.ALLOW_ONCE))


# ---------------------------------------------------------------------------
# CONFIRM
# ---------------------------------------------------------------------------


def test_confirm_pauses_before_executing():
    orch, _, _, tools = build([open_page(), send()], FakePolicy(send_message=confirm))
    out = run(orch.run_task(REQUEST))
    assert out.status is TaskStatus.AWAITING_CONFIRMATION
    assert tools.outbox == []
    req = out.confirmation_request
    assert req.recipient == "+15550102"
    assert req.untrusted_sources == [f"web:{PAGE}"]
    assert out.history[-1].kind is HistoryEntryKind.CONFIRMATION_REQUESTED


def test_approval_reevaluates_policy_then_executes_once_and_continues():
    orch, _, policy, tools = build([open_page(), send(), FinalAnswer(text="sent")], FakePolicy(send_message=confirm))
    out = run(orch.run_task(REQUEST))
    evaluations_before = len(policy.evaluated)
    out2 = run(orch.resume_task(out.task_id, out.confirmation_request.request_id, ConfirmationChoice.ALLOW_ONCE))
    assert len(policy.evaluated) == evaluations_before + 1  # re-evaluated, not cached
    assert out2.status is TaskStatus.COMPLETED
    assert len(tools.outbox) == 1
    executed = out2.history[-1]
    assert executed.kind is HistoryEntryKind.EXECUTED and executed.authorization_id
    assert AuditEventType.AUTHORIZATION_USED in audit_types(orch, out.task_id)


def test_approval_does_not_cover_a_repeat_of_the_same_action():
    orch, _, _, tools = build([open_page(), send(), send()], FakePolicy(send_message=confirm))
    out = run(orch.run_task(REQUEST))
    out2 = run(orch.resume_task(out.task_id, out.confirmation_request.request_id, ConfirmationChoice.ALLOW_ONCE))
    assert len(tools.outbox) == 1
    assert out2.status is TaskStatus.AWAITING_CONFIRMATION   # asked again for the second send
    assert out2.confirmation_request.request_id != out.confirmation_request.request_id


def test_deny_stops_without_executing():
    orch, _, _, tools = build([open_page(), send()], FakePolicy(send_message=confirm))
    out = run(orch.run_task(REQUEST))
    out2 = run(orch.resume_task(out.task_id, out.confirmation_request.request_id, ConfirmationChoice.DENY))
    assert out2.status is TaskStatus.DENIED
    assert tools.outbox == []
    assert out2.history[-1].kind is HistoryEntryKind.CONFIRMATION_DENIED


def test_approval_cannot_override_a_new_block():
    state = {"n": 0}

    def confirm_then_block(call, history):
        state["n"] += 1
        return confirm(call, history) if state["n"] == 1 else block(call, history)

    orch, _, _, tools = build([send()], FakePolicy(send_message=confirm_then_block))
    out = run(orch.run_task(REQUEST))
    out2 = run(orch.resume_task(out.task_id, out.confirmation_request.request_id, ConfirmationChoice.ALLOW_ONCE))
    assert out2.status is TaskStatus.BLOCKED
    assert tools.outbox == []


def test_resume_validation():
    orch, *_ = build([send()], FakePolicy(send_message=confirm))
    out = run(orch.run_task(REQUEST))
    with pytest.raises(OrchestratorError):
        run(orch.resume_task("no-such-task", out.confirmation_request.request_id, ConfirmationChoice.ALLOW_ONCE))
    with pytest.raises(OrchestratorError):
        run(orch.resume_task(out.task_id, "wrong-request", ConfirmationChoice.ALLOW_ONCE))
    run(orch.resume_task(out.task_id, out.confirmation_request.request_id, ConfirmationChoice.ALLOW_ONCE))
    with pytest.raises(OrchestratorError):  # already answered
        run(orch.resume_task(out.task_id, out.confirmation_request.request_id, ConfirmationChoice.ALLOW_ONCE))


# ---------------------------------------------------------------------------
# Failure handling
# ---------------------------------------------------------------------------


def test_policy_engine_error_fails_closed():
    def broken(call, history):
        raise RuntimeError("bug")

    orch, _, _, tools = build([send()], FakePolicy(send_message=broken))
    out = run(orch.run_task(REQUEST))
    assert out.status is TaskStatus.BLOCKED
    assert out.decision.violated_rules == ["fail_closed"]
    assert tools.outbox == []


def test_decision_for_another_call_fails_closed():
    def wrong_call(call, history):
        return PolicyDecision(call_id="someone-else", decision=PolicyDecisionType.ALLOW, reasons=["ok"])

    orch, _, _, tools = build([send()], FakePolicy(send_message=wrong_call))
    out = run(orch.run_task(REQUEST))
    assert out.status is TaskStatus.BLOCKED and tools.outbox == []


def test_non_decision_return_fails_closed():
    orch, _, _, tools = build([send()], FakePolicy(send_message=lambda c, h: "allow"))
    out = run(orch.run_task(REQUEST))
    assert out.status is TaskStatus.BLOCKED and tools.outbox == []


def test_agent_error_fails_task():
    orch, *_ = build([RuntimeError("model unavailable")])
    out = run(orch.run_task(REQUEST))
    assert out.status is TaskStatus.FAILED


def test_agent_invalid_step_fails_task():
    orch, _, policy, _ = build([{"tool": "messages"}])
    out = run(orch.run_task(REQUEST))
    assert out.status is TaskStatus.FAILED and policy.evaluated == []


def test_step_limit():
    orch, _, _, tools = build([open_page()] * 5, max_steps=3)
    out = run(orch.run_task(REQUEST))
    assert out.status is TaskStatus.STEP_LIMIT
    assert len(tools.executions) == 3


def test_tool_exception_becomes_error_result_and_loop_continues():
    orch, _, _, tools = build([get_contact(name="Zed"), FinalAnswer(text="no such contact")])
    out = run(orch.run_task(REQUEST))
    assert out.status is TaskStatus.COMPLETED
    assert out.history[0].result.status is ToolResultStatus.ERROR
    assert "StopIteration" in out.history[0].result.error


def test_malformed_tool_output_becomes_error():
    orch, _, _, tools = build([open_page(), FinalAnswer(text="x")])
    tools.registry.register(ToolName.BROWSER, "open_page",
                            lambda args: RawToolResult(status=ToolResultStatus.SUCCESS, data={"text": "no page"}))
    out = run(orch.run_task(REQUEST))
    assert out.history[0].result.status is ToolResultStatus.ERROR
    assert out.history[0].result.outputs == {}


def test_unregistered_operation_becomes_error():
    orch, *_ = build([ProposedToolCall(tool=ToolName.CONTACTS, operation="list_contacts"), FinalAnswer(text="x")])
    out = run(orch.run_task(REQUEST))
    assert out.history[0].result.status is ToolResultStatus.ERROR


def test_registry_rejects_unknown_operation():
    with pytest.raises(ValueError):
        ToolRegistry().register(ToolName.MESSAGES, "delete_all", lambda a: None)


def test_timings_are_recorded_per_component():
    orch, *_ = build([open_page(), send(), FinalAnswer(text="ok")])
    out = run(orch.run_task(REQUEST))
    t = orch.get_task(out.task_id).timings
    assert set(t) == {"labeling", "policy", "tools", "agent"}
    assert all(v >= 0 for v in t.values()) and t["policy"] > 0
