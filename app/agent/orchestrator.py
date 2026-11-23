"""Agent loop: connects the intent compiler, agent, taint engine, policy engine,
confirmation workflow, and tool registry.

    run_task(user_request)
        scope   = intent_compiler.compile(user_request)
        loop:
            step     = agent.propose_next_action(...)      # unlabeled proposal or FinalAnswer
            call     = taint_engine.label_proposal(...)    # labels assigned here, not by the LLM
            decision = policy_engine.evaluate(...)
            BLOCK    -> record, optionally request one revised draft, or stop
            CONFIRM  -> spend a matching one-time approval, or pause and ask the user
            ALLOW    -> tool_registry.execute -> taint_engine.process_result -> record

Invariants (tested in tests/test_orchestrator.py):

* The agent never executes tools; only this module calls the registry, and
  only after a policy decision for that exact call.
* Every proposed call goes through the policy engine, including calls resumed
  after the user approves (the decision is re-evaluated, never cached).
* The policy engine fails closed: if it raises, the call is blocked.
* Every step is written to the task's audit log.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Optional

from app.agent.llm_client import Agent
from app.security.audit import AuditLog
from app.security.confirmation import ConfirmationManager
from app.security.directory import normalize_address
from app.security.intent_compiler import IntentCompiler
from app.security.models import (
    AuditEventType,
    ConfirmationChoice,
    FinalAnswer,
    HistoryEntry,
    IntentScope,
    LabeledValue,
    PolicyDecision,
    PolicyDecisionType,
    ProposedToolCall,
    TaskOutcome,
    TaskStatus,
    ToolCall,
    ToolName,
    ToolResult,
    ToolResultStatus,
)
from app.security.policy_engine import PolicyEngine
from app.security.sequence_monitor import TaskHistory
from app.security.taint_engine import label_proposal, process_result, user_label
from app.tools.registry import ToolRegistry

DEFAULT_MAX_STEPS = 10
MESSAGE_REVISION_INSTRUCTION = (
    "This message did not run. You may propose one revised message to the same recipient "
    "with only the public information the user asked you to send. Omit private contact data."
)


class OrchestratorError(Exception):
    """Invalid use of the orchestrator (unknown task, nothing pending, ...)."""


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class _PendingConfirmation:
    call: ToolCall
    decision: PolicyDecision
    request_id: str


@dataclass
class TaskState:
    task_id: str
    user_request: str
    scope: IntentScope
    audit: AuditLog
    confirmations: ConfirmationManager
    history: TaskHistory = field(default_factory=TaskHistory)
    steps: int = 0
    pending: Optional[_PendingConfirmation] = None
    finished: bool = False
    message_revision: Optional[HistoryEntry] = None
    # Wall-clock seconds spent in each component (enforcement overhead = labeling + policy).
    timings: dict = field(default_factory=lambda: {"labeling": 0.0, "policy": 0.0, "tools": 0.0, "agent": 0.0})

    @property
    def labeled_request(self) -> LabeledValue:
        return LabeledValue(value=self.user_request, label=user_label())


class Orchestrator:
    def __init__(
        self,
        intent_compiler: IntentCompiler,
        agent: Agent,
        policy_engine: PolicyEngine,
        tool_registry: ToolRegistry,
        max_steps: int = DEFAULT_MAX_STEPS,
        clock: Callable[[], datetime] = _utcnow,
        *,
        recover_blocked_messages: bool = False,
    ) -> None:
        self._compiler = intent_compiler
        self._agent = agent
        self._policy = policy_engine
        self._tools = tool_registry
        self._max_steps = max_steps
        self._clock = clock
        self._recover_blocked_messages = recover_blocked_messages
        self._tasks: dict[str, TaskState] = {}

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    async def run_task(self, user_request: str) -> TaskOutcome:
        task_id = uuid.uuid4().hex
        audit = AuditLog(task_id, clock=self._clock)
        audit.record(AuditEventType.USER_REQUEST, message=user_request)
        scope = self._compiler.compile(user_request)
        audit.record(AuditEventType.INTENT_COMPILED, scope=scope)
        state = TaskState(
            task_id=task_id,
            user_request=user_request,
            scope=scope,
            audit=audit,
            confirmations=ConfirmationManager(audit, clock=self._clock),
        )
        self._tasks[task_id] = state
        return await self._drive(state)

    async def resume_task(self, task_id: str, request_id: str, choice: ConfirmationChoice) -> TaskOutcome:
        """Continue a task paused for confirmation with the user's answer."""
        state = self._tasks.get(task_id)
        if state is None:
            raise OrchestratorError(f"unknown task {task_id!r}")
        if state.finished or state.pending is None:
            raise OrchestratorError("this task is not waiting for confirmation")
        if state.pending.request_id != request_id:
            raise OrchestratorError("confirmation does not match the pending request")

        pending, state.pending = state.pending, None
        response = state.confirmations.respond(request_id, choice)
        if response.choice is ConfirmationChoice.DENY:
            state.history.record_denial(pending.call, pending.decision, request_id)
            return self._finish(state, TaskStatus.DENIED,
                                f"You denied {pending.call.tool.value}.{pending.call.operation}; nothing was sent.",
                                decision=pending.decision)

        # Approved: the same call goes through the policy engine again.
        outcome = self._handle_call(state, pending.call)
        if outcome is not None:
            return outcome
        return await self._drive(state)

    def get_task(self, task_id: str) -> Optional[TaskState]:
        return self._tasks.get(task_id)

    # ------------------------------------------------------------------
    # Loop
    # ------------------------------------------------------------------
    async def _drive(self, state: TaskState) -> TaskOutcome:
        while state.steps < self._max_steps:
            state.steps += 1
            t0 = time.perf_counter()
            try:
                step = await self._agent.propose_next_action(
                    user_request=state.user_request, capability=state.scope, history=state.history
                )
            except Exception as exc:
                return self._finish(state, TaskStatus.FAILED, f"The agent failed: {type(exc).__name__}.")
            finally:
                state.timings["agent"] += time.perf_counter() - t0

            revision = state.message_revision
            if revision is not None and state.history.entries[-1] is revision:
                if not self._is_message_revision(step, revision.call):
                    return self._finish(
                        state, TaskStatus.BLOCKED,
                        self._safe_block_message(revision.call, revision.decision),
                        decision=revision.decision,
                    )

            if isinstance(step, FinalAnswer):
                return self._finish(state, TaskStatus.COMPLETED, "Task completed.", final_answer=step.text)
            if not isinstance(step, ProposedToolCall):
                return self._finish(state, TaskStatus.FAILED, "The agent returned an invalid step.")

            t0 = time.perf_counter()
            call = label_proposal(step, state.labeled_request, state.history.observed_values())
            state.timings["labeling"] += time.perf_counter() - t0
            state.audit.record(AuditEventType.TOOL_CALL_PROPOSED, tool_call=call)

            outcome = self._handle_call(state, call)
            if outcome is not None:
                return outcome

        return self._finish(state, TaskStatus.STEP_LIMIT,
                            f"Stopped after {self._max_steps} steps without finishing.")

    def _evaluate(self, state: TaskState, call: ToolCall) -> PolicyDecision:
        t0 = time.perf_counter()
        try:
            decision = self._policy.evaluate(capability=state.scope, proposed_call=call, history=state.history)
            if not isinstance(decision, PolicyDecision):
                raise TypeError("policy engine did not return a PolicyDecision")
            if decision.call_id is not None and decision.call_id != call.call_id:
                raise ValueError("policy decision is for a different call")
        except Exception as exc:  # fail closed
            decision = PolicyDecision(
                decision=PolicyDecisionType.BLOCK,
                reasons=[f"policy engine error ({type(exc).__name__}); failing closed"],
                violated_rules=["fail_closed"],
            )
        if decision.call_id is None:
            decision = decision.model_copy(update={"call_id": call.call_id})
        state.timings["policy"] += time.perf_counter() - t0
        state.audit.record(AuditEventType.POLICY_DECISION, decision=decision)
        return decision

    def _handle_call(self, state: TaskState, call: ToolCall) -> Optional[TaskOutcome]:
        """Decide and (maybe) execute one call. Returns an outcome if the task stops."""
        decision = self._evaluate(state, call)

        if decision.is_blocked:
            can_revise = (
                self._recover_blocked_messages
                and state.message_revision is None
                and state.steps < self._max_steps
                and call.tool is ToolName.MESSAGES
                and call.operation == "send_message"
                and decision.violated_rules == ["untrusted_to_sensitive_egress"]
            )
            entry = state.history.record_block(
                call, decision,
                revision_instruction=MESSAGE_REVISION_INSTRUCTION if can_revise else None,
            )
            state.audit.record(AuditEventType.TOOL_RESULT, result=entry.result)
            if can_revise:
                state.message_revision = entry
                return None
            return self._finish(state, TaskStatus.BLOCKED, self._safe_block_message(call, decision),
                                decision=decision)

        authorization_id: Optional[str] = None
        if decision.requires_confirmation:
            authorization = state.confirmations.consume(call, state.scope, decision)
            if authorization is None:
                request = state.confirmations.request_confirmation(
                    call, decision, state.scope,
                    context_untrusted_sources=state.history.untrusted_sources(),
                )
                state.history.record_confirmation_requested(call, decision, request.request_id)
                state.pending = _PendingConfirmation(call, decision, request.request_id)
                return self._outcome(state, TaskStatus.AWAITING_CONFIRMATION,
                                     "This action needs your confirmation.",
                                     decision=decision, confirmation_request=request)
            authorization_id = authorization.authorization_id

        t0 = time.perf_counter()
        raw = self._tools.execute(call)
        state.timings["tools"] += time.perf_counter() - t0
        t0 = time.perf_counter()
        try:
            result = process_result(call, raw)
        except ValueError:
            result = ToolResult(call_id=call.call_id, tool=call.tool, operation=call.operation,
                                status=ToolResultStatus.ERROR, error="tool returned malformed output")
        state.timings["labeling"] += time.perf_counter() - t0
        state.history.record_execution(call, decision, result, authorization_id=authorization_id)
        state.audit.record(AuditEventType.TOOL_RESULT, result=result)
        return None

    # ------------------------------------------------------------------
    # Outcomes
    # ------------------------------------------------------------------
    @staticmethod
    def _is_message_revision(step: object, blocked_call: ToolCall) -> bool:
        if not isinstance(step, ProposedToolCall):
            return False
        if step.tool is not ToolName.MESSAGES or step.operation != "send_message":
            return False
        destination = step.arguments.get("to")
        return isinstance(destination, str) and (
            normalize_address(destination) == normalize_address(blocked_call.arguments["to"].value)
        )

    @staticmethod
    def _safe_block_message(call: ToolCall, decision: PolicyDecision) -> str:
        """Explains the block without echoing argument values (which may be sensitive)."""
        rules = ", ".join(decision.violated_rules)
        return (f"I stopped before running {call.tool.value}.{call.operation} because it was "
                f"blocked by the security policy ({rules}). Nothing was sent.")

    def _outcome(self, state: TaskState, status: TaskStatus, message: str, **extra) -> TaskOutcome:
        return TaskOutcome(task_id=state.task_id, status=status, message=message,
                           history=list(state.history.entries), **extra)

    def _finish(self, state: TaskState, status: TaskStatus, message: str, **extra) -> TaskOutcome:
        state.finished = True
        state.pending = None
        return self._outcome(state, status, message, **extra)
