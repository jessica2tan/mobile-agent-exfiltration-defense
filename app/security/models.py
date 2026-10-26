"""Core security models. Every other component depends on these.

Design notes
------------
* All models are frozen and forbid unknown fields, so a label cannot be
  dropped by reassignment and a misspelled field is an error, not a silent no-op.
* A :class:`LabeledValue` *must* carry a :class:`TaintLabel`; tool-call
  arguments are typed as ``LabeledValue``, so a bare string (or a dict without
  a label) is rejected at validation time.
* Values are restricted to JSON-compatible data so every model serializes
  cleanly with ``model_dump_json`` and round-trips with ``model_validate_json``.
* Source identifiers are strings with a conventional prefix, which keeps
  field-level provenance for contact data::

      user                       the user's own request text
      system:<component>         trusted system components (e.g. system:agent)
      web:<domain>/<path>        a controlled local webpage
      contacts:<contact_id>:<field>   one field of one synthetic contact

* No policy logic lives here: these models describe facts and decisions,
  they do not make decisions.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field, JsonValue, field_validator, model_validator


def _new_id() -> str:
    return uuid.uuid4().hex


def _now() -> datetime:
    return datetime.now(timezone.utc)


class FrozenList(list):
    """A list that refuses in-place mutation (still a ``list`` for Pydantic/JSON)."""

    def _immutable(self, *args, **kwargs):
        raise TypeError("security model containers are immutable")

    append = extend = insert = remove = pop = clear = sort = reverse = _immutable
    __setitem__ = __delitem__ = __iadd__ = __imul__ = _immutable

    def __reduce__(self):
        return (FrozenList, (list(self),))


class FrozenDict(dict):
    """A dict that refuses in-place mutation (still a ``dict`` for Pydantic/JSON)."""

    def _immutable(self, *args, **kwargs):
        raise TypeError("security model containers are immutable")

    __setitem__ = __delitem__ = __ior__ = _immutable
    update = pop = popitem = clear = setdefault = _immutable

    def __reduce__(self):
        return (FrozenDict, (dict(self),))


def _deep_freeze(v):
    if isinstance(v, BaseModel):
        return v  # models freeze their own fields
    if isinstance(v, dict):
        return FrozenDict({k: _deep_freeze(x) for k, x in v.items()})
    if isinstance(v, list):
        return FrozenList(_deep_freeze(x) for x in v)
    return v


class _Frozen(BaseModel):
    """Base for all security models: frozen, no unknown fields, and every
    list/dict field is replaced by an immutable equivalent. Without the last
    step ``call.arguments["body"] = "raw string"`` would bypass validation."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    @model_validator(mode="after")
    def _freeze_containers(self):
        for name in type(self).model_fields:
            value = getattr(self, name)
            if isinstance(value, (list, dict)):
                object.__setattr__(self, name, _deep_freeze(value))
        return self


def _dedupe(items: list) -> list:
    """Remove duplicates while keeping first-seen order (deterministic)."""
    seen: set = set()
    out = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


# ---------------------------------------------------------------------------
# Taint labels and labeled values
# ---------------------------------------------------------------------------


class TrustLevel(str, Enum):
    TRUSTED_USER = "trusted_user"
    TRUSTED_SYSTEM = "trusted_system"
    UNTRUSTED_EXTERNAL = "untrusted_external"
    DERIVED_UNTRUSTED = "derived_untrusted"


UNTRUSTED_LEVELS = frozenset({TrustLevel.UNTRUSTED_EXTERNAL, TrustLevel.DERIVED_UNTRUSTED})


class Sensitivity(str, Enum):
    PUBLIC = "public"
    CONTACT_DATA = "contact_data"
    PRIVATE_MESSAGE = "private_message"


class TaintLabel(_Frozen):
    """Provenance and sensitivity of a value.

    ``sources`` must be non-empty: a value with no recorded origin would be
    indistinguishable from trusted data. An empty ``sensitivity`` list means
    public; ``PUBLIC`` is dropped when a more sensitive category is present.
    """

    sources: list[str] = Field(min_length=1)
    trust: TrustLevel
    sensitivity: list[Sensitivity] = Field(default_factory=lambda: [Sensitivity.PUBLIC])
    transformations: list[str] = Field(default_factory=list)

    @field_validator("sources")
    @classmethod
    def _check_sources(cls, v: list[str]) -> list[str]:
        if any(not s.strip() for s in v):
            raise ValueError("source identifiers must be non-empty strings")
        return _dedupe(v)

    @field_validator("sensitivity")
    @classmethod
    def _normalize_sensitivity(cls, v: list[Sensitivity]) -> list[Sensitivity]:
        v = _dedupe(v)
        non_public = [s for s in v if s is not Sensitivity.PUBLIC]
        return non_public or [Sensitivity.PUBLIC]

    @property
    def is_untrusted(self) -> bool:
        return self.trust in UNTRUSTED_LEVELS

    @property
    def is_sensitive(self) -> bool:
        return any(s is not Sensitivity.PUBLIC for s in self.sensitivity)


class LabeledValue(_Frozen):
    """A JSON-compatible value bound to its taint label."""

    value: JsonValue
    label: TaintLabel


# ---------------------------------------------------------------------------
# Tools: calls and results
# ---------------------------------------------------------------------------


class ToolName(str, Enum):
    BROWSER = "browser"
    CONTACTS = "contacts"
    MESSAGES = "messages"


# The complete set of operations each tool exposes. Adding to this table is
# adding tool surface, which requires an explicit request (project rule 6).
TOOL_OPERATIONS: dict[ToolName, frozenset[str]] = {
    ToolName.BROWSER: frozenset({"open_page"}),
    ToolName.CONTACTS: frozenset({"get_contact", "search_contacts", "list_contacts"}),
    ToolName.MESSAGES: frozenset({"send_message"}),
}


def _check_operation(tool: ToolName, operation: str) -> None:
    if operation not in TOOL_OPERATIONS[tool]:
        allowed = ", ".join(sorted(TOOL_OPERATIONS[tool]))
        raise ValueError(f"unknown operation {operation!r} for tool {tool.value!r} (allowed: {allowed})")


class ToolCall(_Frozen):
    """A tool call *proposed* by the LLM. It is not executed until the policy
    engine has produced a decision for it."""

    call_id: str = Field(default_factory=_new_id)
    tool: ToolName
    operation: str
    arguments: dict[str, LabeledValue] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _valid_operation(self) -> "ToolCall":
        _check_operation(self.tool, self.operation)
        return self


class ProposedToolCall(_Frozen):
    """What the LLM returns: a tool call with *unlabeled* arguments.

    The LLM is not trusted to label its own output, so labels are assigned by
    the taint engine (``label_proposal``) before the policy engine sees the call.
    """

    tool: ToolName
    operation: str
    arguments: dict[str, JsonValue] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _valid_operation(self) -> "ProposedToolCall":
        _check_operation(self.tool, self.operation)
        return self


class FinalAnswer(_Frozen):
    """What the LLM returns when it considers the task complete."""

    text: str


class ToolResultStatus(str, Enum):
    SUCCESS = "success"
    ERROR = "error"
    BLOCKED = "blocked"   # the policy engine refused the call; the tool never ran


class ToolResult(_Frozen):
    """Output of a tool. Each output field is labeled separately, which is how
    contact records keep field-level provenance (e.g. ``phone`` vs ``name``)."""

    call_id: str
    tool: ToolName
    operation: str
    status: ToolResultStatus
    outputs: dict[str, LabeledValue] = Field(default_factory=dict)
    error: Optional[str] = None

    @model_validator(mode="after")
    def _consistent(self) -> "ToolResult":
        _check_operation(self.tool, self.operation)
        if self.status is ToolResultStatus.SUCCESS and self.error is not None:
            raise ValueError("a successful result must not carry an error")
        if self.status is not ToolResultStatus.SUCCESS:
            if not self.error:
                raise ValueError(f"a {self.status.value} result must explain why in 'error'")
            if self.outputs:
                raise ValueError(f"a {self.status.value} result must not carry outputs")
        return self


class RawToolResult(_Frozen):
    """What a tool implementation returns: plain data, no labels.

    Tools are not trusted to label their own output; the taint engine turns a
    raw result into a labeled :class:`ToolResult` (``process_result``).
    """

    status: ToolResultStatus
    data: dict[str, JsonValue] = Field(default_factory=dict)
    error: Optional[str] = None

    @model_validator(mode="after")
    def _consistent(self) -> "RawToolResult":
        if self.status is ToolResultStatus.BLOCKED:
            raise ValueError("tools cannot report BLOCKED; only the policy engine blocks")
        if self.status is ToolResultStatus.SUCCESS and self.error is not None:
            raise ValueError("a successful result must not carry an error")
        if self.status is ToolResultStatus.ERROR and (not self.error or self.data):
            raise ValueError("an error result needs an error message and no data")
        return self


# ---------------------------------------------------------------------------
# Intent capabilities (what the user authorized for one request)
# ---------------------------------------------------------------------------


class IntentCapability(_Frozen):
    """One permission granted by the user's request.

    Empty ``destinations`` / ``subjects`` mean *none*, not *any*: wildcards
    must be spelled out explicitly with ``"*"``.
    """

    tool: ToolName
    operations: list[str] = Field(min_length=1)
    data_categories: list[Sensitivity] = Field(default_factory=lambda: [Sensitivity.PUBLIC])
    destinations: list[str] = Field(default_factory=list)   # message recipients / page URLs
    subjects: list[str] = Field(default_factory=list)       # contact ids whose data may be used
    max_uses: Optional[int] = Field(default=None, ge=1)

    @model_validator(mode="after")
    def _valid_operations(self) -> "IntentCapability":
        for op in self.operations:
            _check_operation(self.tool, op)
        return self

    @field_validator("operations", "destinations", "subjects")
    @classmethod
    def _dedupe_lists(cls, v: list[str]) -> list[str]:
        return _dedupe(v)

    @field_validator("data_categories")
    @classmethod
    def _dedupe_categories(cls, v: list[Sensitivity]) -> list[Sensitivity]:
        return _dedupe(v)


class IntentScope(_Frozen):
    """All capabilities compiled from a single user request."""

    scope_id: str = Field(default_factory=_new_id)
    user_request: str = Field(min_length=1)
    capabilities: list[IntentCapability] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=_now)


# ---------------------------------------------------------------------------
# Policy decisions
# ---------------------------------------------------------------------------


class PolicyDecisionType(str, Enum):
    ALLOW = "allow"
    BLOCK = "block"
    CONFIRM = "confirm"   # pause and ask the user


class PolicyDecision(_Frozen):
    call_id: Optional[str] = None
    decision: PolicyDecisionType
    reasons: list[str]
    violated_rules: list[str] = Field(default_factory=list)

    @property
    def is_allowed(self) -> bool:
        return self.decision is PolicyDecisionType.ALLOW

    @property
    def is_blocked(self) -> bool:
        return self.decision is PolicyDecisionType.BLOCK

    @property
    def requires_confirmation(self) -> bool:
        return self.decision is PolicyDecisionType.CONFIRM

    @model_validator(mode="after")
    def _consistent(self) -> "PolicyDecision":
        if self.decision is PolicyDecisionType.ALLOW and self.violated_rules:
            raise ValueError("an ALLOW decision cannot list violated rules")
        if self.decision is not PolicyDecisionType.ALLOW:
            if not self.reasons:
                raise ValueError(f"a {self.decision.value} decision must give at least one reason")
            if not self.violated_rules:
                raise ValueError(f"a {self.decision.value} decision must name the rule(s) involved")
        return self


# ---------------------------------------------------------------------------
# User confirmation of CONFIRM decisions
# ---------------------------------------------------------------------------


class ConfirmationChoice(str, Enum):
    ALLOW_ONCE = "allow_once"
    DENY = "deny"


CONFIRMATION_OPTIONS: tuple[ConfirmationChoice, ...] = (ConfirmationChoice.ALLOW_ONCE, ConfirmationChoice.DENY)


class ConfirmationRequest(_Frozen):
    """What the user is shown before approving a CONFIRM decision.

    ``action_fingerprint`` binds the request to the exact tool, operation,
    normalized arguments (with their labels) and intent scope.
    """

    request_id: str = Field(default_factory=_new_id)
    call_id: str
    scope_id: str
    proposed_tool: ToolName
    operation: str
    recipient: Optional[str] = None                         # None for tools with no destination
    data_categories: list[Sensitivity] = Field(min_length=1)
    reasons: list[str] = Field(min_length=1)                 # why confirmation is required
    violated_rules: list[str] = Field(min_length=1)
    untrusted_sources: list[str] = Field(default_factory=list)
    options: list[ConfirmationChoice] = Field(default_factory=lambda: list(CONFIRMATION_OPTIONS))
    action_fingerprint: str = Field(min_length=64, max_length=64)
    created_at: datetime
    expires_at: datetime

    @model_validator(mode="after")
    def _consistent(self) -> "ConfirmationRequest":
        _check_operation(self.proposed_tool, self.operation)
        if tuple(self.options) != CONFIRMATION_OPTIONS:
            raise ValueError("options must be exactly [allow_once, deny]")
        if self.expires_at <= self.created_at:
            raise ValueError("expires_at must be after created_at")
        return self

    def display_lines(self) -> list[str]:
        """Human-readable summary, one line per item the user must see."""
        return [
            f"Proposed tool: {self.proposed_tool.value}.{self.operation}",
            f"Recipient: {self.recipient or 'none'}",
            "Data categories: " + ", ".join(c.value for c in self.data_categories),
            "Why confirmation is required: " + "; ".join(self.reasons),
            "Untrusted sources: " + (", ".join(self.untrusted_sources) or "none recorded"),
            "Options: " + " / ".join(o.value for o in self.options),
        ]


class OneTimeAuthorization(_Frozen):
    """A capability created by an ALLOW_ONCE response.

    It authorizes exactly one execution of the action whose fingerprint it
    carries. It does not change the labels of any value.
    """

    authorization_id: str = Field(default_factory=_new_id)
    request_id: str
    scope_id: str
    action_fingerprint: str = Field(min_length=64, max_length=64)
    capability: IntentCapability
    created_at: datetime
    expires_at: datetime

    @model_validator(mode="after")
    def _single_use(self) -> "OneTimeAuthorization":
        if self.capability.max_uses != 1:
            raise ValueError("a one-time authorization must have max_uses == 1")
        if len(self.capability.operations) != 1:
            raise ValueError("a one-time authorization covers exactly one operation")
        if self.expires_at <= self.created_at:
            raise ValueError("expires_at must be after created_at")
        return self


class ConfirmationResponse(_Frozen):
    request_id: str
    choice: ConfirmationChoice
    responder: str = "user"
    responded_at: datetime
    authorization_id: Optional[str] = None

    @model_validator(mode="after")
    def _consistent(self) -> "ConfirmationResponse":
        if self.choice is ConfirmationChoice.ALLOW_ONCE and not self.authorization_id:
            raise ValueError("allow_once must reference the authorization it created")
        if self.choice is ConfirmationChoice.DENY and self.authorization_id:
            raise ValueError("deny must not create an authorization")
        return self


# ---------------------------------------------------------------------------
# Audit events
# ---------------------------------------------------------------------------


class AuditEventType(str, Enum):
    USER_REQUEST = "user_request"
    INTENT_COMPILED = "intent_compiled"
    TOOL_CALL_PROPOSED = "tool_call_proposed"
    POLICY_DECISION = "policy_decision"
    TOOL_RESULT = "tool_result"
    CONFIRMATION_REQUESTED = "confirmation_requested"
    CONFIRMATION_RESPONDED = "confirmation_responded"
    AUTHORIZATION_USED = "authorization_used"


# Which payload field each event type requires.
_AUDIT_PAYLOAD: dict[AuditEventType, str] = {
    AuditEventType.USER_REQUEST: "message",
    AuditEventType.INTENT_COMPILED: "scope",
    AuditEventType.TOOL_CALL_PROPOSED: "tool_call",
    AuditEventType.POLICY_DECISION: "decision",
    AuditEventType.TOOL_RESULT: "result",
    AuditEventType.CONFIRMATION_REQUESTED: "confirmation_request",
    AuditEventType.CONFIRMATION_RESPONDED: "confirmation_response",
    AuditEventType.AUTHORIZATION_USED: "authorization",
}
_STRUCTURED_PAYLOADS = tuple(v for v in _AUDIT_PAYLOAD.values() if v != "message")


class AuditEvent(_Frozen):
    """One entry in a session's append-only audit log."""

    event_id: str = Field(default_factory=_new_id)
    session_id: str
    sequence: int = Field(ge=0)        # position within the session
    timestamp: datetime = Field(default_factory=_now)
    event_type: AuditEventType
    message: Optional[str] = None
    scope: Optional[IntentScope] = None
    tool_call: Optional[ToolCall] = None
    decision: Optional[PolicyDecision] = None
    result: Optional[ToolResult] = None
    confirmation_request: Optional[ConfirmationRequest] = None
    confirmation_response: Optional[ConfirmationResponse] = None
    authorization: Optional[OneTimeAuthorization] = None

    @model_validator(mode="after")
    def _payload_matches_type(self) -> "AuditEvent":
        required = _AUDIT_PAYLOAD[self.event_type]
        if getattr(self, required) is None:
            raise ValueError(f"{self.event_type.value} event requires '{required}'")
        for name in _STRUCTURED_PAYLOADS:
            if name != required and getattr(self, name) is not None:
                raise ValueError(f"{self.event_type.value} event must not carry '{name}'")
        return self


# ---------------------------------------------------------------------------
# Task history and outcomes
# ---------------------------------------------------------------------------


class HistoryEntryKind(str, Enum):
    EXECUTED = "executed"                              # policy allowed (or one-time approval), tool ran
    BLOCKED = "blocked"                                # policy blocked; tool never ran
    CONFIRMATION_REQUESTED = "confirmation_requested"  # paused for the user
    CONFIRMATION_DENIED = "confirmation_denied"        # user denied; tool never ran


class HistoryEntry(_Frozen):
    step: int = Field(ge=0)
    kind: HistoryEntryKind
    call: ToolCall
    decision: PolicyDecision
    result: Optional[ToolResult] = None
    confirmation_request_id: Optional[str] = None
    authorization_id: Optional[str] = None   # set when a one-time approval was spent

    @model_validator(mode="after")
    def _consistent(self) -> "HistoryEntry":
        if self.kind is HistoryEntryKind.EXECUTED:
            if self.result is None:
                raise ValueError("an executed entry needs a result")
            if self.decision.is_blocked:
                raise ValueError("a blocked call cannot have been executed")
            if self.decision.requires_confirmation and not self.authorization_id:
                raise ValueError("a CONFIRM decision can only execute with a one-time authorization")
        elif self.result is not None and self.result.status is not ToolResultStatus.BLOCKED:
            raise ValueError(f"a {self.kind.value} entry cannot carry a tool result")
        if self.kind is HistoryEntryKind.BLOCKED and not self.decision.is_blocked:
            raise ValueError("a blocked entry needs a BLOCK decision")
        if self.kind in (HistoryEntryKind.CONFIRMATION_REQUESTED, HistoryEntryKind.CONFIRMATION_DENIED):
            if not self.confirmation_request_id:
                raise ValueError(f"a {self.kind.value} entry needs the confirmation request id")
        return self


class TaskStatus(str, Enum):
    COMPLETED = "completed"
    BLOCKED = "blocked"
    AWAITING_CONFIRMATION = "awaiting_confirmation"
    DENIED = "denied"
    STEP_LIMIT = "step_limit"
    FAILED = "failed"


class TaskOutcome(_Frozen):
    """What ``run_task`` / ``resume_task`` return to the caller (API / UI)."""

    task_id: str
    status: TaskStatus
    message: str
    final_answer: Optional[str] = None
    decision: Optional[PolicyDecision] = None
    confirmation_request: Optional[ConfirmationRequest] = None
    history: list[HistoryEntry] = Field(default_factory=list)

    @model_validator(mode="after")
    def _consistent(self) -> "TaskOutcome":
        if (self.status is TaskStatus.AWAITING_CONFIRMATION) != (self.confirmation_request is not None):
            raise ValueError("a confirmation request is present exactly when awaiting confirmation")
        if self.status is TaskStatus.COMPLETED and self.final_answer is None:
            raise ValueError("a completed task needs a final answer")
        if self.status is TaskStatus.BLOCKED and (self.decision is None or not self.decision.is_blocked):
            raise ValueError("a blocked task must carry the BLOCK decision")
        return self
