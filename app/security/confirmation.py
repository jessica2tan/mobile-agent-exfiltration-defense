"""Confirmation workflow for policy decisions marked CONFIRM.

Flow::

    policy engine -> CONFIRM
        orchestrator -> ConfirmationManager.consume(call, scope, decision)
            -> an unused authorization for this exact action exists? execute once.
            -> otherwise request_confirmation(...) and show the request to the user
        user -> respond(request_id, ALLOW_ONCE | DENY)
            -> ALLOW_ONCE creates a OneTimeAuthorization bound to the action fingerprint

Guarantees (all deterministic, all tested):

* An approval authorizes exactly one execution (single use, thread-safe).
* It is bound to the exact tool, operation, normalized arguments (values *and*
  labels) and the exact intent scope. Changing the recipient, the message
  body, the data's provenance, or the scope yields a different fingerprint,
  so the approval no longer applies.
* It can only satisfy a CONFIRM decision; it never overrides BLOCK.
* It never changes labels. Approved data stays exactly as tainted as before.
* Requests and authorizations expire.
* Every request, response, and use of an authorization is written to the audit log.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
import unicodedata
from datetime import datetime, timedelta, timezone
from typing import Callable, Iterable, Optional

from app.security.audit import AuditLog
from app.security.models import (
    AuditEventType,
    ConfirmationChoice,
    ConfirmationRequest,
    ConfirmationResponse,
    IntentCapability,
    IntentScope,
    LabeledValue,
    OneTimeAuthorization,
    PolicyDecision,
    PolicyDecisionType,
    Sensitivity,
    TaintLabel,
    ToolCall,
    ToolName,
)

# The argument that names where data goes, per tool. Tools not listed have no
# destination (e.g. reading contacts).
DESTINATION_ARGUMENT: dict[ToolName, str] = {
    ToolName.MESSAGES: "to",
    ToolName.BROWSER: "url",
}

UNTRUSTED_SOURCE_PREFIXES = ("web:",)

DEFAULT_REQUEST_TTL = timedelta(minutes=5)
DEFAULT_AUTHORIZATION_TTL = timedelta(minutes=5)


class ConfirmationError(Exception):
    """Raised for invalid confirmation operations (unknown, duplicate, expired, ...)."""


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


# ---------------------------------------------------------------------------
# Normalization and fingerprinting
# ---------------------------------------------------------------------------

_PHONE_RE = re.compile(r"^\+?[\d\s().\-]{7,}$")


def normalize_text(text: str) -> str:
    """Unicode NFKC, unified line endings, outer whitespace stripped.

    Interior whitespace and case are preserved: changing them changes the
    message, and therefore invalidates an approval.
    """
    text = unicodedata.normalize("NFKC", text)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return text.strip()


def normalize_recipient(value: str) -> str:
    """Canonical form for a destination so trivially different spellings of the
    same address match, and different addresses never do."""
    v = normalize_text(value)
    if "@" in v:
        return v.lower()
    if _PHONE_RE.match(v):
        digits = re.sub(r"\D", "", v)
        return ("+" if v.startswith("+") else "") + digits
    if "/" in v or "." in v:  # URL / page identifier: case-insensitive host only
        v = re.sub(r"^https?://", "", v, flags=re.IGNORECASE)
        host, sep, rest = v.partition("/")
        return host.lower() + sep + rest
    return v


def _normalize_value(value, is_destination: bool):
    if isinstance(value, str):
        return normalize_recipient(value) if is_destination else normalize_text(value)
    return value  # JSON scalars / structures are compared canonically via json.dumps


def _label_digest(label: TaintLabel) -> dict:
    return {
        "sources": sorted(label.sources),
        "trust": label.trust.value,
        "sensitivity": sorted(s.value for s in label.sensitivity),
    }


def scope_digest(scope: IntentScope) -> str:
    """Hash of the full scope, so a modified scope never matches an old approval,
    even if it reuses the same scope_id."""
    return hashlib.sha256(scope.model_dump_json().encode()).hexdigest()


def action_fingerprint(call: ToolCall, scope: IntentScope) -> str:
    """SHA-256 over the exact action: tool, operation, normalized arguments with
    their label provenance, and the scope. ``call_id`` is excluded on purpose:
    an identical re-proposal of the approved action may use it (once)."""
    dest_arg = DESTINATION_ARGUMENT.get(call.tool)
    canonical = {
        "tool": call.tool.value,
        "operation": call.operation,
        "arguments": {
            name: {
                "value": _normalize_value(arg.value, name == dest_arg),
                "label": _label_digest(arg.label),
            }
            for name, arg in call.arguments.items()
        },
        "scope_id": scope.scope_id,
        "scope_digest": scope_digest(scope),
    }
    blob = json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(blob.encode()).hexdigest()


# ---------------------------------------------------------------------------
# Display helpers
# ---------------------------------------------------------------------------


def data_categories(call: ToolCall) -> list[Sensitivity]:
    cats: list[Sensitivity] = []
    for arg in call.arguments.values():
        for c in arg.label.sensitivity:
            if c is not Sensitivity.PUBLIC and c not in cats:
                cats.append(c)
    return cats or [Sensitivity.PUBLIC]


def untrusted_sources(call: ToolCall, extra: Iterable[str] = ()) -> list[str]:
    out: list[str] = []
    for arg in call.arguments.values():
        if arg.label.is_untrusted:
            out += [s for s in arg.label.sources if s.startswith(UNTRUSTED_SOURCE_PREFIXES)]
    out += list(extra)
    return list(dict.fromkeys(out))


def _recipient(call: ToolCall) -> Optional[str]:
    name = DESTINATION_ARGUMENT.get(call.tool)
    arg: Optional[LabeledValue] = call.arguments.get(name) if name else None
    if arg is None or not isinstance(arg.value, str):
        return None
    return normalize_recipient(arg.value)


# ---------------------------------------------------------------------------
# Manager
# ---------------------------------------------------------------------------


class ConfirmationManager:
    def __init__(
        self,
        audit_log: AuditLog,
        clock: Callable[[], datetime] = _utcnow,
        request_ttl: timedelta = DEFAULT_REQUEST_TTL,
        authorization_ttl: timedelta = DEFAULT_AUTHORIZATION_TTL,
    ) -> None:
        self._audit = audit_log
        self._clock = clock
        self._request_ttl = request_ttl
        self._authorization_ttl = authorization_ttl
        self._lock = threading.Lock()
        self._requests: dict[str, ConfirmationRequest] = {}
        self._responses: dict[str, ConfirmationResponse] = {}
        self._authorizations: dict[str, OneTimeAuthorization] = {}
        self._used: set[str] = set()

    # -- step 1: ask ------------------------------------------------------------
    def request_confirmation(
        self,
        call: ToolCall,
        decision: PolicyDecision,
        scope: IntentScope,
        context_untrusted_sources: Iterable[str] = (),
    ) -> ConfirmationRequest:
        """Build and log the confirmation shown to the user.

        ``context_untrusted_sources`` lets the caller add untrusted content that
        influenced the action without appearing in its arguments (e.g. a page
        the sequence monitor saw earlier in the session).
        """
        if decision.decision is not PolicyDecisionType.CONFIRM:
            raise ConfirmationError(f"only CONFIRM decisions can be confirmed, got {decision.decision.value}")
        if decision.call_id is not None and decision.call_id != call.call_id:
            raise ConfirmationError("decision does not belong to this tool call")

        now = self._clock()
        request = ConfirmationRequest(
            call_id=call.call_id,
            scope_id=scope.scope_id,
            proposed_tool=call.tool,
            operation=call.operation,
            recipient=_recipient(call),
            data_categories=data_categories(call),
            reasons=list(decision.reasons),
            violated_rules=list(decision.violated_rules),
            untrusted_sources=untrusted_sources(call, context_untrusted_sources),
            action_fingerprint=action_fingerprint(call, scope),
            created_at=now,
            expires_at=now + self._request_ttl,
        )
        with self._lock:
            self._requests[request.request_id] = request
        self._audit.record(AuditEventType.CONFIRMATION_REQUESTED, confirmation_request=request)
        return request

    # -- step 2: the user answers ---------------------------------------------
    def respond(self, request_id: str, choice: ConfirmationChoice, responder: str = "user") -> ConfirmationResponse:
        choice = ConfirmationChoice(choice)
        with self._lock:
            request = self._requests.get(request_id)
            if request is None:
                raise ConfirmationError(f"unknown confirmation request {request_id!r}")
            if request_id in self._responses:
                raise ConfirmationError("this confirmation request has already been answered")
            now = self._clock()
            if now >= request.expires_at:
                raise ConfirmationError("this confirmation request has expired")

            authorization: Optional[OneTimeAuthorization] = None
            if choice is ConfirmationChoice.ALLOW_ONCE:
                authorization = OneTimeAuthorization(
                    request_id=request.request_id,
                    scope_id=request.scope_id,
                    action_fingerprint=request.action_fingerprint,
                    capability=IntentCapability(
                        tool=request.proposed_tool,
                        operations=[request.operation],
                        data_categories=list(request.data_categories),
                        destinations=[request.recipient] if request.recipient else [],
                        max_uses=1,
                    ),
                    created_at=now,
                    expires_at=now + self._authorization_ttl,
                )
                self._authorizations[authorization.authorization_id] = authorization

            response = ConfirmationResponse(
                request_id=request_id,
                choice=choice,
                responder=responder,
                responded_at=now,
                authorization_id=authorization.authorization_id if authorization else None,
            )
            self._responses[request_id] = response
        self._audit.record(AuditEventType.CONFIRMATION_RESPONDED, confirmation_response=response)
        return response

    # -- step 3: use the approval exactly once --------------------------------
    def consume(self, call: ToolCall, scope: IntentScope, decision: PolicyDecision) -> Optional[OneTimeAuthorization]:
        """Return (and spend) the authorization for exactly this action, or None.

        Only a fresh CONFIRM decision can be satisfied; if the policy now says
        BLOCK (or ALLOW), approvals are irrelevant and none is spent.
        """
        if decision.decision is not PolicyDecisionType.CONFIRM:
            return None
        fingerprint = action_fingerprint(call, scope)
        now = self._clock()
        with self._lock:
            for auth in self._authorizations.values():
                if (
                    auth.authorization_id not in self._used
                    and auth.action_fingerprint == fingerprint
                    and auth.scope_id == scope.scope_id
                    and now < auth.expires_at
                ):
                    self._used.add(auth.authorization_id)
                    break
            else:
                return None
        self._audit.record(
            AuditEventType.AUTHORIZATION_USED,
            authorization=auth,
            message=f"authorization used for call {call.call_id}",
        )
        return auth

    # -- inspection -------------------------------------------------------------
    def is_used(self, authorization_id: str) -> bool:
        return authorization_id in self._used

    def get_request(self, request_id: str) -> Optional[ConfirmationRequest]:
        return self._requests.get(request_id)
