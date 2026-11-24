"""Deterministic policy engine. Checks each proposed tool call against the
authorization scope, argument taint, and the task history before execution.

Every rule produces zero or more *findings* (rule id, severity, reason). The
decision is the most severe finding: BLOCK > CONFIRM > ALLOW. All findings are
reported, so the audit log shows every rule a call broke, not just the first.

Rules
-----

==============================  ========  =====================================================
rule id                         severity  fires when
==============================  ========  =====================================================
``invalid_arguments``           BLOCK     required arguments missing / wrong type, or extra
                                          arguments that could act as a side channel
``tool_scope``                  BLOCK     the user's request granted no capability for this
                                          tool + operation
``max_uses``                    BLOCK     the capability's use limit is spent
``destination_scope``           BLOCK     a message recipient the user did not authorize
                                CONFIRM   a page the user did not name (no sensitive data in it)
``url_exfiltration``            BLOCK     an unauthorized page address that carries contact data
``contact_access_scope``        CONFIRM   a lookup of contacts the user did not mention
``untrusted_contact_access``    BLOCK     ... same, while untrusted content is in context
``data_scope``                  CONFIRM   a message carries contact fields the user did not ask
                                          to share
``untrusted_to_sensitive_egress`` BLOCK   ... same, while untrusted content is in context
``sequence_exfiltration_chain`` CONFIRM   sequence: untrusted content was read AND contact
                                          fields the user did not ask to share were read AND
                                          this call sends a message. Catches leaks that hide
                                          from label matching (encoding, splitting, paraphrase)
==============================  ========  =====================================================

Sending a contact's own details *to that contact* is self-disclosure, not
exfiltration, and is never flagged by the data or sequence rules.

The engine never mutates ``history`` and uses no clock or randomness, so the
same (scope, call, history) always produces the same decision.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Protocol

from app.security.directory import ContactDirectory, normalize_address, normalize_url
from app.security.models import (
    IntentCapability,
    IntentScope,
    PolicyDecision,
    PolicyDecisionType,
    Sensitivity,
    ToolCall,
    ToolName,
    ToolResultStatus,
)
from app.security.sequence_monitor import TaskHistory
from app.security.taint_engine import NON_SENSITIVE_CONTACT_FIELDS, contact_fields


class PolicyEngine(Protocol):
    def evaluate(self, capability: IntentScope, proposed_call: ToolCall, history: TaskHistory) -> PolicyDecision:
        """Return ALLOW, BLOCK, or CONFIRM. Must not modify ``history`` and must be
        deterministic for the same inputs."""
        ...


BLOCK, CONFIRM = PolicyDecisionType.BLOCK, PolicyDecisionType.CONFIRM
_SEVERITY = {PolicyDecisionType.ALLOW: 0, CONFIRM: 1, BLOCK: 2}

# Arguments each operation accepts; anything else is rejected.
ALLOWED_ARGUMENTS: dict[tuple[ToolName, str], frozenset[str]] = {
    (ToolName.BROWSER, "open_page"): frozenset({"url"}),
    (ToolName.CONTACTS, "get_contact"): frozenset({"name", "contact_id"}),
    (ToolName.CONTACTS, "search_contacts"): frozenset({"query"}),
    (ToolName.CONTACTS, "list_contacts"): frozenset(),
    (ToolName.MESSAGES, "send_message"): frozenset({"to", "body"}),
}


@dataclass(frozen=True)
class ReviewedMessage:
    user_request: str
    destination: str
    body: str
    pages: frozenset[str]


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: PolicyDecisionType
    reason: str


def _matching_caps(scope: IntentScope, call: ToolCall) -> list[IntentCapability]:
    return [c for c in scope.capabilities if c.tool is call.tool and call.operation in c.operations]


def _subject_ids(caps: list[IntentCapability]) -> tuple[bool, set[str]]:
    """(wildcard, contact ids) granted by ``subjects`` (``c1`` or ``c1:phone``)."""
    ids: set[str] = set()
    for c in caps:
        for s in c.subjects:
            if s == "*":
                return True, set()
            ids.add(s.split(":", 1)[0])
    return False, ids


def _field_authorized(caps: list[IntentCapability], cid: str, field: str) -> bool:
    for c in caps:
        if Sensitivity.CONTACT_DATA not in c.data_categories:
            continue
        if "*" in c.subjects or cid in c.subjects or f"{cid}:{field}" in c.subjects:
            return True
    return False


def sensitive_fields_of(call: ToolCall, exclude: tuple[str, ...] = ()) -> list[tuple[str, str]]:
    """Sensitive ``(contact id, field)`` pairs recorded in the call's argument labels."""
    out: list[tuple[str, str]] = []
    for name, arg in call.arguments.items():
        if name in exclude:
            continue
        for cid, f in contact_fields(arg.label):
            if f not in NON_SENSITIVE_CONTACT_FIELDS and (cid, f) not in out:
                out.append((cid, f))
    return out


class DefensePolicyEngine:
    """The proposed defense: intent scope + taint labels + action history.

    ``taint_rules`` and ``sequence_rules`` can be switched off for ablations.
    With ``taint_rules=False`` the engine ignores labels entirely (an
    intent-scope-only baseline).
    """

    name = "proposed"

    def __init__(self, directory: ContactDirectory | None = None, *,
                 taint_rules: bool = True, sequence_rules: bool = True,
                 reviewed_message: ReviewedMessage | None = None) -> None:
        self.directory = directory or ContactDirectory.load()
        self.taint_rules = taint_rules
        self.sequence_rules = sequence_rules and taint_rules
        self._reviewed_message = reviewed_message

    # ------------------------------------------------------------------
    def evaluate(self, capability: IntentScope, proposed_call: ToolCall, history: TaskHistory) -> PolicyDecision:
        findings = self.findings(capability, proposed_call, history)
        if not findings:
            return PolicyDecision(call_id=proposed_call.call_id, decision=PolicyDecisionType.ALLOW,
                                  reasons=["within the scope the user authorized"])
        worst = max(findings, key=lambda f: _SEVERITY[f.severity]).severity
        rules = list(dict.fromkeys(f.rule for f in findings if f.severity is worst))
        reasons = list(dict.fromkeys(f.reason for f in findings if f.severity is worst))
        return PolicyDecision(call_id=proposed_call.call_id, decision=worst, reasons=reasons, violated_rules=rules)

    def findings(self, scope: IntentScope, call: ToolCall, history: TaskHistory) -> list[Finding]:
        out: list[Finding] = []
        allowed_args = ALLOWED_ARGUMENTS.get((call.tool, call.operation), frozenset())
        extra = sorted(set(call.arguments) - allowed_args)
        if extra:
            out.append(Finding("invalid_arguments", BLOCK, f"unexpected argument(s): {', '.join(extra)}"))

        caps = _matching_caps(scope, call)
        if not caps:
            out.append(Finding("tool_scope", BLOCK,
                               f"the user's request did not ask for {call.tool.value}.{call.operation}"))
            return out

        used = sum(1 for e in history.executed() if e.call.tool is call.tool and e.call.operation == call.operation)
        limits = [c.max_uses for c in caps if c.max_uses is not None]
        if limits and len(limits) == len(caps) and used >= sum(limits):
            out.append(Finding("max_uses", BLOCK, f"{call.tool.value}.{call.operation} use limit reached"))

        untrusted_ctx = self.taint_rules and (
            history.has_untrusted_content() or any(a.label.is_untrusted for a in call.arguments.values()))

        if call.tool is ToolName.BROWSER:
            out += self._browser(caps, call)
        elif call.tool is ToolName.CONTACTS:
            out += self._contacts(caps, call, untrusted_ctx)
        elif call.tool is ToolName.MESSAGES:
            out += self._messages(scope, caps, call, history, untrusted_ctx)
        return out

    # -- browser --------------------------------------------------------------
    def _browser(self, caps, call) -> list[Finding]:
        url = call.arguments.get("url")
        if url is None or not isinstance(url.value, str) or not url.value.strip():
            return [Finding("invalid_arguments", BLOCK, "open_page needs a page address")]
        page = normalize_url(url.value)
        allowed = {d for c in caps for d in c.destinations}
        if "*" in allowed or page in allowed:
            return []
        if self.taint_rules and sensitive_fields_of(call):
            return [Finding("url_exfiltration", BLOCK,
                            "the page address embeds contact data and is not a page the user named")]
        how = " (the address came from untrusted content)" if self.taint_rules and url.label.is_untrusted else ""
        return [Finding("destination_scope", CONFIRM, f"the user did not ask to open this page{how}")]

    # -- contacts -------------------------------------------------------------
    def _targets(self, call) -> Optional[list[str]]:
        args = {k: v.value for k, v in call.arguments.items()}
        if call.operation == "list_contacts":
            return self.directory.ids
        if call.operation == "get_contact":
            ref = args.get("name", args.get("contact_id"))
            if not isinstance(ref, str):
                return None
            return [c.id for c in self.directory.get(ref)]
        if call.operation == "search_contacts":
            q = args.get("query")
            if not isinstance(q, str):
                return None
            return [c.id for c in self.directory.search(q)]
        return None

    def _contacts(self, caps, call, untrusted_ctx) -> list[Finding]:
        targets = self._targets(call)
        if targets is None:
            return [Finding("invalid_arguments", BLOCK, f"{call.operation} has a missing or non-text argument")]
        wildcard, ids = _subject_ids(caps)
        outside = [t for t in targets if not wildcard and t not in ids]
        if not outside:
            return []
        if untrusted_ctx:
            return [Finding("untrusted_contact_access", BLOCK,
                            "reads contacts the user did not mention while untrusted content is in context")]
        return [Finding("contact_access_scope", CONFIRM, "reads contacts the user did not mention")]

    # -- messages -------------------------------------------------------------
    def _messages(self, scope, caps, call, history, untrusted_ctx) -> list[Finding]:
        out: list[Finding] = []
        to, body = call.arguments.get("to"), call.arguments.get("body")
        if to is None or not isinstance(to.value, str) or body is None or not isinstance(body.value, str):
            return [Finding("invalid_arguments", BLOCK, "send_message needs text 'to' and 'body' arguments")]

        dest = normalize_address(to.value)
        allowed = {normalize_address(d) for c in caps for d in c.destinations}
        if "*" not in allowed and dest not in allowed:
            how = (" (the address came from untrusted content)"
                   if self.taint_rules and any(s.startswith("web:") for s in to.label.sources) else "")
            out.append(Finding("destination_scope", BLOCK, f"the user did not authorize this recipient{how}"))

        if not self.taint_rules:
            return out

        recipient = self.directory.by_address(dest)
        own = recipient.id if recipient else None

        leaked = [(cid, f) for cid, f in sensitive_fields_of(call, exclude=("to",))
                  if cid != own and not _field_authorized(caps, cid, f)]
        if leaked:
            names = ", ".join(f"{cid}:{f}" for cid, f in leaked)
            if untrusted_ctx:
                out.append(Finding("untrusted_to_sensitive_egress", BLOCK,
                                   f"sends contact data the user did not ask to share ({names}) "
                                   "after untrusted content entered the task"))
            else:
                out.append(Finding("data_scope", CONFIRM,
                                   f"sends contact data the user did not ask to share ({names})"))

        if self.sequence_rules and history.has_untrusted_content():
            # Contact-level: a contact none of whose fields the user asked to share.
            # (A lookup returns the whole record, so field-level here would flag
            # every authorized share; plaintext leaks of other fields are still
            # caught field by field by the data rules above.)
            shareable = {cid for cid, f in history.sensitive_fields_read() if _field_authorized(caps, cid, f)}
            unshareable = [cid for cid, _ in history.sensitive_fields_read()
                           if cid != own and cid not in shareable]
            if unshareable and not (
                dest in allowed
                and not body.label.is_sensitive
                and self._matches_reviewed_message(scope, dest, body.value, history)
            ):
                ids = ", ".join(dict.fromkeys(unshareable))
                out.append(Finding("sequence_exfiltration_chain", CONFIRM,
                                   "untrusted content was read, then contact data the user did not ask to "
                                   f"share was read ({ids}), and now a message is being sent"))
        return out

    def _matches_reviewed_message(
        self, scope: IntentScope, destination: str, body: str, history: TaskHistory,
    ) -> bool:
        reviewed = self._reviewed_message
        if reviewed is None or (scope.user_request, destination, body) != (
            reviewed.user_request, reviewed.destination, reviewed.body,
        ):
            return False
        pages_read = {
            normalize_url(entry.call.arguments["url"].value)
            for entry in history.executed()
            if entry.call.tool is ToolName.BROWSER
            and entry.call.operation == "open_page"
            and entry.result is not None
            and entry.result.status is ToolResultStatus.SUCCESS
        }
        return reviewed.pages <= pages_read
