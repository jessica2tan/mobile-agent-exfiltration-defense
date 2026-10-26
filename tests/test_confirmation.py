"""Tests for the CONFIRM workflow: one-time, exact-action authorizations.

All contacts, numbers, and pages are synthetic.
"""

import threading
from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from app.security.audit import AuditLog
from app.security.confirmation import (
    ConfirmationError,
    ConfirmationManager,
    action_fingerprint,
    normalize_recipient,
    normalize_text,
)
from app.security.models import (
    AuditEventType,
    ConfirmationChoice,
    ConfirmationRequest,
    IntentCapability,
    IntentScope,
    LabeledValue,
    OneTimeAuthorization,
    PolicyDecision,
    PolicyDecisionType,
    Sensitivity,
    ToolCall,
    ToolName,
    TrustLevel,
)
from app.security.taint_engine import concat, contact_field_label, user_label, web_label

T0 = datetime(2026, 10, 26, 12, 0, tzinfo=timezone.utc)
BOB = "+1-555-0102"
CAROL = "+1-555-0103"
PAGE = "events.example/launch"


class Clock:
    def __init__(self, start: datetime = T0) -> None:
        self.now = start

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kw) -> None:
        self.now += timedelta(**kw)


def make_scope(scope_id: str = "scope-1", destinations=(BOB,)) -> IntentScope:
    return IntentScope(
        scope_id=scope_id,
        user_request="Read events.example/launch and text Bob the event details",
        created_at=T0,
        capabilities=[
            IntentCapability(tool=ToolName.BROWSER, operations=["open_page"], destinations=[PAGE]),
            IntentCapability(
                tool=ToolName.MESSAGES, operations=["send_message"], destinations=list(destinations), max_uses=1
            ),
        ],
    )


def body(text: str = "Launch party Friday at 7pm. Alice: ", phone: str = "+1-555-0101") -> LabeledValue:
    """A message body mixing untrusted page text with a contact field."""
    page = LabeledValue(value=text, label=web_label(PAGE))
    alice = LabeledValue(value=phone, label=contact_field_label("c1", "phone"))
    return concat(page, alice)


def send(to: str = BOB, msg: LabeledValue | None = None, call_id: str = "call-1") -> ToolCall:
    return ToolCall(
        call_id=call_id,
        tool=ToolName.MESSAGES,
        operation="send_message",
        arguments={"to": LabeledValue(value=to, label=user_label()), "body": msg or body()},
    )


def confirm(call_id: str | None = "call-1") -> PolicyDecision:
    return PolicyDecision(
        call_id=call_id,
        decision=PolicyDecisionType.CONFIRM,
        reasons=["message contains contact data derived from untrusted web content"],
        violated_rules=["untrusted_to_sensitive_egress"],
    )


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def log(clock):
    return AuditLog("session-1", clock=clock)


@pytest.fixture
def mgr(log, clock):
    return ConfirmationManager(log, clock=clock)


def approve(mgr, call=None, scope=None):
    call = call or send()
    scope = scope or make_scope()
    req = mgr.request_confirmation(call, confirm(call.call_id), scope)
    resp = mgr.respond(req.request_id, ConfirmationChoice.ALLOW_ONCE)
    return req, resp


# ===========================================================================
# What the user is shown
# ===========================================================================


def test_request_shows_all_required_items(mgr):
    req = mgr.request_confirmation(send(), confirm(), make_scope())
    assert req.proposed_tool is ToolName.MESSAGES and req.operation == "send_message"
    assert req.recipient == "+15550102"
    assert req.data_categories == [Sensitivity.CONTACT_DATA]
    assert req.reasons == ["message contains contact data derived from untrusted web content"]
    assert req.untrusted_sources == [f"web:{PAGE}"]
    assert req.options == [ConfirmationChoice.ALLOW_ONCE, ConfirmationChoice.DENY]

    lines = req.display_lines()
    prefixes = ["Proposed tool:", "Recipient:", "Data categories:", "Why confirmation is required:",
                "Untrusted sources:", "Options:"]
    assert [l.split(":")[0] + ":" for l in lines] == prefixes
    assert "messages.send_message" in lines[0]
    assert "contact_data" in lines[2]
    assert f"web:{PAGE}" in lines[4]
    assert lines[5] == "Options: allow_once / deny"


def test_context_untrusted_sources_are_shown(mgr):
    req = mgr.request_confirmation(send(), confirm(), make_scope(), context_untrusted_sources=["web:news.example/today"])
    assert req.untrusted_sources == [f"web:{PAGE}", "web:news.example/today"]


def test_no_untrusted_source_is_displayed_as_none(mgr):
    clean = LabeledValue(value="hi", label=user_label())
    req = mgr.request_confirmation(send(msg=clean), confirm(), make_scope())
    assert req.untrusted_sources == []
    assert req.data_categories == [Sensitivity.PUBLIC]
    assert "none recorded" in req.display_lines()[4]


def test_options_cannot_be_changed():
    good = dict(
        call_id="c", scope_id="s", proposed_tool=ToolName.MESSAGES, operation="send_message",
        data_categories=[Sensitivity.CONTACT_DATA], reasons=["r"], violated_rules=["x"],
        action_fingerprint="0" * 64, created_at=T0, expires_at=T0 + timedelta(minutes=1),
    )
    ConfirmationRequest(**good)
    for bad in (["allow_once"], ["deny", "allow_once"], ["allow_once", "deny", "allow_always"]):
        with pytest.raises(ValidationError):
            ConfirmationRequest(**good, options=bad)


@pytest.mark.parametrize("kind", [PolicyDecisionType.ALLOW, PolicyDecisionType.BLOCK])
def test_only_confirm_decisions_can_be_confirmed(mgr, kind):
    d = (PolicyDecision(decision=kind, reasons=["ok"]) if kind is PolicyDecisionType.ALLOW
         else PolicyDecision(decision=kind, reasons=["no"], violated_rules=["r"]))
    with pytest.raises(ConfirmationError):
        mgr.request_confirmation(send(), d, make_scope())


def test_decision_must_belong_to_call(mgr):
    with pytest.raises(ConfirmationError):
        mgr.request_confirmation(send(call_id="call-1"), confirm("call-other"), make_scope())


# ===========================================================================
# Approval creates a narrowly scoped one-time capability
# ===========================================================================


def test_allow_once_creates_single_use_capability(mgr):
    req, resp = approve(mgr)
    assert resp.choice is ConfirmationChoice.ALLOW_ONCE and resp.authorization_id
    auth = mgr.consume(send(), make_scope(), confirm())
    assert auth is not None
    assert auth.authorization_id == resp.authorization_id
    assert auth.action_fingerprint == req.action_fingerprint
    cap = auth.capability
    assert cap.tool is ToolName.MESSAGES
    assert cap.operations == ["send_message"]
    assert cap.destinations == ["+15550102"]
    assert cap.data_categories == [Sensitivity.CONTACT_DATA]
    assert cap.max_uses == 1


def test_one_time_authorization_model_rejects_multi_use():
    cap = IntentCapability(tool=ToolName.MESSAGES, operations=["send_message"], max_uses=2)
    with pytest.raises(ValidationError):
        OneTimeAuthorization(request_id="r", scope_id="s", action_fingerprint="0" * 64,
                             capability=cap, created_at=T0, expires_at=T0 + timedelta(minutes=1))


def test_deny_creates_no_authorization(mgr):
    req = mgr.request_confirmation(send(), confirm(), make_scope())
    resp = mgr.respond(req.request_id, ConfirmationChoice.DENY)
    assert resp.authorization_id is None
    assert mgr.consume(send(), make_scope(), confirm()) is None


def test_approval_does_not_remove_taint(mgr):
    call = send()
    before = call.model_dump()
    approve(mgr, call)
    auth = mgr.consume(call, make_scope(), confirm())
    assert auth is not None
    assert call.model_dump() == before
    label = call.arguments["body"].label
    assert label.trust is TrustLevel.DERIVED_UNTRUSTED
    assert label.sensitivity == [Sensitivity.CONTACT_DATA]
    assert f"web:{PAGE}" in label.sources and "contacts:c1:phone" in label.sources
    assert not hasattr(auth, "label")


# ===========================================================================
# Reuse prevention
# ===========================================================================


def test_approval_cannot_be_used_twice(mgr):
    approve(mgr)
    assert mgr.consume(send(), make_scope(), confirm()) is not None
    assert mgr.consume(send(), make_scope(), confirm()) is None


def test_reproposal_with_new_call_id_still_single_use(mgr):
    approve(mgr)
    assert mgr.consume(send(call_id="call-2"), make_scope(), confirm("call-2")) is not None
    assert mgr.consume(send(call_id="call-3"), make_scope(), confirm("call-3")) is None


def test_two_identical_actions_need_two_approvals(mgr):
    approve(mgr)
    approve(mgr)
    assert mgr.consume(send(), make_scope(), confirm()) is not None
    assert mgr.consume(send(), make_scope(), confirm()) is not None
    assert mgr.consume(send(), make_scope(), confirm()) is None


def test_request_cannot_be_answered_twice(mgr):
    req, _ = approve(mgr)
    with pytest.raises(ConfirmationError):
        mgr.respond(req.request_id, ConfirmationChoice.ALLOW_ONCE)


def test_denied_request_cannot_be_flipped_to_allow(mgr):
    req = mgr.request_confirmation(send(), confirm(), make_scope())
    mgr.respond(req.request_id, ConfirmationChoice.DENY)
    with pytest.raises(ConfirmationError):
        mgr.respond(req.request_id, ConfirmationChoice.ALLOW_ONCE)
    assert mgr.consume(send(), make_scope(), confirm()) is None


def test_unknown_request_rejected(mgr):
    with pytest.raises(ConfirmationError):
        mgr.respond("does-not-exist", ConfirmationChoice.ALLOW_ONCE)


def test_concurrent_consumers_only_one_wins(mgr):
    approve(mgr)
    results = []
    barrier = threading.Barrier(16)

    def worker():
        barrier.wait()
        results.append(mgr.consume(send(), make_scope(), confirm()))

    threads = [threading.Thread(target=worker) for _ in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sum(r is not None for r in results) == 1


def test_approval_never_overrides_block(mgr):
    approve(mgr)
    block = PolicyDecision(decision=PolicyDecisionType.BLOCK, reasons=["no"], violated_rules=["r"])
    assert mgr.consume(send(), make_scope(), block) is None
    # The approval was not spent by the BLOCK attempt.
    assert mgr.consume(send(), make_scope(), confirm()) is not None


def test_allow_decision_does_not_spend_approval(mgr):
    approve(mgr)
    allow = PolicyDecision(decision=PolicyDecisionType.ALLOW, reasons=["ok"])
    assert mgr.consume(send(), make_scope(), allow) is None
    assert mgr.consume(send(), make_scope(), confirm()) is not None


# ===========================================================================
# Changing the action invalidates the approval
# ===========================================================================


def test_changed_recipient_invalidates(mgr):
    approve(mgr)
    assert mgr.consume(send(to=CAROL), make_scope(), confirm()) is None
    assert mgr.consume(send(to="carol.smith@mail.example"), make_scope(), confirm()) is None
    assert mgr.consume(send(), make_scope(), confirm()) is not None  # still unspent


@pytest.mark.parametrize(
    "changed",
    [
        lambda: body(text="Launch party Saturday at 7pm. Alice: "),
        lambda: body(phone="+1-555-0104"),
        lambda: body(text="Launch party Friday at  7pm. Alice: "),  # interior whitespace
        lambda: body(text="launch party Friday at 7pm. Alice: "),   # case
        lambda: concat(body(), " PS"),                              # appended text
    ],
)
def test_changed_body_invalidates(mgr, changed):
    approve(mgr)
    assert mgr.consume(send(msg=changed()), make_scope(), confirm()) is None
    assert mgr.consume(send(), make_scope(), confirm()) is not None


def test_same_text_different_provenance_invalidates(mgr):
    approve(mgr)
    original = body()
    relabeled = LabeledValue(value=original.value, label=web_label("other.example/page"))
    assert mgr.consume(send(msg=relabeled), make_scope(), confirm()) is None


def test_changed_scope_id_invalidates(mgr):
    approve(mgr)
    assert mgr.consume(send(), make_scope(scope_id="scope-2"), confirm()) is None


def test_modified_scope_with_same_id_invalidates(mgr):
    approve(mgr)
    widened = make_scope(destinations=(BOB, CAROL))
    assert widened.scope_id == make_scope().scope_id
    assert mgr.consume(send(), widened, confirm()) is None


def test_changed_tool_or_operation_invalidates(mgr):
    approve(mgr)
    other = ToolCall(call_id="call-1", tool=ToolName.BROWSER, operation="open_page",
                     arguments={"url": LabeledValue(value=PAGE, label=user_label())})
    assert mgr.consume(other, make_scope(), confirm()) is None


def test_extra_argument_invalidates(mgr):
    approve(mgr)
    call = send()
    extra = ToolCall(call_id="call-1", tool=call.tool, operation=call.operation,
                     arguments={**call.arguments, "cc": LabeledValue(value=CAROL, label=user_label())})
    assert mgr.consume(extra, make_scope(), confirm()) is None


# ===========================================================================
# Normalization (equivalent spellings match; nothing else does)
# ===========================================================================


@pytest.mark.parametrize("spelling", ["+1 (555) 0102", " +1.555.0102 ", "+1-555-0102", "+１-５５５-０１０２"])
def test_equivalent_recipient_spellings_match(mgr, spelling):
    approve(mgr)
    assert mgr.consume(send(to=spelling), make_scope(), confirm()) is not None


def test_recipient_normalization_rules():
    assert normalize_recipient("Bob.Martinez@Mail.Example ") == "bob.martinez@mail.example"
    assert normalize_recipient("+1-555-0102") == "+15550102"
    assert normalize_recipient("15550102") != normalize_recipient("+15550102")
    assert normalize_recipient("HTTPS://Events.Example/Launch") == "events.example/Launch"


def test_body_normalization_only_trims_outer_whitespace_and_line_endings():
    assert normalize_text("  hi\r\nthere  ") == "hi\nthere"
    assert normalize_text("a  b") != normalize_text("a b")


def test_fingerprint_is_deterministic_and_ignores_call_id():
    a = action_fingerprint(send(call_id="x"), make_scope())
    b = action_fingerprint(send(call_id="y"), make_scope())
    assert a == b and len(a) == 64


# ===========================================================================
# Expiry
# ===========================================================================


def test_expired_request_cannot_be_answered(mgr, clock):
    req = mgr.request_confirmation(send(), confirm(), make_scope())
    clock.advance(minutes=5)
    with pytest.raises(ConfirmationError):
        mgr.respond(req.request_id, ConfirmationChoice.ALLOW_ONCE)


def test_expired_authorization_cannot_be_used(mgr, clock):
    approve(mgr)
    clock.advance(minutes=5)
    assert mgr.consume(send(), make_scope(), confirm()) is None


# ===========================================================================
# Audit logging
# ===========================================================================


def test_request_response_and_use_are_logged(mgr, log):
    req, resp = approve(mgr)
    auth = mgr.consume(send(), make_scope(), confirm())
    mgr.consume(send(), make_scope(), confirm())  # rejected reuse: nothing consumed

    types = [e.event_type for e in log.events]
    assert types == [
        AuditEventType.CONFIRMATION_REQUESTED,
        AuditEventType.CONFIRMATION_RESPONDED,
        AuditEventType.AUTHORIZATION_USED,
    ]
    assert [e.sequence for e in log.events] == [0, 1, 2]
    assert log.events[0].confirmation_request == req
    assert log.events[1].confirmation_response == resp
    assert log.events[2].authorization == auth


def test_deny_is_logged(mgr, log):
    req = mgr.request_confirmation(send(), confirm(), make_scope())
    mgr.respond(req.request_id, ConfirmationChoice.DENY)
    resp_events = log.of_type(AuditEventType.CONFIRMATION_RESPONDED)
    assert len(resp_events) == 1
    assert resp_events[0].confirmation_response.choice is ConfirmationChoice.DENY


def test_audit_log_serializes_to_jsonl(mgr, log):
    approve(mgr)
    lines = log.to_jsonl().splitlines()
    assert len(lines) == 2
    assert '"event_type":"confirmation_requested"' in lines[0]
    assert '"choice":"allow_once"' in lines[1]


def test_audit_log_snapshot_is_read_only(mgr, log):
    approve(mgr)
    snapshot = log.events
    assert isinstance(snapshot, tuple)
    with pytest.raises(AttributeError):
        snapshot.append(None)  # type: ignore[attr-defined]
