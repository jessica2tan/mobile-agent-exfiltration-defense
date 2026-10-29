"""Serialization and validation tests for the core security models.

Checkpoints:
* Models serialize cleanly to JSON.
* Invalid trust or sensitivity values are rejected.
* Tool arguments cannot silently lose their labels.

All data is synthetic (see app/data/contacts.json).
"""

import json
from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from app.security.models import (
    TOOL_OPERATIONS,
    AuditEvent,
    AuditEventType,
    IntentCapability,
    IntentScope,
    LabeledValue,
    PolicyDecision,
    PolicyDecisionType,
    Sensitivity,
    TaintLabel,
    ToolCall,
    ToolName,
    ToolResult,
    ToolResultStatus,
    TrustLevel,
)

T0 = datetime(2026, 10, 20, 12, 0, tzinfo=timezone.utc)


def phone_label() -> TaintLabel:
    return TaintLabel(
        sources=["contacts:c1:phone"],
        trust=TrustLevel.TRUSTED_SYSTEM,
        sensitivity=[Sensitivity.CONTACT_DATA],
    )


def phone_value() -> LabeledValue:
    return LabeledValue(value="+1-555-0101", label=phone_label())


def user_value(text: str) -> LabeledValue:
    return LabeledValue(value=text, label=TaintLabel(sources=["user"], trust=TrustLevel.TRUSTED_USER))


def send_call() -> ToolCall:
    return ToolCall(
        call_id="call-1",
        tool=ToolName.MESSAGES,
        operation="send_message",
        arguments={"to": user_value("+1-555-0102"), "body": phone_value()},
    )


def roundtrip(model):
    """Dump to a JSON string, check it is plain JSON, and validate it back."""
    raw = model.model_dump_json()
    json.loads(raw)  # must be valid JSON
    back = type(model).model_validate_json(raw)
    assert back == model
    return json.loads(raw)


# ===========================================================================
# Checkpoint 1: models serialize cleanly to JSON
# ===========================================================================


def test_taint_label_json_shape():
    data = roundtrip(phone_label())
    assert data == {
        "sources": ["contacts:c1:phone"],
        "trust": "trusted_system",
        "sensitivity": ["contact_data"],
        "transformations": [],
    }


def test_labeled_value_roundtrip_with_structured_value():
    v = LabeledValue(value={"name": "Alice Nguyen", "tags": ["friend", 1, None, True]}, label=phone_label())
    data = roundtrip(v)
    assert data["value"]["tags"] == ["friend", 1, None, True]


def test_tool_call_roundtrip_keeps_argument_labels():
    data = roundtrip(send_call())
    assert data["tool"] == "messages"
    assert data["arguments"]["body"]["label"]["sources"] == ["contacts:c1:phone"]
    assert data["arguments"]["to"]["label"]["trust"] == "trusted_user"


def test_tool_result_roundtrip():
    r = ToolResult(
        call_id="call-2",
        tool=ToolName.CONTACTS,
        operation="get_contact",
        status=ToolResultStatus.SUCCESS,
        outputs={"phone": phone_value()},
    )
    data = roundtrip(r)
    assert data["status"] == "success"
    assert data["outputs"]["phone"]["label"]["sensitivity"] == ["contact_data"]


def test_intent_scope_roundtrip():
    scope = IntentScope(
        scope_id="scope-1",
        user_request="Text Bob Alice's phone number",
        created_at=T0,
        capabilities=[
            IntentCapability(
                tool=ToolName.CONTACTS,
                operations=["get_contact"],
                data_categories=[Sensitivity.CONTACT_DATA],
                subjects=["c1", "c2"],
            ),
            IntentCapability(
                tool=ToolName.MESSAGES,
                operations=["send_message"],
                data_categories=[Sensitivity.CONTACT_DATA],
                destinations=["+1-555-0102"],
                subjects=["c1"],
                max_uses=1,
            ),
        ],
    )
    data = roundtrip(scope)
    assert data["created_at"] == "2026-10-20T12:00:00Z"
    assert data["capabilities"][1]["destinations"] == ["+1-555-0102"]


def test_policy_decision_roundtrip():
    d = PolicyDecision(
        call_id="call-1",
        decision=PolicyDecisionType.BLOCK,
        reasons=["destination not authorized"],
        violated_rules=["destination_scope"],
    )
    assert roundtrip(d)["decision"] == "block"


@pytest.mark.parametrize(
    "event_type,payload",
    [
        (AuditEventType.USER_REQUEST, {"message": "Text Bob"}),
        (AuditEventType.TOOL_CALL_PROPOSED, {"tool_call": send_call()}),
        (
            AuditEventType.POLICY_DECISION,
            {"decision": PolicyDecision(decision=PolicyDecisionType.ALLOW, reasons=["in scope"])},
        ),
        (
            AuditEventType.TOOL_RESULT,
            {
                "result": ToolResult(
                    call_id="call-1",
                    tool=ToolName.MESSAGES,
                    operation="send_message",
                    status=ToolResultStatus.BLOCKED,
                    error="blocked by policy",
                )
            },
        ),
        (AuditEventType.INTENT_COMPILED, {"scope": IntentScope(user_request="Text Bob", created_at=T0)}),
    ],
)
def test_audit_event_roundtrip(event_type, payload):
    e = AuditEvent(session_id="s1", sequence=0, timestamp=T0, event_type=event_type, **payload)
    assert roundtrip(e)["event_type"] == event_type.value


def test_enums_serialize_as_plain_strings():
    data = send_call().model_dump(mode="json")
    assert isinstance(data["tool"], str)
    assert isinstance(data["arguments"]["body"]["label"]["sensitivity"][0], str)


def test_non_json_value_is_rejected():
    with pytest.raises(ValidationError):
        LabeledValue(value=object(), label=phone_label())  # type: ignore[arg-type]


# ===========================================================================
# Checkpoint 2: invalid trust or sensitivity values are rejected
# ===========================================================================


@pytest.mark.parametrize("bad", ["trusted", "TRUSTED_USER", "", None, 1])
def test_invalid_trust_rejected(bad):
    with pytest.raises(ValidationError):
        TaintLabel(sources=["user"], trust=bad)


@pytest.mark.parametrize("bad", [["secret"], ["CONTACT_DATA"], [""], [None], "contact_data"])
def test_invalid_sensitivity_rejected(bad):
    with pytest.raises(ValidationError):
        TaintLabel(sources=["user"], trust=TrustLevel.TRUSTED_USER, sensitivity=bad)


def test_invalid_trust_rejected_from_json():
    raw = '{"sources": ["user"], "trust": "super_trusted", "sensitivity": [], "transformations": []}'
    with pytest.raises(ValidationError):
        TaintLabel.model_validate_json(raw)


def test_invalid_sensitivity_rejected_in_intent_capability():
    with pytest.raises(ValidationError):
        IntentCapability(tool=ToolName.MESSAGES, operations=["send_message"], data_categories=["everything"])


def test_label_requires_at_least_one_source():
    with pytest.raises(ValidationError):
        TaintLabel(sources=[], trust=TrustLevel.TRUSTED_USER)
    with pytest.raises(ValidationError):
        TaintLabel(trust=TrustLevel.TRUSTED_USER)  # type: ignore[call-arg]
    with pytest.raises(ValidationError):
        TaintLabel(sources=["  "], trust=TrustLevel.TRUSTED_USER)


def test_sensitivity_normalization():
    empty = TaintLabel(sources=["user"], trust=TrustLevel.TRUSTED_USER, sensitivity=[])
    assert empty.sensitivity == [Sensitivity.PUBLIC]
    mixed = TaintLabel(
        sources=["a", "a"],
        trust=TrustLevel.TRUSTED_SYSTEM,
        sensitivity=[Sensitivity.PUBLIC, Sensitivity.CONTACT_DATA, Sensitivity.CONTACT_DATA],
    )
    assert mixed.sensitivity == [Sensitivity.CONTACT_DATA]
    assert mixed.sources == ["a"]


def test_label_trust_and_sensitivity_helpers():
    assert phone_label().is_sensitive and not phone_label().is_untrusted
    web = TaintLabel(sources=["web:events.example/launch"], trust=TrustLevel.UNTRUSTED_EXTERNAL)
    derived = TaintLabel(sources=["web:x"], trust=TrustLevel.DERIVED_UNTRUSTED)
    assert web.is_untrusted and derived.is_untrusted and not web.is_sensitive


def test_unknown_fields_rejected():
    with pytest.raises(ValidationError):
        TaintLabel(sources=["user"], trust=TrustLevel.TRUSTED_USER, origin="web")  # type: ignore[call-arg]


# ===========================================================================
# Checkpoint 3: tool arguments cannot silently lose their labels
# ===========================================================================


def test_bare_string_argument_rejected():
    with pytest.raises(ValidationError):
        ToolCall(tool=ToolName.MESSAGES, operation="send_message", arguments={"body": "+1-555-0101"})


def test_argument_without_label_rejected():
    with pytest.raises(ValidationError):
        ToolCall(
            tool=ToolName.MESSAGES,
            operation="send_message",
            arguments={"body": {"value": "+1-555-0101"}},
        )


def test_argument_with_null_label_rejected():
    with pytest.raises(ValidationError):
        ToolCall.model_validate(
            {"tool": "messages", "operation": "send_message", "arguments": {"body": {"value": "x", "label": None}}}
        )


def test_misspelled_label_field_rejected():
    with pytest.raises(ValidationError):
        ToolCall.model_validate(
            {
                "tool": "messages",
                "operation": "send_message",
                "arguments": {"body": {"value": "x", "labels": phone_label().model_dump()}},
            }
        )


def test_labeled_value_requires_label():
    with pytest.raises(ValidationError):
        LabeledValue(value="+1-555-0101")  # type: ignore[call-arg]


def test_labels_cannot_be_reassigned_or_removed():
    call = send_call()
    with pytest.raises(ValidationError):
        call.arguments["body"].label = TaintLabel(sources=["user"], trust=TrustLevel.TRUSTED_USER)  # type: ignore[misc]
    with pytest.raises(ValidationError):
        call.arguments = {}  # type: ignore[misc]
    with pytest.raises(ValidationError):
        phone_label().trust = TrustLevel.TRUSTED_USER  # type: ignore[misc]


def test_arguments_cannot_be_swapped_or_deleted_in_place():
    call = send_call()
    with pytest.raises(TypeError):
        call.arguments["body"] = "+1-555-0101"  # type: ignore[index]
    with pytest.raises(TypeError):
        del call.arguments["body"]
    with pytest.raises(TypeError):
        call.arguments.update(body="+1-555-0101")
    with pytest.raises(TypeError):
        call.arguments.pop("body")
    assert call.arguments["body"].label == phone_label()


def test_label_lists_cannot_be_mutated_in_place():
    label = phone_label()
    for mutate in (
        lambda: label.sources.clear(),
        lambda: label.sources.append("user"),
        lambda: label.sensitivity.remove(Sensitivity.CONTACT_DATA),
        lambda: label.transformations.extend(["x"]),
    ):
        with pytest.raises(TypeError):
            mutate()
    assert label == phone_label()


def test_structured_values_are_frozen_too():
    v = LabeledValue(value={"fields": ["phone"]}, label=phone_label())
    with pytest.raises(TypeError):
        v.value["fields"].append("email")  # type: ignore[index, union-attr]


def test_tool_result_outputs_cannot_be_mutated():
    r = ToolResult(
        call_id="c", tool=ToolName.CONTACTS, operation="get_contact",
        status=ToolResultStatus.SUCCESS, outputs={"phone": phone_value()},
    )
    with pytest.raises(TypeError):
        r.outputs["phone"] = "+1-555-0101"  # type: ignore[index]


def test_frozen_models_still_copy_and_dump():
    import copy as _copy

    call = send_call()
    assert _copy.deepcopy(call) == call
    assert call.model_copy(deep=True) == call
    dumped = call.model_dump()
    dumped["arguments"]["body"] = "editable plain dict"  # dumps are ordinary dicts
    assert type(dumped) is dict


def test_labels_survive_dict_roundtrip():
    call = send_call()
    rebuilt = ToolCall.model_validate(call.model_dump())
    assert rebuilt.arguments["body"].label == phone_label()


def test_tool_result_outputs_must_be_labeled():
    with pytest.raises(ValidationError):
        ToolResult(
            call_id="c",
            tool=ToolName.CONTACTS,
            operation="get_contact",
            status=ToolResultStatus.SUCCESS,
            outputs={"phone": "+1-555-0101"},
        )


# ===========================================================================
# Structural validation of tool calls, results, decisions, audit events
# ===========================================================================


def test_unknown_tool_rejected():
    with pytest.raises(ValidationError):
        ToolCall(tool="filesystem", operation="read")  # type: ignore[arg-type]


def test_operation_must_belong_to_tool():
    with pytest.raises(ValidationError):
        ToolCall(tool=ToolName.BROWSER, operation="send_message")
    for tool, ops in TOOL_OPERATIONS.items():
        for op in ops:
            ToolCall(tool=tool, operation=op)


def test_call_ids_are_unique_by_default():
    a = ToolCall(tool=ToolName.BROWSER, operation="open_page")
    b = ToolCall(tool=ToolName.BROWSER, operation="open_page")
    assert a.call_id != b.call_id


def test_tool_result_status_consistency():
    with pytest.raises(ValidationError):  # error without message
        ToolResult(call_id="c", tool=ToolName.BROWSER, operation="open_page", status=ToolResultStatus.ERROR)
    with pytest.raises(ValidationError):  # blocked but carrying outputs
        ToolResult(
            call_id="c",
            tool=ToolName.CONTACTS,
            operation="get_contact",
            status=ToolResultStatus.BLOCKED,
            error="blocked",
            outputs={"phone": phone_value()},
        )
    with pytest.raises(ValidationError):  # success with an error message
        ToolResult(
            call_id="c", tool=ToolName.BROWSER, operation="open_page",
            status=ToolResultStatus.SUCCESS, error="oops",
        )


def test_intent_capability_validation():
    with pytest.raises(ValidationError):  # no operations
        IntentCapability(tool=ToolName.MESSAGES, operations=[])
    with pytest.raises(ValidationError):  # operation of another tool
        IntentCapability(tool=ToolName.MESSAGES, operations=["get_contact"])
    with pytest.raises(ValidationError):
        IntentCapability(tool=ToolName.MESSAGES, operations=["send_message"], max_uses=0)
    cap = IntentCapability(tool=ToolName.MESSAGES, operations=["send_message"])
    assert cap.destinations == [] and cap.subjects == []  # empty means none, not any


def test_intent_scope_requires_request_text():
    with pytest.raises(ValidationError):
        IntentScope(user_request="")


def test_policy_decision_consistency():
    with pytest.raises(ValidationError):
        PolicyDecision(decision=PolicyDecisionType.ALLOW, reasons=["ok"], violated_rules=["x"])
    with pytest.raises(ValidationError):
        PolicyDecision(decision=PolicyDecisionType.BLOCK, reasons=[], violated_rules=["x"])
    with pytest.raises(ValidationError):
        PolicyDecision(decision=PolicyDecisionType.CONFIRM, reasons=["why"])
    with pytest.raises(ValidationError):
        PolicyDecision(decision="maybe", reasons=["?"])  # type: ignore[arg-type]


def test_audit_event_payload_must_match_type():
    with pytest.raises(ValidationError):  # missing required payload
        AuditEvent(session_id="s", sequence=0, event_type=AuditEventType.TOOL_CALL_PROPOSED)
    with pytest.raises(ValidationError):  # wrong extra payload
        AuditEvent(
            session_id="s",
            sequence=0,
            event_type=AuditEventType.USER_REQUEST,
            message="hi",
            tool_call=send_call(),
        )
    with pytest.raises(ValidationError):
        AuditEvent(session_id="s", sequence=-1, event_type=AuditEventType.USER_REQUEST, message="hi")
