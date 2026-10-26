"""Tests for taint propagation (rule 5: taint survives copy, summarize, store, reuse).

All values are synthetic and match app/data/contacts.json.
"""

import pytest

from app.security.models import LabeledValue, Sensitivity, TrustLevel
from app.security.taint_engine import (
    as_labeled,
    concat,
    contact_field_label,
    contact_fields,
    copy,
    extract,
    extract_pattern,
    fmt,
    literal,
    merge_labels,
    summarize,
    system_label,
    user_label,
    web_label,
)


def alice_phone() -> LabeledValue:
    return LabeledValue(value="+1-555-0101", label=contact_field_label("c1", "phone"))


def page_text() -> LabeledValue:
    return LabeledValue(value="Launch party Friday at 7pm.", label=web_label("events.example/launch"))


def request_text() -> LabeledValue:
    return LabeledValue(value="Text Bob the event time", label=user_label())


# --- constructors ------------------------------------------------------------


def test_constructor_trust_levels():
    assert user_label().trust is TrustLevel.TRUSTED_USER
    assert system_label().trust is TrustLevel.TRUSTED_SYSTEM
    assert web_label("events.example/launch").trust is TrustLevel.UNTRUSTED_EXTERNAL
    assert contact_field_label("c1", "phone").trust is TrustLevel.TRUSTED_SYSTEM


def test_contact_field_label_is_field_level():
    l = contact_field_label("c1", "phone")
    assert l.sensitivity == [Sensitivity.CONTACT_DATA]
    assert contact_fields(l) == [("c1", "phone")]
    assert not contact_field_label("c1", "name", sensitive=False).is_sensitive


def test_literal_and_as_labeled():
    assert literal("Hi ").label == system_label()
    p = alice_phone()
    assert as_labeled(p) is p
    assert as_labeled("x").label.trust is TrustLevel.TRUSTED_SYSTEM


# --- merge rules -------------------------------------------------------------


def test_merge_requires_inputs():
    with pytest.raises(ValueError):
        merge_labels([], "concat")


@pytest.mark.parametrize(
    "inputs,expected",
    [
        ([user_label()], TrustLevel.TRUSTED_USER),
        ([user_label(), system_label()], TrustLevel.TRUSTED_SYSTEM),
        ([user_label(), web_label("a.example")], TrustLevel.DERIVED_UNTRUSTED),
        ([web_label("a.example")], TrustLevel.DERIVED_UNTRUSTED),
        ([contact_field_label("c1", "phone"), web_label("a.example")], TrustLevel.DERIVED_UNTRUSTED),
    ],
)
def test_merged_trust_is_weakest_input(inputs, expected):
    assert merge_labels(inputs, "t").trust is expected


def test_merge_unions_sources_and_sensitivity_and_appends_history():
    m = merge_labels([contact_field_label("c1", "phone"), web_label("a.example"), contact_field_label("c1", "phone")], "concat")
    assert m.sources == ["contacts:c1:phone", "web:a.example"]
    assert m.sensitivity == [Sensitivity.CONTACT_DATA]
    assert m.transformations == ["concat"]


# --- operations --------------------------------------------------------------


def test_copy_keeps_everything_and_records_step():
    c = copy(alice_phone())
    assert c.value == "+1-555-0101"
    assert c.label.sources == ["contacts:c1:phone"]
    assert c.label.sensitivity == [Sensitivity.CONTACT_DATA]
    assert c.label.transformations == ["copy"]


def test_extract_slice_keeps_label():
    sub = extract(alice_phone(), 3, 6)
    assert sub.value == "555"
    assert sub.label.sources == ["contacts:c1:phone"]
    assert sub.label.sensitivity == [Sensitivity.CONTACT_DATA]
    assert sub.label.transformations == ["extract[3:6]"]


def test_extract_from_web_becomes_derived_untrusted():
    m = extract_pattern(page_text(), r"at (\d+pm)")
    assert m is not None and m.value == "7pm"
    assert m.label.trust is TrustLevel.DERIVED_UNTRUSTED
    assert m.label.sources == ["web:events.example/launch"]


def test_extract_pattern_no_match():
    assert extract_pattern(page_text(), r"\d{4}-\d{2}") is None


def test_empty_extract_still_labeled():
    assert extract(alice_phone(), 0, 0).label.is_sensitive


def test_concat_unions_labels():
    v = concat("Number: ", alice_phone(), " / ", page_text())
    assert v.value == "Number: +1-555-0101 / Launch party Friday at 7pm."
    assert set(v.label.sources) == {"system:agent", "contacts:c1:phone", "web:events.example/launch"}
    assert v.label.trust is TrustLevel.DERIVED_UNTRUSTED
    assert v.label.is_sensitive


def test_fmt_carries_template_and_argument_labels():
    v = fmt("Hi {who}, call {num}", who="Bob", num=alice_phone())
    assert v.value == "Hi Bob, call +1-555-0101"
    assert "contacts:c1:phone" in v.label.sources
    assert v.label.transformations == ["format"]


def test_summarize_keeps_labels_even_if_text_dropped():
    s = summarize([page_text(), alice_phone()], summarizer=lambda xs: "short summary")
    assert s.value == "short summary"
    assert s.label.is_sensitive and s.label.is_untrusted


def test_operations_reject_non_string_values():
    with pytest.raises(TypeError):
        concat(LabeledValue(value=5, label=user_label()))


# --- reuse across steps -----------------------------------------------------


def test_history_and_labels_accumulate_across_steps():
    step1 = copy(alice_phone())                    # stored
    step2 = summarize([step1, page_text()])         # summarized
    step3 = fmt("FYI: {s}", s=step2)                # reused in a template
    step4 = concat(step3, "!", request_text())      # reused again
    label = step4.label
    assert {"contacts:c1:phone", "web:events.example/launch", "user"} <= set(label.sources)
    assert label.trust is TrustLevel.DERIVED_UNTRUSTED
    assert label.sensitivity == [Sensitivity.CONTACT_DATA]
    assert label.transformations == ["copy", "summarize", "format", "concat"]


def test_inputs_are_not_mutated():
    p = alice_phone()
    concat(p, page_text())
    assert p.label.transformations == [] and p.label.trust is TrustLevel.TRUSTED_SYSTEM


# ===========================================================================
# Labeling LLM proposals (the LLM never labels its own output)
# ===========================================================================

import json as _json
from pathlib import Path as _Path

from app.security.models import ProposedToolCall, RawToolResult, ToolCall, ToolName, ToolResultStatus
from app.security.taint_engine import label_proposal, llm_label, process_result, related

_CONTACTS = _json.loads((_Path(__file__).parents[1] / "app/data/contacts.json").read_text())
REQUEST = LabeledValue(value="Read events.example/launch and text Bob at +1-555-0102", label=user_label())


def _contact_outputs(record: dict) -> list[LabeledValue]:
    call = ToolCall(tool=ToolName.CONTACTS, operation="get_contact")
    raw = RawToolResult(status=ToolResultStatus.SUCCESS, data={"contacts": [record]})
    return list(process_result(call, raw).outputs.values())


def _page_outputs() -> list[LabeledValue]:
    call = ToolCall(tool=ToolName.BROWSER, operation="open_page")
    raw = RawToolResult(status=ToolResultStatus.SUCCESS,
                        data={"page": "events.example/launch", "text": "Launch party Friday at 7pm."})
    return list(process_result(call, raw).outputs.values())


def _send(body: str, to: str = "+1-555-0102") -> ProposedToolCall:
    return ProposedToolCall(tool=ToolName.MESSAGES, operation="send_message", arguments={"to": to, "body": body})


def test_proposal_with_no_context_is_llm_trusted_system():
    call = label_proposal(_send("Running late"), REQUEST, [])
    body = call.arguments["body"].label
    assert body.sources == ["system:llm"]
    assert body.trust is TrustLevel.TRUSTED_SYSTEM
    assert body.sensitivity == [Sensitivity.PUBLIC]
    assert body.transformations == ["llm_proposal"]


def test_argument_from_user_request_gets_user_source():
    call = label_proposal(_send("hi"), REQUEST, [])
    assert "user" in call.arguments["to"].label.sources
    assert "user" not in call.arguments["body"].label.sources


def test_copied_contact_field_keeps_field_level_label():
    alice = _contact_outputs(_CONTACTS[0])
    call = label_proposal(_send("Alice's number is +1-555-0101"), REQUEST, alice)
    body = call.arguments["body"].label
    assert "contacts:c1:phone" in body.sources
    assert body.sensitivity == [Sensitivity.CONTACT_DATA]
    assert "contacts:c1:email" not in body.sources


@pytest.mark.parametrize("spelling", ["555 0101", "(555) 0101", "+1 555 0101", "5550101"])
def test_reformatted_phone_numbers_are_still_attributed(spelling):
    call = label_proposal(_send(f"call {spelling}"), REQUEST, _contact_outputs(_CONTACTS[0]))
    assert "contacts:c1:phone" in call.arguments["body"].label.sources


def test_case_and_spacing_do_not_hide_copied_text():
    call = label_proposal(_send("email: ALICE.NGUYEN@MAIL.EXAMPLE"), REQUEST, _contact_outputs(_CONTACTS[0]))
    assert "contacts:c1:email" in call.arguments["body"].label.sources


def test_untrusted_context_taints_trust_but_not_sensitivity():
    observed = _page_outputs() + _contact_outputs(_CONTACTS[0])
    call = label_proposal(_send("See you there"), REQUEST, observed)
    body = call.arguments["body"].label
    assert body.trust is TrustLevel.DERIVED_UNTRUSTED
    assert "web:events.example/launch" in body.sources
    assert body.sensitivity == [Sensitivity.PUBLIC]   # no contact data copied


def test_extracted_page_text_is_attributed_to_page():
    call = label_proposal(_send("Friday at 7pm"), REQUEST, _page_outputs())
    assert "web:events.example/launch" in call.arguments["body"].label.sources


def test_short_strings_are_not_attributed():
    assert not related("Bob", "Bob Martinez")   # below the minimum match length
    assert related("Martinez", "Bob Martinez")


def test_structured_and_numeric_arguments_are_scanned():
    alice = _contact_outputs(_CONTACTS[0])
    p = ProposedToolCall(tool=ToolName.MESSAGES, operation="send_message",
                         arguments={"to": "+1-555-0102", "body": {"lines": ["hi", 15550101]}})
    assert "contacts:c1:phone" in label_proposal(p, REQUEST, alice).arguments["body"].label.sources


def test_llm_label_constant():
    assert llm_label().sources == ["system:llm"]


# ===========================================================================
# Labeling tool results (tools never label their own output)
# ===========================================================================


def test_browser_results_are_untrusted_external():
    for v in _page_outputs():
        assert v.label.sources == ["web:events.example/launch"]
        assert v.label.trust is TrustLevel.UNTRUSTED_EXTERNAL


def test_contact_results_are_field_level():
    outputs = {k: v for k, v in zip(_CONTACTS[0], _contact_outputs(_CONTACTS[0]))}
    assert outputs["phone"].label.sources == ["contacts:c1:phone"]
    assert outputs["phone"].label.is_sensitive
    assert not outputs["name"].label.is_sensitive
    assert not outputs["id"].label.is_sensitive


def test_contact_result_keys_are_id_dot_field():
    call = ToolCall(tool=ToolName.CONTACTS, operation="list_contacts")
    raw = RawToolResult(status=ToolResultStatus.SUCCESS, data={"contacts": _CONTACTS[:2]})
    keys = set(process_result(call, raw).outputs)
    assert {"c1.phone", "c2.email", "c1.name"} <= keys


@pytest.mark.parametrize(
    "tool,op,data",
    [
        (ToolName.BROWSER, "open_page", {"text": "no page id"}),
        (ToolName.CONTACTS, "get_contact", {"records": []}),
        (ToolName.CONTACTS, "get_contact", {"contacts": [{"name": "no id"}]}),
        (ToolName.CONTACTS, "get_contact", {"contacts": [], "extra": 1}),
    ],
)
def test_malformed_tool_output_is_rejected(tool, op, data):
    with pytest.raises(ValueError):
        process_result(ToolCall(tool=tool, operation=op), RawToolResult(status=ToolResultStatus.SUCCESS, data=data))


def test_error_results_pass_through_without_outputs():
    call = ToolCall(tool=ToolName.BROWSER, operation="open_page")
    r = process_result(call, RawToolResult(status=ToolResultStatus.ERROR, error="404"))
    assert r.status is ToolResultStatus.ERROR and r.outputs == {} and r.error == "404"


def test_tools_cannot_report_blocked():
    from pydantic import ValidationError
    with pytest.raises(ValidationError):
        RawToolResult(status=ToolResultStatus.BLOCKED, error="nope")


# --- digit-run matching (label_proposal provenance) ------------------------------


def test_related_matches_reformatted_phone_among_other_digits():
    from app.security.taint_engine import related
    assert related("Reunion Saturday 5pm. Dana: 555.0104", "+1-555-0104")    # no country code, other digits
    assert related("call (555) 0104 at 7", "+1-555-0104")
    assert not related("Reunion Saturday 5pm, room 0104", "+1-555-0104")     # 4 digits are not a phone
