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
