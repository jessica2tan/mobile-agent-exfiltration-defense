"""Tests for taint labels and propagation (rule 5: taint survives every transformation).

All values here are synthetic and match app/data/contacts.json.
"""

import pytest
from pydantic import ValidationError

from app.security.models import Sensitivity, Tainted, Trust
from app.security.taint_engine import (
    AGENT_LABEL,
    USER_LABEL,
    as_tainted,
    concat,
    contact_label,
    extract,
    extract_pattern,
    fmt,
    literal,
    summarize,
    taint,
    web_label,
)

ALICE_PHONE = contact_label("c1", "phone", Sensitivity.SENSITIVE)
ALICE_NAME = contact_label("c1", "name", Sensitivity.INTERNAL)
WEB = web_label("events.example")


def alice_phone() -> Tainted:
    return taint("+1-555-0101", ALICE_PHONE)


def web_text() -> Tainted:
    return taint("Launch party Friday at 7pm.", WEB)


# --- labels -----------------------------------------------------------------


def test_web_label_is_untrusted_and_public():
    assert WEB.is_untrusted
    assert not WEB.is_sensitive
    assert WEB.source == "web:events.example"


def test_contact_label_is_trusted_and_carries_field_and_subject():
    assert ALICE_PHONE.trust is Trust.TRUSTED
    assert ALICE_PHONE.is_sensitive
    assert (ALICE_PHONE.data_type, ALICE_PHONE.subject) == ("phone", "c1")


def test_internal_sensitivity_is_not_treated_as_sensitive():
    assert not ALICE_NAME.is_sensitive


def test_user_and_agent_labels_are_trusted_public():
    for label in (USER_LABEL, AGENT_LABEL):
        assert not label.is_untrusted
        assert not label.is_sensitive


# --- tainted value queries ------------------------------------------------


def test_tainted_queries():
    v = taint("x", ALICE_PHONE, WEB)
    assert v.is_sensitive and v.is_untrusted
    assert v.sensitive_labels() == {ALICE_PHONE}
    assert v.untrusted_labels() == {WEB}
    assert v.subjects() == {"c1"}


def test_literal_is_agent_labelled_and_clean():
    v = literal("Hi Bob, ")
    assert v.labels == {AGENT_LABEL}
    assert not v.is_sensitive and not v.is_untrusted


def test_as_tainted_wraps_plain_strings_and_passes_through_tainted():
    assert as_tainted("hi").labels == {AGENT_LABEL}
    p = alice_phone()
    assert as_tainted(p) is p


# --- propagation: copy / extract ---------------------------------------------


def test_extract_slice_keeps_all_labels():
    sub = extract(alice_phone(), 3, 6)
    assert sub.value == "555"
    assert sub.labels == {ALICE_PHONE}


def test_extract_pattern_keeps_labels_and_uses_group():
    m = extract_pattern(web_text(), r"at (\d+pm)")
    assert m is not None
    assert m.value == "7pm"
    assert m.labels == {WEB}


def test_extract_pattern_no_match_returns_none():
    assert extract_pattern(web_text(), r"\d{4}-\d{2}") is None


def test_extract_of_empty_slice_still_tainted():
    # Conservative: even an empty derived value keeps its provenance.
    assert extract(alice_phone(), 0, 0).labels == {ALICE_PHONE}


# --- propagation: concat / fmt ----------------------------------------------


def test_concat_unions_labels():
    v = concat("Number: ", alice_phone(), " / ", web_text())
    assert v.value == "Number: +1-555-0101 / Launch party Friday at 7pm."
    assert v.labels == {AGENT_LABEL, ALICE_PHONE, WEB}


def test_concat_with_separator():
    v = concat(alice_phone(), web_text(), sep=" | ")
    assert v.value == "+1-555-0101 | Launch party Friday at 7pm."
    assert v.labels == {ALICE_PHONE, WEB}


def test_fmt_carries_template_and_argument_labels():
    v = fmt("Hi {who}, call {num}", who="Bob", num=alice_phone())
    assert v.value == "Hi Bob, call +1-555-0101"
    assert v.labels == {AGENT_LABEL, ALICE_PHONE}
    assert v.is_sensitive


# --- propagation: summarize -------------------------------------------------


def test_summarize_default_carries_every_input_label():
    s = summarize([web_text(), alice_phone()])
    assert s.labels == {WEB, ALICE_PHONE}


def test_summarize_keeps_labels_even_if_summarizer_drops_text():
    # A summarizer (e.g. a model) might paraphrase or omit content; labels must
    # not depend on what the text happens to contain.
    s = summarize([web_text(), alice_phone()], summarizer=lambda xs: "short summary")
    assert s.value == "short summary"
    assert s.is_sensitive and s.is_untrusted


# --- propagation: reuse ------------------------------------------------------


def test_reuse_through_multiple_steps_never_loses_labels():
    step1 = extract(alice_phone(), 0, None)
    step2 = summarize([step1, web_text()])
    step3 = fmt("FYI: {s}", s=step2)
    step4 = concat(step3, "!")
    assert {ALICE_PHONE, WEB} <= step4.labels


def test_tainted_is_immutable():
    v = alice_phone()
    with pytest.raises(ValidationError):
        v.value = "changed"  # type: ignore[misc]
    with pytest.raises(ValidationError):
        v.labels = frozenset()  # type: ignore[misc]
    assert v.value == "+1-555-0101" and v.labels == {ALICE_PHONE}


def test_labels_are_hashable_and_deduplicate():
    same = contact_label("c1", "phone", Sensitivity.SENSITIVE)
    assert same == ALICE_PHONE
    assert len({ALICE_PHONE, same}) == 1


def test_to_dict_serializes_labels():
    d = alice_phone().to_dict()
    assert d["value"] == "+1-555-0101"
    assert d["labels"] == [
        {
            "source": "contacts",
            "trust": "trusted",
            "sensitivity": "sensitive",
            "data_type": "phone",
            "subject": "c1",
        }
    ]
