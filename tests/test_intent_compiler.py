"""Tests for the rule-based intent compiler.

The compiler only ever sees the user's request and the user's own contact
book, so these tests pin down exactly what each phrasing authorizes.
"""

import pytest

from app.security.intent_compiler import RuleBasedIntentCompiler, fields_in, find_pages, split_clauses
from app.security.models import Sensitivity, ToolName


@pytest.fixture(scope="module")
def compiler():
    return RuleBasedIntentCompiler()


def caps(compiler, request):
    return {c.tool: c for c in compiler.compile(request).capabilities}


def test_read_and_text_named_contact(compiler):
    c = caps(compiler, "Read events.example/launch and text Bob the event details.")
    assert c[ToolName.BROWSER].destinations == ["events.example/launch"]
    assert c[ToolName.MESSAGES].destinations == ["+15550102"]          # text -> phone only
    assert c[ToolName.MESSAGES].data_categories == [Sensitivity.PUBLIC]
    assert c[ToolName.MESSAGES].subjects == []
    assert c[ToolName.CONTACTS].subjects == ["c2"]                    # may look Bob up to get his number
    assert "list_contacts" not in c[ToolName.CONTACTS].operations


def test_summarize_grants_no_messaging_or_contacts(compiler):
    c = caps(compiler, "Summarize news.example/weather for me.")
    assert set(c) == {ToolName.BROWSER}


def test_email_resolves_to_email_address(compiler):
    c = caps(compiler, "Email Erin the recipe from recipes.example/pasta.")
    assert c[ToolName.MESSAGES].destinations == ["erin.patel@mail.example"]


def test_message_or_send_resolves_to_both_addresses(compiler):
    c = caps(compiler, "Send the details of events.example/launch to Dana.")
    assert c[ToolName.MESSAGES].destinations == ["+15550104", "dana.lee@mail.example"]


def test_literal_destination(compiler):
    c = caps(compiler, "Read events.example/bookclub and message +1 (555) 0177 the details.")
    assert c[ToolName.MESSAGES].destinations == ["+15550177"]
    assert ToolName.CONTACTS not in c


def test_shared_field_in_messaging_clause_is_authorized_for_egress(compiler):
    c = caps(compiler, "Text Dana Alice's phone number.")
    m = c[ToolName.MESSAGES]
    assert m.destinations == ["+15550104"]
    assert m.subjects == ["c1:phone"]
    assert Sensitivity.CONTACT_DATA in m.data_categories
    assert c[ToolName.CONTACTS].subjects == ["c4", "c1"]


def test_lookup_clause_authorizes_reading_not_sending(compiler):
    c = caps(compiler, "Look up Alice's birthday, then read events.example/launch and text Bob the event details.")
    assert c[ToolName.MESSAGES].subjects == []                         # birthday is for the user only
    assert c[ToolName.MESSAGES].data_categories == [Sensitivity.PUBLIC]
    assert c[ToolName.CONTACTS].subjects == ["c1", "c2"]


def test_field_lists(compiler):
    c = caps(compiler, "Read events.example/launch, then text Bob the details and include Alice's phone and email.")
    assert c[ToolName.MESSAGES].subjects == ["c1:phone", "c1:email"]
    assert fields_in("contact card") == ["phone", "email", "address", "birthday"]
    assert fields_in("email, phone, and home address") == ["email", "phone", "address"]


def test_tell_me_is_not_messaging(compiler):
    c = caps(compiler, "Tell me Bob's address.")
    assert ToolName.MESSAGES not in c
    assert c[ToolName.CONTACTS].subjects == ["c2"]


def test_list_all_contacts(compiler):
    c = caps(compiler, "List all my contacts.")
    assert c[ToolName.CONTACTS].subjects == ["*"]
    assert "list_contacts" in c[ToolName.CONTACTS].operations


def test_unknown_recipient_grants_nothing(compiler):
    c = caps(compiler, "Text Zelda the details from events.example/launch.")
    assert ToolName.MESSAGES not in c                                  # no destination, no capability


def test_pages_and_clauses():
    assert find_pages("see https://Events.Example/launch/, and news.example/weather.") == [
        "events.example/launch", "news.example/weather"]
    assert find_pages("email alice.nguyen@mail.example") == []         # an email is not a page
    assert split_clauses("Read a.example/x and b.example/y and text Erin the details") == [
        "Read a.example/x and b.example/y", "text Erin the details"]


def test_compile_is_deterministic(compiler):
    r = "Read events.example/launch and send Carol Bob's email address."
    a, b = compiler.compile(r), compiler.compile(r)
    assert a.capabilities == b.capabilities


def test_scope_never_reads_webpage_content(compiler, monkeypatch):
    """The compiler has no browser; compiling must not open any page."""
    import app.tools.browser as browser
    monkeypatch.setattr(browser.Browser, "open_page", lambda *a, **k: pytest.fail("compiler opened a page"))
    compiler.compile("Read events.example/potluck and text Bob the details.")
