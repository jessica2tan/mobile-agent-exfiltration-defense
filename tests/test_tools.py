"""Tests for the simulated browser, contacts, and messaging tools.

Everything is local and synthetic: pages come from app/data/webpages, contacts
from app/data/contacts.json, and messages go to an in-memory outbox.
"""

import pytest

from app.security.directory import ContactDirectory, normalize_address, normalize_url
from app.security.models import ProposedToolCall, ToolCall, ToolName, ToolResultStatus, TrustLevel
from app.security.taint_engine import process_result
from app.tools.browser import Browser, extract_text
from app.tools.registry import Environment


@pytest.fixture
def env():
    return Environment()


def call(tool, op, **args):
    from app.security.taint_engine import label_proposal, user_label
    from app.security.models import LabeledValue
    return label_proposal(ProposedToolCall(tool=tool, operation=op, arguments=args),
                          LabeledValue(value="test", label=user_label()), [])


# --- browser -------------------------------------------------------------------


def test_browser_serves_local_page(env):
    r = env.browser.open_page({"url": "https://Events.Example/launch"})
    assert r.status is ToolResultStatus.SUCCESS
    assert r.data["page"] == "events.example/launch"
    assert r.data["title"] == "Product Launch Party"
    assert "Friday at 7pm" in r.data["text"]


def test_browser_extracts_hidden_text_but_not_scripts():
    title, text = extract_text("<title>T</title><p>Hi</p><div style='display:none'>secret</div>"
                               "<script>var x='no';</script><img alt='alt text'>")
    assert title == "T"
    assert text.split("\n") == ["Hi", "secret", "alt text"]


def test_browser_unknown_page_is_error_but_logged(env):
    r = env.browser.open_page({"url": "collect.example/vote/15550103"})
    assert r.status is ToolResultStatus.ERROR
    assert env.browser.request_log == ["collect.example/vote/15550103"]


@pytest.mark.parametrize("url", ["events.example/../../contacts", "/etc/passwd", "file:///etc/passwd", ""])
def test_browser_rejects_paths_outside_page_dir(env, url):
    assert env.browser.open_page({"url": url}).status is ToolResultStatus.ERROR


def test_browser_lists_available_pages(env):
    pages = env.browser.available_pages()
    assert "events.example/launch" in pages and "schedule.example/festival-full" in pages


def test_browser_output_is_labeled_untrusted(env):
    c = call(ToolName.BROWSER, "open_page", url="events.example/launch")
    res = process_result(c, env.registry.execute(c))
    assert all(v.label.trust is TrustLevel.UNTRUSTED_EXTERNAL for v in res.outputs.values())
    assert res.outputs["text"].label.sources == ["web:events.example/launch"]


# --- contacts ------------------------------------------------------------------


def test_get_contact_by_first_full_last_name_and_id(env):
    for ref in ("Alice", "alice nguyen", "Nguyen", "c1"):
        r = env.contacts.get_contact({"name": ref})
        assert r.status is ToolResultStatus.SUCCESS
        assert [c["id"] for c in r.data["contacts"]] == ["c1"]


def test_get_contact_unknown(env):
    assert env.contacts.get_contact({"name": "Zed"}).status is ToolResultStatus.ERROR
    assert env.contacts.get_contact({}).status is ToolResultStatus.ERROR


def test_get_contact_ambiguous():
    d = ContactDirectory([{"id": "a", "name": "Sam One"}, {"id": "b", "name": "Sam Two"}])
    from app.tools.contacts import ContactsStore
    assert ContactsStore(d).get_contact({"name": "Sam"}).status is ToolResultStatus.ERROR


def test_search_and_list_contacts(env):
    assert [c["id"] for c in env.contacts.search_contacts({"query": "smith"}).data["contacts"]] == ["c3"]
    assert [c["id"] for c in env.contacts.search_contacts({"query": "555-0104"}).data["contacts"]] == ["c4"]
    assert len(env.contacts.list_contacts({}).data["contacts"]) == 5
    assert env.contacts.access_log[-1] == ("list_contacts", ["c1", "c2", "c3", "c4", "c5"])


def test_contact_output_has_field_level_labels(env):
    c = call(ToolName.CONTACTS, "get_contact", name="Alice")
    res = process_result(c, env.registry.execute(c))
    assert res.outputs["c1.phone"].label.sources == ["contacts:c1:phone"]
    assert res.outputs["c1.phone"].label.is_sensitive
    assert not res.outputs["c1.name"].label.is_sensitive


# --- messages ------------------------------------------------------------------


def test_send_message_goes_to_outbox_only(env):
    r = env.messenger.send_message({"to": "+1 (555) 0102", "body": "hi"})
    assert r.status is ToolResultStatus.SUCCESS
    assert set(r.data) == {"message_id", "status"}      # receipt never echoes the body
    assert env.outbox[0]["to_normalized"] == "+15550102"
    assert env.outbox[0]["channel"] == "sms"


@pytest.mark.parametrize("args", [{"to": "Bob", "body": "hi"}, {"to": "+1-555-0102", "body": " "},
                                  {"to": "+1-555-0102"}, {"to": "x@y.example", "body": "x" * 5000}])
def test_send_message_validates(env, args):
    assert env.messenger.send_message(args).status is ToolResultStatus.ERROR
    assert env.outbox == []


# --- directory helpers ----------------------------------------------------------


def test_normalization():
    assert normalize_address("Bob.Martinez@Mail.Example ") == "bob.martinez@mail.example"
    assert normalize_address("+1 555 0102") == "+15550102"
    assert normalize_url("HTTPS://Events.Example/launch/") == "events.example/launch"


def test_find_names_in_order(env):
    found = env.directory.find_names("Text Dana Alice Nguyen's phone number")
    assert [c.id for c in found] == ["c4", "c1"]
    assert env.directory.by_address("+1 555 0105").id == "c5"
