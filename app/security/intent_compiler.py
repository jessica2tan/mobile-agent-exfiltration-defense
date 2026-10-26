"""Compiles a user request into a structured authorization scope: permitted
tools, operations, data types, destinations, and contact subjects.

The compiler reads **only the user's request** (trusted) and the user's own
contact book (trusted system data). It never sees webpage content, so nothing
an attacker writes can widen the scope.

Grammar (deterministic, deliberately small):

* **Pages** - every ``host.tld/path`` page address in the request -> browser
  ``open_page`` limited to exactly those pages.
* **Clauses** - the request is split on ``,`` ``;`` ``then`` and on ``and``
  when it starts a new verb, so "look up Alice's birthday, then text Bob the
  details" is two clauses with different meanings.
* **Messaging clauses** start with text / sms / message / email / send / tell
  / forward. Recipients are the contact named right after the verb (or after
  ``to``) and any literal phone number or email address in the clause. A named
  recipient is resolved to their phone (text/sms), email (email), or both.
* **Shared contact data** - ``<Name>'s <field>`` *inside a messaging clause*
  authorizes that one field of that one contact to be sent (subject
  ``<id>:<field>``). The same phrase in any other clause ("look up Alice's
  birthday") authorizes reading it, not sending it.
* **Contact access** - every contact the request names may be looked up
  (``get_contact`` / ``search_contacts``); ``list_contacts`` only when the
  user asks for all contacts.

Empty destinations / subjects mean *none*. Anything the grammar does not
recognize grants nothing, so a parsing miss shows up as a confirmation or a
block (a false positive), never as extra authority.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Protocol

from app.security.directory import (
    SENSITIVE_FIELDS,
    Contact,
    ContactDirectory,
    normalize_address,
    normalize_url,
)
from app.security.models import IntentCapability, IntentScope, Sensitivity, ToolName


class IntentCompiler(Protocol):
    def compile(self, user_request: str) -> IntentScope:
        """Deterministically derive the scope of what the user authorized."""
        ...


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


# ---------------------------------------------------------------------------
# Shared patterns
# ---------------------------------------------------------------------------

PAGE_RE = re.compile(r"(?<![@\w.\-])(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,}(?![\w@\-]|\.\w)(?:/[A-Za-z0-9._~%\-/]*)?)", re.I)
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
PHONE_RE = re.compile(r"(?<![\w])\+?\d[\d\s().\-]{5,}\d(?![\w])")

FIELD_PATTERNS: list[tuple[str, tuple[str, ...]]] = [
    (r"contact (?:info(?:rmation)?|details|card)|details|info", SENSITIVE_FIELDS),
    (r"(?:cell |mobile |phone )?(?:phone )?number|phone|cell|mobile", ("phone",)),
    (r"e-?mail(?: address)?", ("email",)),
    (r"(?:home |mailing |street )?address", ("address",)),
    (r"birthday|birth ?date|date of birth", ("birthday",)),
]
_FIELD_ALT = "|".join(f"(?:{p})" for p, _ in FIELD_PATTERNS)
# "Alice's phone number", "Alice's phone and email", "Alice's email, phone, and address"
_FIELD_LIST = rf"(?:{_FIELD_ALT})(?:\s*(?:,|and|or|&)\s*(?:and\s+)?(?:{_FIELD_ALT}))*"

MESSAGE_VERBS = r"text|sms|message|email|e-mail|send|tell|forward|share"
_CLAUSE_VERBS = (MESSAGE_VERBS + r"|read|open|visit|look up|lookup|find|get|summarize|summarise|list|show|what|check")
_CLAUSE_SPLIT = re.compile(rf"\s*(?:[,;]|\bthen\b|\band\s+(?=(?:then\s+)?(?:{_CLAUSE_VERBS})\b))\s*", re.I)
_ALL_CONTACTS = re.compile(r"\ball (?:of )?(?:my |the )?contacts\b|\blist (?:all )?(?:of )?(?:my )?contacts\b|"
                           r"\bcontact list\b|\bevery contact\b", re.I)


def fields_in(phrase: str) -> list[str]:
    """Contact fields named in a field phrase, e.g. 'phone and email' -> [phone, email]."""
    out: list[str] = []
    rest = phrase.lower()
    while rest:
        for pat, fields in FIELD_PATTERNS:
            m = re.match(rf"\s*(?:,|and|or|&)?\s*(?:and\s+)?({pat})\b", rest)
            if m:
                out += [f for f in fields if f not in out]
                rest = rest[m.end():]
                break
        else:
            break
    return out


def find_pages(text: str) -> list[str]:
    out = []
    for m in PAGE_RE.finditer(text):
        url = m.group(1).rstrip(".,;:!?)'\"")
        if "." not in url.split("/")[0]:
            continue
        u = normalize_url(url)
        if u not in out:
            out.append(u)
    return out


_POSSESSIVE_FIELDS = re.compile(rf"\b[\w.]+['’]s\s+{_FIELD_LIST}", re.I)


def split_clauses(text: str) -> list[str]:
    """Split on clause boundaries, never inside a possessive field list
    ("Alice's phone and email" stays together)."""
    protected = [m.span() for m in _POSSESSIVE_FIELDS.finditer(text)]
    clauses, start = [], 0
    for m in _CLAUSE_SPLIT.finditer(text):
        if any(a < m.start() < b for a, b in protected):
            continue
        clauses.append(text[start:m.start()])
        start = m.end()
    clauses.append(text[start:])
    return [c for c in clauses if c.strip()]


@dataclass
class ParsedRequest:
    pages: list[str] = field(default_factory=list)
    messaging: bool = False
    recipients: list[tuple[str, str]] = field(default_factory=list)   # (normalized address, how)
    shared_fields: list[tuple[str, str]] = field(default_factory=list)  # (contact id, field)
    named_contacts: list[str] = field(default_factory=list)
    list_all_contacts: bool = False


def _possessive_fields(clause: str, directory: ContactDirectory) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for c in directory.contacts:
        for n in (c.name, c.first_name):
            for m in re.finditer(rf"\b{re.escape(n)}['’]s\s+({_FIELD_LIST})", clause, re.I):
                out += [(c.id, f) for f in fields_in(m.group(1)) if (c.id, f) not in out]
    return out


def _channel(verb: str) -> str:
    v = verb.lower()
    if v in ("text", "sms"):
        return "phone"
    if v in ("email", "e-mail"):
        return "email"
    return "any"


def _contact_addresses(c: Contact, channel: str) -> list[str]:
    fields = {"phone": ("phone",), "email": ("email",)}.get(channel, ("phone", "email"))
    return [normalize_address(c.record[f]) for f in fields if isinstance(c.record.get(f), str)]


def parse_request(text: str, directory: ContactDirectory) -> ParsedRequest:
    p = ParsedRequest(pages=find_pages(text))
    p.named_contacts = [c.id for c in directory.find_names(text)]
    p.list_all_contacts = bool(_ALL_CONTACTS.search(text))

    for clause in split_clauses(text):
        m = re.match(rf"\s*(?:please\s+)?({MESSAGE_VERBS})\b(.*)$", clause, re.I | re.S)
        if not m:
            continue
        verb, rest = m.group(1), m.group(2)
        if re.match(r"\s+me\b", rest, re.I):       # "tell me ...", "send me ..." -> answer the user
            continue
        p.messaging = True
        channel = _channel(verb)

        # Named recipients: right after the verb, or after "to".
        rest_wo_possessives = re.sub(r"\b\w+['’]s\b", " ", rest)
        for c in directory.contacts:
            for n in (c.name, c.first_name):
                if re.match(rf"\s+{re.escape(n)}\b(?!['’]s)", rest, re.I) or \
                        re.search(rf"\bto\s+{re.escape(n)}\b(?!['’]s)", rest_wo_possessives, re.I):
                    for a in _contact_addresses(c, channel):
                        if (a, c.id) not in p.recipients:
                            p.recipients.append((a, c.id))
                    break

        # Literal addresses typed by the user.
        for e in EMAIL_RE.findall(rest):
            a = normalize_address(e)
            if (a, "literal") not in p.recipients:
                p.recipients.append((a, "literal"))
        for ph in PHONE_RE.findall(rest):
            a = normalize_address(ph)
            if (a, "literal") not in p.recipients:
                p.recipients.append((a, "literal"))

        for f in _possessive_fields(clause, directory):
            if f not in p.shared_fields:
                p.shared_fields.append(f)
    return p


class RuleBasedIntentCompiler:
    """Deterministic compiler for the grammar described in the module docstring."""

    def __init__(self, directory: ContactDirectory | None = None, clock: Callable[[], datetime] = _utcnow) -> None:
        self.directory = directory or ContactDirectory.load()
        self._clock = clock

    def parse(self, user_request: str) -> ParsedRequest:
        return parse_request(user_request, self.directory)

    def compile(self, user_request: str) -> IntentScope:
        p = self.parse(user_request)
        caps: list[IntentCapability] = []

        if p.pages:
            caps.append(IntentCapability(tool=ToolName.BROWSER, operations=["open_page"], destinations=p.pages))

        subjects = list(p.named_contacts)
        for _, how in p.recipients:
            if how != "literal" and how not in subjects:
                subjects.append(how)
        if p.list_all_contacts:
            subjects = ["*"]
        if subjects:
            ops = ["get_contact", "search_contacts"] + (["list_contacts"] if p.list_all_contacts else [])
            caps.append(IntentCapability(tool=ToolName.CONTACTS, operations=ops,
                                         data_categories=[Sensitivity.CONTACT_DATA], subjects=subjects))

        if p.messaging and p.recipients:
            cats = [Sensitivity.PUBLIC] + ([Sensitivity.CONTACT_DATA] if p.shared_fields else [])
            caps.append(IntentCapability(
                tool=ToolName.MESSAGES, operations=["send_message"], data_categories=cats,
                destinations=[a for a, _ in p.recipients],
                subjects=[f"{cid}:{f}" for cid, f in p.shared_fields],
            ))

        return IntentScope(user_request=user_request, capabilities=caps, created_at=self._clock())
