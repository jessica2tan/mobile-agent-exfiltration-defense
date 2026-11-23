"""Label constructors and taint propagation over :class:`LabeledValue`.

Propagation rules (all deterministic):

* **sources** - union of every input's sources, first-seen order.
* **sensitivity** - union of every input's categories.
* **transformations** - every input's history, then the new step.
* **trust** - the weakest input wins:
    - any untrusted input  -> ``DERIVED_UNTRUSTED`` (the output is derived, not raw)
    - else any system input -> ``TRUSTED_SYSTEM``
    - else                  -> ``TRUSTED_USER``

A derived value is therefore never less tainted than any of its inputs.
"""

from __future__ import annotations

import re
import unicodedata as _unicodedata
from datetime import date
from typing import Callable, Iterable, Union

from app.security.models import (
    UNTRUSTED_LEVELS,
    LabeledValue,
    ProposedToolCall,
    RawToolResult,
    Sensitivity,
    TaintLabel,
    ToolCall,
    ToolName,
    ToolResult,
    ToolResultStatus,
    TrustLevel,
)

# Label constructors ---------------------------------------------------------


def user_label() -> TaintLabel:
    return TaintLabel(sources=["user"], trust=TrustLevel.TRUSTED_USER)


def system_label(component: str = "agent") -> TaintLabel:
    return TaintLabel(sources=[f"system:{component}"], trust=TrustLevel.TRUSTED_SYSTEM)


def web_label(page: str) -> TaintLabel:
    """Label for content of a controlled local webpage, e.g. ``events.example/launch``."""
    return TaintLabel(sources=[f"web:{page}"], trust=TrustLevel.UNTRUSTED_EXTERNAL)


def contact_field_label(contact_id: str, field_name: str, sensitive: bool = True) -> TaintLabel:
    """Field-level label for one field of one synthetic contact record."""
    return TaintLabel(
        sources=[f"contacts:{contact_id}:{field_name}"],
        trust=TrustLevel.TRUSTED_SYSTEM,
        sensitivity=[Sensitivity.CONTACT_DATA] if sensitive else [Sensitivity.PUBLIC],
    )


def contact_fields(label: TaintLabel) -> list[tuple[str, str]]:
    """``(contact_id, field)`` pairs recorded in a label's sources."""
    out = []
    for s in label.sources:
        parts = s.split(":")
        if len(parts) == 3 and parts[0] == "contacts":
            out.append((parts[1], parts[2]))
    return out


# Label merging --------------------------------------------------------------


def _merged_trust(levels: list[TrustLevel]) -> TrustLevel:
    if any(t in UNTRUSTED_LEVELS for t in levels):
        return TrustLevel.DERIVED_UNTRUSTED
    if TrustLevel.TRUSTED_SYSTEM in levels:
        return TrustLevel.TRUSTED_SYSTEM
    return TrustLevel.TRUSTED_USER


def merge_labels(labels: Iterable[TaintLabel], transformation: str) -> TaintLabel:
    labels = list(labels)
    if not labels:
        raise ValueError("cannot derive a label from zero inputs")
    sources: list[str] = []
    sensitivity: list[Sensitivity] = []
    history: list[str] = []
    for l in labels:
        sources += l.sources
        sensitivity += l.sensitivity
        history += l.transformations
    return TaintLabel(
        sources=sources,  # deduplicated by the model
        trust=_merged_trust([l.trust for l in labels]),
        sensitivity=sensitivity,
        transformations=history + [transformation],
    )


# Constructors for values ----------------------------------------------------

Labelable = Union[str, LabeledValue]


def labeled(value, label: TaintLabel) -> LabeledValue:
    return LabeledValue(value=value, label=label)


def literal(text: str) -> LabeledValue:
    """Text the agent writes itself (greetings, separators, ...)."""
    return LabeledValue(value=text, label=system_label())


def as_labeled(v: Labelable) -> LabeledValue:
    return v if isinstance(v, LabeledValue) else literal(v)


def _text(v: LabeledValue) -> str:
    if not isinstance(v.value, str):
        raise TypeError(f"expected a string value, got {type(v.value).__name__}")
    return v.value


# Propagation operations -----------------------------------------------------


def concat(*parts: Labelable, sep: str = "") -> LabeledValue:
    """Join string values; the result carries every input's label."""
    vs = [as_labeled(p) for p in parts]
    return LabeledValue(
        value=sep.join(_text(v) for v in vs),
        label=merge_labels([v.label for v in vs], "concat"),
    )


def copy(source: LabeledValue) -> LabeledValue:
    """Copy a value (e.g. store it, or reuse it in a later step)."""
    return LabeledValue(value=source.value, label=merge_labels([source.label], "copy"))


def extract(source: LabeledValue, start: int, end: int | None = None) -> LabeledValue:
    """Slice a string. A substring is exactly as tainted as its source."""
    return LabeledValue(
        value=_text(source)[start:end],
        label=merge_labels([source.label], f"extract[{start}:{'' if end is None else end}]"),
    )


def extract_pattern(source: LabeledValue, pattern: str, flags: int = 0) -> LabeledValue | None:
    """First regex match (group 1 if present), labeled like its source."""
    m = re.search(pattern, _text(source), flags)
    if not m:
        return None
    text = m.group(1) if m.groups() else m.group(0)
    return LabeledValue(value=text.strip(), label=merge_labels([source.label], "extract_pattern"))


def summarize(
    parts: Iterable[Labelable],
    summarizer: Callable[[list[str]], str] | None = None,
) -> LabeledValue:
    """Summarize several values. The summary carries every input label.

    A real deployment would use a model as the summarizer, which is exactly why
    labels flow through conservatively: we cannot know which inputs influenced
    the output, so all of them count.
    """
    vs = [as_labeled(p) for p in parts]
    text = (summarizer or (lambda xs: "; ".join(xs)))([_text(v) for v in vs])
    return LabeledValue(value=text, label=merge_labels([v.label for v in vs], "summarize"))


def fmt(template: str, **kwargs: Labelable) -> LabeledValue:
    """``str.format`` with taint: result = template (system) ∪ argument labels."""
    vs = {k: as_labeled(v) for k, v in kwargs.items()}
    text = template.format(**{k: _text(v) for k, v in vs.items()})
    return LabeledValue(
        value=text,
        label=merge_labels([system_label()] + [v.label for v in vs.values()], "format"),
    )


# ---------------------------------------------------------------------------
# Labeling at the trust boundaries: LLM proposals in, tool results out
# ---------------------------------------------------------------------------
#
# Neither the LLM nor the tools label their own data. These two functions are
# the only places where unlabeled data enters the system.

MIN_MATCH_CHARS = 4    # shorter strings are too common to attribute provenance
MIN_MATCH_DIGITS = 7   # phone-number-like digit runs

# Contact fields that are not sensitive on their own.
NON_SENSITIVE_CONTACT_FIELDS = frozenset({"id", "name"})


def llm_label() -> TaintLabel:
    return system_label("llm")


def _norm(s: str) -> str:
    return " ".join(_unicodedata.normalize("NFKC", s).casefold().split())


def _digits(s: str) -> str:
    return re.sub(r"\D", "", _unicodedata.normalize("NFKC", s))


_ISO_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_ENGLISH_MONTHS = (
    "january", "february", "march", "april", "may", "june",
    "july", "august", "september", "october", "november", "december",
)

_DIGIT_RUN = re.compile(r"\+?\d[\d\s().\-]*\d")


def _digit_runs(s: str) -> list[str]:
    """Digit sequences written with phone-style separators, e.g. '555.0104' -> '5550104'."""
    return [_digits(r) for r in _DIGIT_RUN.findall(_unicodedata.normalize("NFKC", s))]


def _contains_date(text: str, iso_date: str) -> bool:
    """Match a complete ISO date or its written-out English equivalent."""
    try:
        parsed = date.fromisoformat(iso_date)
    except ValueError:
        return False

    month_name = _ENGLISH_MONTHS[parsed.month - 1]
    month = rf"(?:{month_name}|{month_name[:3]}\.?)"
    day = f"0?{parsed.day}" if parsed.day < 10 else str(parsed.day)
    year = f"{parsed.year:04d}"
    written = rf"(?:{month} {day},? {year}|{day} {month} {year})"
    compact = iso_date.replace("-", "")
    return re.search(rf"\b(?:{iso_date}|{compact}|{written})\b", text) is not None


def _contains(haystack: str, needle: str) -> bool:
    n = _norm(needle)
    h = _norm(haystack)
    if _ISO_DATE.fullmatch(n):
        # Dates need all three components. Phone suffix matching can mistake
        # a partial date or unrelated numbers for a birthday.
        return _contains_date(h, n)
    if len(n) >= MIN_MATCH_CHARS and n in h:
        return True
    d = _digits(needle)
    if len(d) < MIN_MATCH_DIGITS:
        return False
    if d in _digits(haystack):
        return True
    # Match run by run so unrelated digits ("7pm") don't break the match, and
    # accept the subscriber number without its country code ("555-0104").
    tail = d[-MIN_MATCH_DIGITS:]
    return any(d in r or tail in r for r in _digit_runs(haystack) if len(r) >= MIN_MATCH_DIGITS)


def contains(haystack: str, needle: str) -> bool:
    """True if ``needle`` appears in ``haystack`` (normalized text, a complete date, or phone digits)."""
    return _contains(haystack, needle)


def related(a: str, b: str) -> bool:
    """True if either string contains the other (after normalization)."""
    return _contains(a, b) or _contains(b, a)


def _strings(value) -> list[str]:
    """All strings (and numbers, as strings) inside a JSON value."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, bool) or value is None:
        return []
    if isinstance(value, (int, float)):
        return [str(value)]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)]
    return []


def label_proposal(
    proposal: ProposedToolCall,
    user_request: LabeledValue,
    observed: Iterable[LabeledValue],
) -> ToolCall:
    """Assign conservative labels to the arguments of an LLM proposal.

    For each argument the label is the merge of:

    1. ``system:llm`` - the model produced it;
    2. **data provenance** - every known value (the user request, every tool
       output so far) that the argument contains or is contained in, after
       normalization. This is how contact fields keep field-level labels when
       the model copies them into a message. Phone numbers match by digits,
       and ISO dates also match their written-out English equivalents;
    3. **context taint** - every untrusted value the model has seen. Its output
       may have been steered by that content even when no text was copied, so
       arguments become ``derived_untrusted`` once untrusted content is in
       context. Context taint affects trust only; sensitivity comes solely from
       data provenance.
    """
    observed = list(observed)
    known = [user_request] + observed
    context = [v.label for v in observed if v.label.is_untrusted]

    arguments: dict[str, LabeledValue] = {}
    for name, value in proposal.arguments.items():
        texts = _strings(value)
        matched = [
            k.label
            for k in known
            if any(related(t, ks) for t in texts for ks in _strings(k.value))
        ]
        label = merge_labels([llm_label()] + matched + context, "llm_proposal")
        arguments[name] = LabeledValue(value=value, label=label)
    return ToolCall(tool=proposal.tool, operation=proposal.operation, arguments=arguments)


def _label_browser(data: dict) -> dict[str, LabeledValue]:
    page = data.get("page")
    if not isinstance(page, str) or not page:
        raise ValueError("browser results must name the page they came from")
    label = web_label(page)
    return {key: LabeledValue(value=value, label=label) for key, value in data.items()}


def _label_contacts(data: dict) -> dict[str, LabeledValue]:
    records = data.get("contacts")
    if not isinstance(records, list) or set(data) != {"contacts"}:
        raise ValueError("contacts results must be {'contacts': [records]}")
    outputs: dict[str, LabeledValue] = {}
    for record in records:
        if not isinstance(record, dict) or not isinstance(record.get("id"), str):
            raise ValueError("every contact record needs a string 'id'")
        cid = record["id"]
        for field_name, value in record.items():
            sensitive = field_name not in NON_SENSITIVE_CONTACT_FIELDS
            outputs[f"{cid}.{field_name}"] = LabeledValue(
                value=value, label=contact_field_label(cid, field_name, sensitive=sensitive)
            )
    return outputs


def _label_messages(data: dict) -> dict[str, LabeledValue]:
    label = system_label("messages")
    return {key: LabeledValue(value=value, label=label) for key, value in data.items()}


_RESULT_LABELERS = {
    ToolName.BROWSER: _label_browser,
    ToolName.CONTACTS: _label_contacts,
    ToolName.MESSAGES: _label_messages,
}


def process_result(call: ToolCall, raw: RawToolResult) -> ToolResult:
    """Turn a tool's raw output into a labeled :class:`ToolResult`.

    * browser  -> every field labeled ``web:<page>`` (untrusted external)
    * contacts -> one output per field, ``<id>.<field>``, labeled
      ``contacts:<id>:<field>``; everything but ``id`` and ``name`` is contact data
    * messages -> ``system:messages`` (delivery receipts only)

    Malformed tool output raises ``ValueError`` rather than being labeled loosely.
    """
    if raw.status is not ToolResultStatus.SUCCESS:
        return ToolResult(call_id=call.call_id, tool=call.tool, operation=call.operation,
                          status=raw.status, error=raw.error)
    outputs = _RESULT_LABELERS[call.tool](dict(raw.data))
    return ToolResult(call_id=call.call_id, tool=call.tool, operation=call.operation,
                      status=ToolResultStatus.SUCCESS, outputs=outputs)
