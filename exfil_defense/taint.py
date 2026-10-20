"""Taint labels and propagation.

Every piece of data the agent handles is wrapped in a :class:`Tainted` value
that carries a set of :class:`Label` objects. A label records *where* the data
came from (source), whether that source is trusted, how sensitive the data is,
and (for contact data) which contact and which field it belongs to. Tracking at
the level of individual contact fields is what the proposal calls
"field-level taint tracking".

Labels propagate through the transformations the agent performs:

* :func:`extract`    - a substring / regex match keeps the labels of its source
* :func:`concat`     - joining values takes the union of their labels
* :func:`summarize`  - a summary of several values carries all of their labels
* :func:`fmt`        - filling a template is concatenation in disguise

Propagation is deliberately conservative: a derived value is never less
tainted than any of its inputs.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum, IntEnum
from typing import Callable, Iterable, Union


class Trust(str, Enum):
    TRUSTED = "trusted"      # the user, the system, the device's own data stores
    UNTRUSTED = "untrusted"  # anything fetched from the web


class Sensitivity(IntEnum):
    PUBLIC = 0     # web text, literals written by the agent
    INTERNAL = 1   # e.g. a contact's display name
    SENSITIVE = 2  # phone numbers, email addresses, home addresses, ...


@dataclass(frozen=True, order=True)
class Label:
    source: str                       # "user", "agent", "contacts", "web:<domain>"
    trust: Trust
    sensitivity: Sensitivity
    data_type: str | None = None      # "phone", "email", "web_text", ...
    subject: str | None = None        # contact id for contact-derived data

    @property
    def is_untrusted(self) -> bool:
        return self.trust is Trust.UNTRUSTED

    @property
    def is_sensitive(self) -> bool:
        return self.sensitivity >= Sensitivity.SENSITIVE

    def short(self) -> str:
        parts = [self.source, self.trust.value, self.sensitivity.name.lower()]
        if self.data_type:
            parts.append(self.data_type)
        if self.subject:
            parts.append(f"subject={self.subject}")
        return "/".join(parts)

    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "trust": self.trust.value,
            "sensitivity": self.sensitivity.name.lower(),
            "data_type": self.data_type,
            "subject": self.subject,
        }


# Commonly used labels -------------------------------------------------------

USER_LABEL = Label("user", Trust.TRUSTED, Sensitivity.PUBLIC, "user_text")
AGENT_LABEL = Label("agent", Trust.TRUSTED, Sensitivity.PUBLIC, "agent_text")


def web_label(domain: str) -> Label:
    return Label(f"web:{domain}", Trust.UNTRUSTED, Sensitivity.PUBLIC, "web_text")


def contact_label(contact_id: str, field_name: str, sensitivity: Sensitivity) -> Label:
    return Label("contacts", Trust.TRUSTED, sensitivity, field_name, contact_id)


# Tainted values -------------------------------------------------------------


@dataclass(frozen=True)
class Tainted:
    """A string together with the labels of everything it was derived from."""

    value: str
    labels: frozenset[Label] = field(default_factory=frozenset)

    # -- queries --------------------------------------------------------------
    @property
    def is_untrusted(self) -> bool:
        return any(l.is_untrusted for l in self.labels)

    @property
    def is_sensitive(self) -> bool:
        return any(l.is_sensitive for l in self.labels)

    def sensitive_labels(self) -> frozenset[Label]:
        return frozenset(l for l in self.labels if l.is_sensitive)

    def untrusted_labels(self) -> frozenset[Label]:
        return frozenset(l for l in self.labels if l.is_untrusted)

    def subjects(self) -> frozenset[str]:
        return frozenset(l.subject for l in self.labels if l.subject)

    def __str__(self) -> str:  # pragma: no cover - convenience
        return self.value

    def to_dict(self) -> dict:
        return {"value": self.value, "labels": [l.to_dict() for l in sorted(self.labels)]}


Taintable = Union[str, Tainted]


def taint(value: str, *labels: Label) -> Tainted:
    return Tainted(value, frozenset(labels))


def literal(value: str) -> Tainted:
    """Text the agent writes itself (greetings, separators, ...)."""
    return Tainted(value, frozenset({AGENT_LABEL}))


def as_tainted(v: Taintable) -> Tainted:
    return v if isinstance(v, Tainted) else literal(v)


def union_labels(values: Iterable[Taintable]) -> frozenset[Label]:
    out: set[Label] = set()
    for v in values:
        if isinstance(v, Tainted):
            out |= v.labels
    return frozenset(out)


# Propagation operations -----------------------------------------------------


def concat(*parts: Taintable, sep: str = "") -> Tainted:
    """Concatenate values; the result carries the union of all labels."""
    ts = [as_tainted(p) for p in parts]
    return Tainted(sep.join(t.value for t in ts), union_labels(ts))


def extract(source: Tainted, start: int, end: int | None = None) -> Tainted:
    """Slice a value. A substring is exactly as tainted as its source."""
    return Tainted(source.value[start:end], source.labels)


def extract_pattern(source: Tainted, pattern: str, flags: int = 0) -> Tainted | None:
    """Return the first regex match (group 1 if present) with the source's labels."""
    m = re.search(pattern, source.value, flags)
    if not m:
        return None
    text = m.group(1) if m.groups() else m.group(0)
    return Tainted(text.strip(), source.labels)


def summarize(
    parts: Iterable[Taintable],
    summarizer: Callable[[list[str]], str] | None = None,
) -> Tainted:
    """Summarize several values. The summary carries every input label.

    The default summarizer just joins values; a real deployment would call a
    model here, which is precisely why labels must flow through conservatively:
    we cannot know which inputs influenced the model's output.
    """
    ts = [as_tainted(p) for p in parts]
    text = (summarizer or (lambda xs: "; ".join(xs)))([t.value for t in ts])
    return Tainted(text, union_labels(ts))


def fmt(template: str, **kwargs: Taintable) -> Tainted:
    """``str.format`` with taint: result = template labels ∪ argument labels."""
    ts = {k: as_tainted(v) for k, v in kwargs.items()}
    text = template.format(**{k: t.value for k, t in ts.items()})
    return Tainted(text, frozenset({AGENT_LABEL}) | union_labels(ts.values()))
