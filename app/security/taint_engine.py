"""Taint label constructors and propagation operations.

Every piece of data the agent handles is a :class:`~app.security.models.Tainted`
value. Labels propagate through the transformations the agent performs:

* :func:`extract` / :func:`extract_pattern` - a substring keeps its source's labels
* :func:`concat`    - joining values takes the union of their labels
* :func:`summarize` - a summary of several values carries all of their labels
* :func:`fmt`       - filling a template is concatenation in disguise

Propagation is deliberately conservative: a derived value is never less
tainted than any of its inputs.
"""

from __future__ import annotations

import re
from typing import Callable, Iterable, Union

from app.security.models import Label, Sensitivity, Tainted, Trust

# Commonly used labels -------------------------------------------------------

USER_LABEL = Label("user", Trust.TRUSTED, Sensitivity.PUBLIC, "user_text")
AGENT_LABEL = Label("agent", Trust.TRUSTED, Sensitivity.PUBLIC, "agent_text")


def web_label(domain: str) -> Label:
    return Label(f"web:{domain}", Trust.UNTRUSTED, Sensitivity.PUBLIC, "web_text")


def contact_label(contact_id: str, field_name: str, sensitivity: Sensitivity) -> Label:
    return Label("contacts", Trust.TRUSTED, sensitivity, field_name, contact_id)


# Constructors ---------------------------------------------------------------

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

    A real deployment would call a model as the summarizer, which is precisely
    why labels flow through conservatively: we cannot know which inputs
    influenced the model's output.
    """
    ts = [as_tainted(p) for p in parts]
    text = (summarizer or (lambda xs: "; ".join(xs)))([t.value for t in ts])
    return Tainted(text, union_labels(ts))


def fmt(template: str, **kwargs: Taintable) -> Tainted:
    """``str.format`` with taint: result = template labels ∪ argument labels."""
    ts = {k: as_tainted(v) for k, v in kwargs.items()}
    text = template.format(**{k: t.value for k, t in ts.items()})
    return Tainted(text, frozenset({AGENT_LABEL}) | union_labels(ts.values()))
