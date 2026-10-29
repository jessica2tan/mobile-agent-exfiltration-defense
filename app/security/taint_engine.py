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
from typing import Callable, Iterable, Union

from app.security.models import (
    UNTRUSTED_LEVELS,
    LabeledValue,
    Sensitivity,
    TaintLabel,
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
