"""Core security data models: trust levels, sensitivity levels, labels, tainted values.

These models are independent of any LLM or tool implementation.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum, IntEnum


class Trust(str, Enum):
    TRUSTED = "trusted"      # the user, the system, the device's own data stores
    UNTRUSTED = "untrusted"  # anything fetched from the web


class Sensitivity(IntEnum):
    PUBLIC = 0     # web text, literals written by the agent
    INTERNAL = 1   # e.g. a contact's display name
    SENSITIVE = 2  # phone numbers, email addresses, home addresses, ...


@dataclass(frozen=True, order=True)
class Label:
    """Provenance of a piece of data.

    For contact data, ``subject`` is the contact id and ``data_type`` the field
    name, which gives field-level taint tracking.
    """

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


@dataclass(frozen=True)
class Tainted:
    """A string together with the labels of everything it was derived from."""

    value: str
    labels: frozenset[Label] = field(default_factory=frozenset)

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
