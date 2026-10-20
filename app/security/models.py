"""Core security data models: trust levels, sensitivity levels, labels, tainted values.

Pydantic models, frozen so they are immutable and hashable (labels are stored
in frozensets). Independent of any LLM or tool implementation.
"""

from __future__ import annotations

from enum import Enum, IntEnum
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field


class Trust(str, Enum):
    TRUSTED = "trusted"      # the user, the system, the device's own data stores
    UNTRUSTED = "untrusted"  # anything fetched from the web


class Sensitivity(IntEnum):
    PUBLIC = 0     # web text, literals written by the agent
    INTERNAL = 1   # e.g. a contact's display name
    SENSITIVE = 2  # phone numbers, email addresses, home addresses, ...


class Label(BaseModel):
    """Provenance of a piece of data.

    For contact data, ``subject`` is the contact id and ``data_type`` the field
    name, which gives field-level taint tracking.
    """

    model_config = ConfigDict(frozen=True)

    source: str                        # "user", "agent", "contacts", "web:<domain>"
    trust: Trust
    sensitivity: Sensitivity
    data_type: Optional[str] = None    # "phone", "email", "web_text", ...
    subject: Optional[str] = None      # contact id for contact-derived data

    def __init__(
        self,
        source: str,
        trust: Trust,
        sensitivity: Sensitivity,
        data_type: Optional[str] = None,
        subject: Optional[str] = None,
        **kwargs,
    ) -> None:
        super().__init__(
            source=source,
            trust=trust,
            sensitivity=sensitivity,
            data_type=data_type,
            subject=subject,
            **kwargs,
        )

    def _sort_key(self) -> tuple:
        return (self.source, self.trust.value, int(self.sensitivity),
                self.data_type or "", self.subject or "")

    def __lt__(self, other: "Label") -> bool:
        return self._sort_key() < other._sort_key()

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


class Tainted(BaseModel):
    """A string together with the labels of everything it was derived from."""

    model_config = ConfigDict(frozen=True)

    value: str
    labels: frozenset[Label] = Field(default_factory=frozenset)

    def __init__(self, value: str, labels: frozenset[Label] = frozenset(), **kwargs) -> None:
        super().__init__(value=value, labels=labels, **kwargs)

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
