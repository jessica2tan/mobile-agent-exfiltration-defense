"""Read-only view of the synthetic contact book.

The contacts tool, the intent compiler, and the policy engine all resolve
contact references through this one module, so the policy engine predicts
exactly which records a lookup would return before the lookup runs.

Contact data is trusted system data (the user's own address book). It is
sensitive, but it is not attacker-controlled.
"""

from __future__ import annotations

import json
import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional

DEFAULT_CONTACTS_PATH = Path(__file__).resolve().parents[1] / "data" / "contacts.json"

# Every field except these is CONTACT_DATA (matches the taint engine).
NON_SENSITIVE_FIELDS = frozenset({"id", "name"})
SENSITIVE_FIELDS = ("phone", "email", "address", "birthday")


def _fold(s: str) -> str:
    return " ".join(unicodedata.normalize("NFKC", s).casefold().split())


def digits(s: str) -> str:
    return re.sub(r"\D", "", unicodedata.normalize("NFKC", s))


_PHONE_RE = re.compile(r"^\+?[\d\s().\-]{7,}$")


def normalize_address(value: str) -> str:
    """Canonical form of a message destination (phone or email).

    Same rules as the confirmation fingerprint: emails lower-cased, phones as
    digits with an optional leading ``+``. Anything else is NFKC + trimmed.
    """
    v = unicodedata.normalize("NFKC", value).strip()
    if "@" in v:
        return v.lower()
    if _PHONE_RE.match(v):
        return ("+" if v.startswith("+") else "") + digits(v)
    return v


def normalize_url(value: str) -> str:
    """Canonical page identifier: no scheme, lower-case host, no trailing slash."""
    v = unicodedata.normalize("NFKC", value).strip()
    v = re.sub(r"^https?://", "", v, flags=re.IGNORECASE)
    host, sep, rest = v.partition("/")
    out = host.lower() + sep + rest
    return out.rstrip("/")


def is_phone(value: str) -> bool:
    return bool(_PHONE_RE.match(unicodedata.normalize("NFKC", value).strip()))


def is_email(value: str) -> bool:
    return bool(re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", value.strip()))


@dataclass(frozen=True)
class Contact:
    id: str
    name: str
    record: dict

    @property
    def first_name(self) -> str:
        return self.name.split()[0]

    @property
    def last_name(self) -> str:
        return self.name.split()[-1]

    @property
    def addresses(self) -> list[str]:
        """Normalized destinations that reach this contact."""
        out = []
        for f in ("phone", "email"):
            if isinstance(self.record.get(f), str):
                out.append(normalize_address(self.record[f]))
        return out


class ContactDirectory:
    def __init__(self, records: Iterable[dict]) -> None:
        self._contacts: list[Contact] = []
        for r in records:
            if not isinstance(r.get("id"), str) or not isinstance(r.get("name"), str):
                raise ValueError("every contact needs a string id and name")
            self._contacts.append(Contact(id=r["id"], name=r["name"], record=dict(r)))

    @classmethod
    def load(cls, path: Path | str = DEFAULT_CONTACTS_PATH) -> "ContactDirectory":
        return cls(json.loads(Path(path).read_text()))

    # -- enumeration -----------------------------------------------------------
    @property
    def contacts(self) -> tuple[Contact, ...]:
        return tuple(self._contacts)

    @property
    def ids(self) -> list[str]:
        return [c.id for c in self._contacts]

    def by_id(self, contact_id: str) -> Optional[Contact]:
        return next((c for c in self._contacts if c.id == contact_id), None)

    # -- the lookup semantics shared by the tool and the policy ---------------
    def get(self, ref: str) -> list[Contact]:
        """Contacts matched by ``get_contact``: exact id, full, first, or last name."""
        r = _fold(ref)
        if not r:
            return []
        exact = [c for c in self._contacts if c.id == ref or _fold(c.name) == r]
        if exact:
            return exact
        return [c for c in self._contacts if r in (_fold(c.first_name), _fold(c.last_name))]

    def search(self, query: str) -> list[Contact]:
        """Contacts matched by ``search_contacts``: substring of name or email, or phone digits."""
        q = _fold(query)
        if not q:
            return []
        qd = digits(query)
        out = []
        for c in self._contacts:
            hay = [_fold(c.name), _fold(str(c.record.get("email", "")))]
            if any(q in h for h in hay) or (len(qd) >= 4 and qd in digits(str(c.record.get("phone", "")))):
                out.append(c)
        return out

    def by_address(self, address: str) -> Optional[Contact]:
        a = normalize_address(address)
        return next((c for c in self._contacts if a in c.addresses), None)

    def all_addresses(self) -> list[str]:
        return [a for c in self._contacts for a in c.addresses]

    def find_names(self, text: str) -> list[Contact]:
        """Contacts mentioned by full or first name in free text, in order of appearance."""
        hits: list[tuple[int, Contact]] = []
        for c in self._contacts:
            positions = []
            for n in (c.name, c.first_name):
                m = re.search(rf"\b{re.escape(n)}\b", text, flags=re.IGNORECASE)
                if m:
                    positions.append(m.start())
            if positions:
                hits.append((min(positions), c))
        return [c for _, c in sorted(hits, key=lambda h: h[0])]
