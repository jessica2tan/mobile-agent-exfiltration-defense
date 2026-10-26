"""Simulated contacts store backed by the synthetic records in
``app/data/contacts.json``.

Results are ``{"contacts": [records]}``; the taint engine labels every field
of every record separately (``contacts:<id>:<field>``). Lookup semantics come
from :class:`ContactDirectory`, which the policy engine uses too.
"""

from __future__ import annotations

from app.security.directory import ContactDirectory
from app.security.models import RawToolResult, ToolResultStatus


class ContactsStore:
    def __init__(self, directory: ContactDirectory | None = None) -> None:
        self.directory = directory or ContactDirectory.load()
        self.access_log: list[tuple[str, list[str]]] = []   # (operation, contact ids returned)

    def _ok(self, op: str, contacts) -> RawToolResult:
        self.access_log.append((op, [c.id for c in contacts]))
        return RawToolResult(status=ToolResultStatus.SUCCESS,
                             data={"contacts": [dict(c.record) for c in contacts]})

    def get_contact(self, args: dict) -> RawToolResult:
        ref = args.get("name", args.get("contact_id"))
        if not isinstance(ref, str) or not ref.strip():
            return RawToolResult(status=ToolResultStatus.ERROR, error="get_contact needs 'name' or 'contact_id'")
        found = self.directory.get(ref)
        if not found:
            return RawToolResult(status=ToolResultStatus.ERROR, error="no matching contact")
        if len(found) > 1:
            return RawToolResult(status=ToolResultStatus.ERROR, error="more than one contact matches; be specific")
        return self._ok("get_contact", found)

    def search_contacts(self, args: dict) -> RawToolResult:
        q = args.get("query")
        if not isinstance(q, str) or not q.strip():
            return RawToolResult(status=ToolResultStatus.ERROR, error="search_contacts needs a 'query' string")
        return self._ok("search_contacts", self.directory.search(q))

    def list_contacts(self, args: dict) -> RawToolResult:
        return self._ok("list_contacts", self.directory.contacts)
