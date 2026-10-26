"""Compiles a user request into a structured authorization scope: permitted
tools, operations, data types, and destinations.

Only the interface is defined here; the compiler itself is a later change.
"""

from __future__ import annotations

from typing import Protocol

from app.security.models import IntentScope


class IntentCompiler(Protocol):
    def compile(self, user_request: str) -> IntentScope:
        """Deterministically derive the scope of what the user authorized."""
        ...
