"""Bearer-key authentication. Keys are compared as digests in constant time."""

import hashlib
import hmac
from collections.abc import Mapping
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Agent:
    """An authenticated agent."""

    id: str
    role: str


def _digest(key: str) -> bytes:
    return hashlib.sha256(key.encode()).digest()


class KeyRing[P]:
    """Maps bearer keys to principals."""

    def __init__(self, keys: Mapping[str, P]) -> None:
        self._entries = [(_digest(key), principal) for key, principal in keys.items()]

    def authenticate(self, authorization: str | None) -> P | None:
        """Return the principal for an `Authorization: Bearer <key>` header, or None."""
        scheme, _, key = (authorization or "").partition(" ")
        if scheme.lower() != "bearer" or not key:
            return None
        presented = _digest(key)
        found: P | None = None
        for stored, principal in self._entries:
            if hmac.compare_digest(stored, presented):
                found = principal
        return found
