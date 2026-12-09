"""Opaque, versioned, tamper-evident page cursors.

A cursor is the only state handed back to a browser between pages. It captures
the *exact* row the next page starts after, the generation that row belongs
to, and a short TTL. Encoding it as an authenticated opaque token (rather than
a raw offset) gives two guarantees:

* It remains valid regardless of inserts, deletes and score changes, because
  the next page is located by key (``ZRANGEBYLEX`` after the encoded member),
  never by an offset that shifts as the set mutates.
* A token minted against the old generation can be recognised even after the
  cutover: either it is still within its readable generation or the service
  raises :class:`~leaderboard.errors.CursorExpired` with a clear status instead
  of silently interpreting it against the new ordering.

The MAC is keyed per leaderboard with a secret supplied by the operator, so a
client cannot forge a cursor for another generation or row.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from dataclasses import dataclass

_VERSION = 1
# sha256 digests are a fixed width, which lets us split the token without any
# delimiter that could also appear inside the JSON payload.
_MAC_SIZE = hashlib.sha256().digest_size


@dataclass(frozen=True, slots=True)
class Cursor:
    """A decoded page cursor."""

    generation: int
    last_member: str
    issued_at: int
    ttl_seconds: int
    epoch: int = 0

    @property
    def expires_at(self) -> int:
        return self.issued_at + self.ttl_seconds

    def is_expired(self, now: int | None = None) -> bool:
        current = int(time.time()) if now is None else now
        return current >= self.expires_at


def _sign(secret: bytes, payload: bytes) -> bytes:
    return hmac.new(secret, payload, "sha256").digest()


def encode_cursor(cursor: Cursor, secret: bytes) -> str:
    """Serialize and authenticate a cursor into an opaque ASCII token."""
    body = {
        "v": _VERSION,
        "g": cursor.generation,
        "m": cursor.last_member,
        "i": cursor.issued_at,
        "t": cursor.ttl_seconds,
        "e": cursor.epoch,
    }
    payload = json.dumps(body, separators=(",", ":"), sort_keys=True).encode()
    mac = _sign(secret, payload)
    return base64.urlsafe_b64encode(payload + mac).decode("ascii")


def decode_cursor(token: str, secret: bytes) -> Cursor:
    """Parse and verify a token.

    Raises ``ValueError`` for any malformed or unauthenticated token so callers
    treat it as an invalid (expired) cursor rather than trusting its contents.
    """
    try:
        raw = base64.urlsafe_b64decode(token.encode("ascii"))
        payload, mac = raw[:-_MAC_SIZE], raw[-_MAC_SIZE:]
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError("malformed cursor token") from exc
    if not hmac.compare_digest(mac, _sign(secret, payload)):
        raise ValueError("cursor signature mismatch")
    try:
        body = json.loads(payload)
    except json.JSONDecodeError as exc:
        raise ValueError("malformed cursor payload") from exc
    if body.get("v") != _VERSION:
        raise ValueError("unsupported cursor version")
    try:
        return Cursor(
            generation=int(body["g"]),
            last_member=str(body["m"]),
            issued_at=int(body["i"]),
            ttl_seconds=int(body["t"]),
            epoch=int(body.get("e", 0)),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("incomplete cursor payload") from exc
