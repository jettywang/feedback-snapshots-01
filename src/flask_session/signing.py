"""Signing key rotation support for signed session identifiers.

The session identifier cookie can be signed with a set of keys.  Only the
currently active key is ever used to produce a signature; older keys are
kept for verification during a transition window and can then be removed.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime, time, timezone
from typing import Any, Iterable, List, Mapping, Optional, Union

from flask import Flask
from itsdangerous import BadSignature, Signer, want_bytes

#: Salt used for session identifier signatures.  Kept unchanged so existing
#: cookies remain verifiable after upgrading.
SIGNING_KEY_SALT = "flask-session"

#: Status returned when a cookie was signed with the current key.
CURRENT = "current"
#: Status returned when a cookie was signed with an older, still allowed key.
LEGACY = "legacy"
#: Status returned when the matching key's transition window has ended.
EXPIRED = "expired"
#: Status returned when the matching key is not active yet.
NOT_YET_VALID = "not_yet_valid"
#: Status returned when no configured key can verify the signature.
UNKNOWN = "unknown"

#: Reasons exposed on ``flask.session.reauth_reason``.
REAUTH_INVALID = "invalid_signature"
REAUTH_EXPIRED = "signing_key_expired"
REAUTH_NOT_YET_VALID = "signing_key_not_yet_valid"

KeyValue = Union[str, bytes]


class SigningKeyError(RuntimeError):
    """Base error for signing key configuration problems."""


class NoActiveSigningKey(SigningKeyError):
    """Raised when a signature needs to be produced but no key is active."""


def normalise_timestamp(value: Any) -> Optional[datetime]:
    """Normalise a timestamp to an aware UTC ``datetime``.

    Accepts ``datetime``, ``date``, ISO-8601 strings, and POSIX timestamps so
    configuration can be fed from environment variables or tests.
    """

    if value is None:
        return None
    if isinstance(value, datetime):
        result = value
    elif isinstance(value, date):
        result = datetime.combine(value, time.min)
    elif isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, tz=timezone.utc)
    elif isinstance(value, str):
        text = value.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            result = datetime.fromisoformat(text)
        except ValueError:
            try:
                result = datetime.combine(date.fromisoformat(text), time.min)
            except ValueError:
                raise ValueError(f"Invalid signing key timestamp: {value!r}")
    else:
        raise TypeError(f"Invalid signing key timestamp: {value!r}")

    if result.tzinfo is None:
        return result.replace(tzinfo=timezone.utc)
    return result.astimezone(timezone.utc)


def _mapping_value(mapping: Mapping[str, Any], *names: str) -> Any:
    for name in names:
        if name in mapping:
            return mapping[name]
    return None


@dataclass(frozen=True)
class SigningKey:
    """A session identifier signing key and its transition window.

    :param key: The secret used by :class:`itsdangerous.Signer`.
    :param key_id: Optional stable label, exposed as
        ``flask.session.signing_key_id`` for logging and diagnostics.
    :param not_before: The key may not be used before this time.
    :param expires_at: The key's transition window ends at this time.  A key
        whose window has ended is never accepted as authentication; a cookie
        signed by it is reported as requiring reauthentication.

    Keys are ordered oldest to newest.  The current signing key is the active
    key with the latest ``not_before`` value (ties go to the later entry).
    """

    key: KeyValue
    key_id: Optional[str] = None
    not_before: Optional[datetime] = None
    expires_at: Optional[datetime] = None
    verify_only: bool = False

    def __post_init__(self) -> None:
        if not self.key:
            raise ValueError("A signing key must not be empty")

        not_before = normalise_timestamp(self.not_before)
        expires_at = normalise_timestamp(self.expires_at)
        if not_before and expires_at and expires_at <= not_before:
            raise ValueError("Signing key expires_at must be after not_before")

        object.__setattr__(self, "not_before", not_before)
        object.__setattr__(self, "expires_at", expires_at)

    def is_active(self, now: datetime) -> bool:
        """Whether the key is inside its allowed signing window."""

        if self.verify_only:
            return False
        if self.not_before is not None and now < self.not_before:
            return False
        if self.expires_at is not None and now >= self.expires_at:
            return False
        return True

    def is_expired(self, now: datetime) -> bool:
        return self.expires_at is not None and now >= self.expires_at

    def is_not_yet_valid(self, now: datetime) -> bool:
        return self.not_before is not None and now < self.not_before

    def signer(self) -> Signer:
        """Build a single-key signer for this key."""

        return Signer(self.key, salt=SIGNING_KEY_SALT, key_derivation="hmac")

    def __repr__(self) -> str:
        return (
            f"SigningKey(key_id={self.key_id!r}, "
            f"not_before={self.not_before!r}, expires_at={self.expires_at!r}, "
            f"verify_only={self.verify_only!r})"
        )


@dataclass(frozen=True)
class SignatureCheck:
    """Result of verifying one session identifier."""

    sid: Optional[str]
    status: str
    key: Optional[SigningKey] = None


def signing_key_from(value: Any) -> SigningKey:
    """Coerce one key configuration entry into a :class:`SigningKey`."""

    if isinstance(value, SigningKey):
        return value
    if isinstance(value, Mapping):
        secret = _mapping_value(value, "key", "secret", "secret_key", "value")
        if secret is None:
            raise ValueError("A signing key mapping requires a 'key' entry")
        return SigningKey(
            secret,
            key_id=_mapping_value(value, "key_id", "id", "kid"),
            not_before=_mapping_value(
                value, "not_before", "starts_at", "active_from", "valid_from"
            ),
            expires_at=_mapping_value(
                value,
                "expires_at",
                "expires",
                "retire_at",
                "valid_until",
                "not_after",
            ),
        )
    if isinstance(value, (str, bytes)):
        return SigningKey(value)
    raise TypeError(f"Unsupported signing key entry: {value!r}")


def parse_signing_keys(value: Any) -> List[SigningKey]:
    """Parse the ``SESSION_SIGNING_KEYS`` configuration value.

    The value may be a single key, or a list of keys.  Each entry may be a
    secret string/bytes, a :class:`SigningKey`, or a mapping with ``key`` and
    optional ``key_id``/``not_before``/``expires_at`` values.  A mapping of
    secrets to expiry timestamps is also accepted.
    """

    if value is None:
        return []
    if isinstance(value, (str, bytes, SigningKey)):
        return [signing_key_from(value)]
    if isinstance(value, Mapping):
        has_secret = any(
            name in value for name in ("key", "secret", "secret_key", "value")
        )
        if has_secret:
            return [signing_key_from(value)]
        keys = []
        for key_id, entry in value.items():
            if isinstance(entry, Mapping):
                entry = dict(entry)
                entry.setdefault("key_id", str(key_id))
                keys.append(signing_key_from(entry))
            else:
                keys.append(SigningKey(entry, key_id=str(key_id)))
        return keys
    if isinstance(value, Iterable):
        return [signing_key_from(entry) for entry in value]
    raise TypeError(f"Unsupported SESSION_SIGNING_KEYS value: {value!r}")


class SigningKeyRing:
    """Ordered set of keys used to verify and produce signatures."""

    def __init__(self, keys: Iterable[SigningKey]):
        self.keys = tuple(keys)

    def __bool__(self) -> bool:
        return bool(self.keys)

    def current(self, now: datetime) -> Optional[SigningKey]:
        """Return the key that must be used for new signatures.

        Keys are configured oldest to newest.  The newest active key is
        current, so appending a freshly activated key starts producing new
        signatures while older keys remain available for verification.
        """

        for key in reversed(self.keys):
            if key.is_active(now):
                return key
        return None

    def current_signer(self, now: datetime) -> Signer:
        key = self.current(now)
        if key is None:
            raise NoActiveSigningKey(
                "No active session signing key is configured for the current time"
            )
        return key.signer()

    def sign(self, value: Union[str, bytes], now: datetime) -> str:
        return self.current_signer(now).sign(want_bytes(value)).decode("utf-8")

    def verify(self, value: Union[str, bytes], now: datetime) -> SignatureCheck:
        """Verify a cookie against every configured key.

        The current key is preferred when several keys verify the same
        signature; otherwise the first configured match is used.
        """

        current = self.current(now)

        # Keys outside their window are tried as well so a known key can be
        # reported as expired or not-yet-valid rather than unknown.  The
        # current key is moved to the front so it wins any shared match.
        ordered = list(self.keys)
        if current in ordered:
            ordered.remove(current)
            ordered.insert(0, current)

        for key in ordered:
            try:
                sid = key.signer().unsign(value).decode()
            except (BadSignature, UnicodeDecodeError):
                continue

            if key.is_expired(now):
                return SignatureCheck(sid=sid, status=EXPIRED, key=key)
            if key.is_not_yet_valid(now):
                return SignatureCheck(sid=sid, status=NOT_YET_VALID, key=key)
            status = CURRENT if key is current else LEGACY
            return SignatureCheck(sid=sid, status=status, key=key)

        return SignatureCheck(sid=None, status=UNKNOWN)


def build_signing_key_ring(app: Flask) -> SigningKeyRing:
    """Build the key ring for ``app``.

    ``SESSION_SIGNING_KEYS`` takes precedence when set.  Otherwise the
    Flask-compatible ``SECRET_KEY``/``SECRET_KEY_FALLBACKS`` pair is used:
    fallbacks are older keys and ``SECRET_KEY`` is the current one.  Fallback
    keys are accepted for verification only; their transition window is best
    managed explicitly through ``SESSION_SIGNING_KEYS``.
    """

    configured = app.config.get("SESSION_SIGNING_KEYS")
    if configured:
        keys = parse_signing_keys(configured)
        if not keys:
            raise SigningKeyError("SESSION_SIGNING_KEYS must not be empty")
        return SigningKeyRing(keys)

    keys = []
    fallbacks = app.config.get("SECRET_KEY_FALLBACKS") or []
    for index, fallback in enumerate(fallbacks, start=1):
        keys.append(
            SigningKey(fallback, key_id=f"fallback-{index}", verify_only=True)
        )

    secret_key = app.secret_key
    if secret_key:
        keys.append(SigningKey(secret_key, key_id="current"))

    if not keys:
        raise KeyError("SECRET_KEY must be set when SESSION_USE_SIGNER=True")

    return SigningKeyRing(keys)

