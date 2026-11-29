"""On-call diagnostics for server-side session reads.

Two logging channels are kept separate:

* The public on-call channel (the application logger) only carries a stable
  error category and a non-reversible session correlation reference. It never
  contains the raw session record or its storage key.
* The internal channel (``flask_session.internal``) is silent unless the
  calling application explicitly opts in through the ``SESSION_DIAGNOSTICS``
  configuration. It may additionally contain the full storage id and a
  length-limited hex fragment of the record for offline verification.
"""

import hashlib
import logging
from typing import Any, Optional

# Stable error categories used for monitoring and alerting.
SESSION_NOT_FOUND = "session_not_found"
SESSION_DECODE_FAILED = "session_decode_failed"
SESSION_STORAGE_RETRY = "session_storage_retry"
SESSION_STORAGE_FAILED = "session_storage_failed"
SESSION_SIGNATURE_INVALID = "session_signature_invalid"

INTERNAL_LOGGER_NAME = "flask_session.internal"

CONFIG_ENABLED = "SESSION_DIAGNOSTICS"
CONFIG_MAX_FRAGMENT_BYTES = "SESSION_DIAGNOSTICS_MAX_FRAGMENT_BYTES"
DEFAULT_MAX_FRAGMENT_BYTES = 64
CORRELATION_LENGTH = 12

internal_logger = logging.getLogger(INTERNAL_LOGGER_NAME)


class SessionDecodeError(Exception):
    """Raised when a stored session record cannot be decoded.

    The raw record is retained for gated internal diagnostics only and is
    never written to the public on-call log.
    """

    def __init__(self, message: str, raw: Optional[bytes] = None,
                 error_type: Optional[str] = None):
        super().__init__(message)
        self.raw = raw
        self.error_type = error_type or type(self).__name__


def correlation_ref(identifier: Optional[str]) -> str:
    """Return a non-reversible, greppable reference for a storage id."""
    if not identifier:
        return "unknown"
    digest = hashlib.sha256(identifier.encode("utf-8")).hexdigest()
    return digest[:CORRELATION_LENGTH]


def diagnostics_enabled(app: Any) -> bool:
    """Whether the caller approved emitting internal diagnostics."""
    return bool(app.config.get(CONFIG_ENABLED, False))


def _max_fragment_bytes(app: Any) -> int:
    value = app.config.get(CONFIG_MAX_FRAGMENT_BYTES, DEFAULT_MAX_FRAGMENT_BYTES)
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return DEFAULT_MAX_FRAGMENT_BYTES


def _fragment_hex(raw: Any, max_bytes: int) -> str:
    if not isinstance(raw, (bytes, bytearray)):
        raw = str(raw).encode("utf-8", errors="replace")
    return bytes(raw[:max_bytes]).hex()


def log_signature_invalid(app: Any, sid: Optional[str]) -> None:
    app.logger.warning(
        "session event=%s correlation=%s",
        SESSION_SIGNATURE_INVALID,
        correlation_ref(sid),
    )


def log_not_found(app: Any, store_id: str) -> None:
    app.logger.warning(
        "session event=%s correlation=%s",
        SESSION_NOT_FOUND,
        correlation_ref(store_id),
    )
    log_internal(app, SESSION_NOT_FOUND, store_id=store_id)


def log_decode_failed(app: Any, store_id: str, error: SessionDecodeError) -> None:
    record_bytes = len(error.raw) if isinstance(error.raw, (bytes, bytearray)) else None
    app.logger.error(
        "session event=%s correlation=%s error_type=%s record_bytes=%s",
        SESSION_DECODE_FAILED,
        correlation_ref(store_id),
        error.error_type,
        record_bytes,
    )
    log_internal(
        app,
        SESSION_DECODE_FAILED,
        store_id=store_id,
        error_type=error.error_type,
        raw=error.raw,
    )


def log_storage_retry(
    app: Any,
    store_id: Optional[str],
    error_type: str,
    attempt: int,
    max_attempts: int,
    sleep_time: float,
) -> None:
    app.logger.warning(
        "session event=%s correlation=%s error_type=%s attempt=%d/%d retry_in=%.2fs",
        SESSION_STORAGE_RETRY,
        correlation_ref(store_id),
        error_type,
        attempt,
        max_attempts,
        sleep_time,
    )


def log_storage_failure(
    app: Any, store_id: Optional[str], error_type: str, attempts: int
) -> None:
    app.logger.error(
        "session event=%s correlation=%s error_type=%s attempts=%d",
        SESSION_STORAGE_FAILED,
        correlation_ref(store_id),
        error_type,
        attempts,
    )
    log_internal(
        app,
        SESSION_STORAGE_FAILED,
        store_id=store_id,
        error_type=error_type,
        attempts=attempts,
    )


def log_internal(
    app: Any,
    event: str,
    *,
    store_id: Optional[str] = None,
    raw: Any = None,
    **fields: Any,
) -> None:
    """Emit a gated internal diagnostic record.

    No-op unless the application explicitly enabled internal diagnostics.
    """
    if not diagnostics_enabled(app):
        return

    details = {
        "event": event,
        "correlation": correlation_ref(store_id),
        "store_id": store_id,
    }
    details.update(fields)
    if raw is not None:
        max_bytes = _max_fragment_bytes(app)
        details["record_bytes"] = (
            len(raw) if isinstance(raw, (bytes, bytearray)) else None
        )
        details["fragment_hex"] = _fragment_hex(raw, max_bytes)

    internal_logger.warning("session diagnostic %s", details)
