"""
MIT License

Copyright (c) 2023 giuppep

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""

import time
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from functools import wraps
from typing import Any, Callable, Optional

from flask import current_app


def total_seconds(timedelta):
    return int(timedelta.total_seconds())


def utcnow() -> datetime:
    """Return the current time as a timezone-aware UTC datetime.

    This is the single, canonical representation of "now" used when turning a
    session lifetime into an absolute expiration instant. Keeping it timezone
    aware makes it directly comparable with the value sent to the browser and
    with the expiration promised to the storage backend.
    """
    return datetime.now(timezone.utc)


def to_storage_ttl(session_lifetime: timedelta) -> int:
    """Convert a session lifetime into the integer, relative TTL (seconds)
    expected by TTL-based storage backends (Redis, memcached, cachelib).

    The conversion truncates sub-second precision instead of rounding up so a
    backend can never grant *more* time than the application policy asks for.
    A non-positive result is clamped to ``1`` second on purpose: every one of
    these backends treats ``0`` as "never expire", which would silently turn a
    short-lived session into a permanent one. A 1.5 s lifetime therefore becomes
    a 1 s storage TTL rather than a 2 s one.
    """
    seconds = int(session_lifetime.total_seconds())
    return max(seconds, 1)


def remaining_ttl(
    expires_at: Optional[datetime], now: Optional[datetime] = None
) -> int:
    """Return the whole, non-renewing number of seconds a migrated record may
    still live.

    Legacy records that only carry a pre-computed expiration (and no absolute
    reference timestamp of their own) must keep their *remaining* lifetime
    rather than being granted a fresh, full session lifetime. Passing the
    already-promised expiration here derives that remainder without ever
    extending the login. The result is floored at ``1`` for the same reason as
    :func:`to_storage_ttl`: ``0`` means "never expire" to the cache backends.
    """
    if expires_at is None:
        raise ValueError("expires_at is required to derive a remaining TTL")
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    reference = now if now is not None else utcnow()
    if reference.tzinfo is None:
        reference = reference.replace(tzinfo=timezone.utc)
    return max(int((expires_at - reference).total_seconds()), 1)


def parse_cookie_expires(value: str) -> datetime:
    """Parse an HTTP ``Set-Cookie`` ``Expires`` value (RFC 1123) into a
    timezone-aware UTC datetime so the browser-facing deadline can be compared
    with the storage-side deadline.
    """
    parsed = parsedate_to_datetime(value)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def compare_expirations(
    cookie_expires: datetime, storage_expires: datetime, tolerance_seconds: int = 1
) -> bool:
    """Compare the expiration actually sent to the browser with the absolute
    expiration promised to storage.

    TTL backends only accept whole relative seconds, so the two are allowed to
    differ by at most ``tolerance_seconds`` (the unavoidable quantization), but
    storage must never outlive the cookie by more than that. Both values are
    normalized to timezone-aware UTC before comparison.
    """
    if cookie_expires.tzinfo is None:
        cookie_expires = cookie_expires.replace(tzinfo=timezone.utc)
    if storage_expires.tzinfo is None:
        storage_expires = storage_expires.replace(tzinfo=timezone.utc)
    delta = abs((storage_expires - cookie_expires).total_seconds())
    return delta <= tolerance_seconds


def retry_query(
    *, max_attempts: int = 3, delay: float = 0.3, backoff: int = 2
) -> Callable[..., Any]:
    """Decorator to retry a query when an OperationalError is raised.

    Args:
        max_attempts: Maximum number of attempts. Defaults to 3.
        delay: Delay between attempts in seconds. Defaults to 0.3.
        backoff: Backoff factor. Defaults to 2.
    """

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            for attempt in range(max_attempts):
                try:
                    return func(*args, **kwargs)
                # TODO: use proper exception type
                except Exception as e:
                    if attempt == max_attempts - 1:
                        raise e

                    sleep_time = delay * backoff**attempt
                    current_app.logger.exception(
                        f"Exception when querying database ({e})."
                        f"Retrying ({attempt + 1}/{max_attempts}) in {sleep_time:.2f}s."
                    )
                    time.sleep(sleep_time)

        return wrapper

    return decorator
