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
from functools import wraps
from typing import Any, Callable, Optional

from flask import current_app

from ._diagnostics import (
    SessionDecodeError,
    log_storage_failure,
    log_storage_retry,
)


def total_seconds(timedelta):
    return int(timedelta.total_seconds())


def _store_id_from_args(args: Any, kwargs: Any) -> Optional[str]:
    """Best-effort extraction of the storage id for log correlation.

    All session backend operations take the storage id as their first
    positional argument after ``self``.
    """
    if "store_id" in kwargs:
        store_id = kwargs["store_id"]
    elif args:
        store_id = args[-1]
    else:
        store_id = None
    return store_id if isinstance(store_id, str) else None


def retry_query(
    *, max_attempts: int = 3, delay: float = 0.3, backoff: int = 2
) -> Callable[..., Any]:
    """Decorator to retry a query when a storage error is raised.

    Decode errors (:class:`SessionDecodeError`) are not retried: the stored
    record is invalid, so re-reading it cannot succeed.

    Args:
        max_attempts: Maximum number of attempts. Defaults to 3.
        delay: Delay between attempts in seconds. Defaults to 0.3.
        backoff: Backoff factor. Defaults to 2.
    """

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            store_id = _store_id_from_args(args, kwargs)
            for attempt in range(max_attempts):
                try:
                    return func(*args, **kwargs)
                except SessionDecodeError:
                    raise
                # TODO: use proper exception type
                except Exception as e:
                    error_type = type(e).__name__
                    if attempt == max_attempts - 1:
                        log_storage_failure(
                            current_app, store_id, error_type, attempt + 1
                        )
                        raise e

                    sleep_time = delay * backoff**attempt
                    log_storage_retry(
                        current_app,
                        store_id,
                        error_type,
                        attempt + 1,
                        max_attempts,
                        sleep_time,
                    )
                    time.sleep(sleep_time)

        return wrapper

    return decorator
