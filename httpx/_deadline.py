"""
Support for the overall (``total``) request time budget.

The per-operation timeouts (``connect``, ``read``, ``write`` and ``pool``) each
measure a single phase of a request in isolation. Taken together they do not
bound how long a request may take in total: time spent waiting in the pool or
connecting is not subtracted from the budget available to the later phases.

The ``total`` timeout adds a single deadline that covers every phase. Rather
than running an independent timer (which cannot interrupt a blocking socket in
the synchronous client) we shrink each per-operation timeout to whatever budget
remains when that operation begins. This keeps enforcement inside the network
backend while guaranteeing that no operation runs past the overall deadline.
"""

from __future__ import annotations

import contextlib
import socket
import threading
import time
import typing

from ._exceptions import (
    ConnectTimeout,
    PoolTimeout,
    ReadTimeout,
    TimeoutException,
    TotalTimeout,
    WriteTimeout,
)

# Marker stored on the request extensions once an overall deadline is active.
TOTAL_DEADLINE_EXTENSION = "total_deadline"
TOTAL_TIMEOUT_EXTENSION = "total"
# Phases whose own timeout was shortened because of the overall budget.
TOTAL_CAPPED_EXTENSION = "total_capped"

# Per-operation timeouts that are capped by the remaining overall budget.
_PHASE_TIMEOUTS = ("connect", "read", "write", "pool")

# Maps a per-phase timeout exception back to the phase that produced it, so a
# timeout imposed by the overall budget can be reported as `TotalTimeout`.
_PHASE_BY_EXCEPTION = {
    ConnectTimeout: "connect",
    ReadTimeout: "read",
    WriteTimeout: "write",
    PoolTimeout: "pool",
}

# A blocking socket call is interrupted with this timeout once the overall
# deadline has been reached. It is deliberately tiny but non-zero so the socket
# raises a timeout rather than a non-blocking `BlockingIOError`.
_DEADLINE_KICK_TIMEOUT = 1e-3


def establish_deadline(request_extensions: dict[str, typing.Any]) -> None:
    """
    Record an absolute, monotonic deadline for the overall request budget.

    The deadline is derived from the ``total`` value already placed in the
    request's ``timeout`` extension. A missing or ``None`` value means there is
    no overall budget, in which case the request is left untouched.
    """
    timeouts = request_extensions.get("timeout")
    if not isinstance(timeouts, dict):
        return

    total = timeouts.get(TOTAL_TIMEOUT_EXTENSION)
    if total is None or TOTAL_DEADLINE_EXTENSION in request_extensions:
        return

    request_extensions[TOTAL_DEADLINE_EXTENSION] = time.monotonic() + total


def remaining(request_extensions: typing.Mapping[str, typing.Any]) -> float | None:
    """
    Return the seconds left on the overall budget, or ``None`` if no overall
    budget is configured.
    """
    deadline = request_extensions.get(TOTAL_DEADLINE_EXTENSION)
    if deadline is None:
        return None
    return deadline - time.monotonic()


def check_total_timeout(request_extensions: typing.Mapping[str, typing.Any]) -> None:
    """
    Raise `TotalTimeout` if the overall budget has already been exhausted.
    """
    budget = remaining(request_extensions)
    if budget is not None and budget <= 0:
        raise TotalTimeout("Overall request timeout exceeded.")


def cap_timeouts(request_extensions: dict[str, typing.Any]) -> None:
    """
    Shrink each per-operation timeout to the time still available within the
    overall budget.

    This never extends a timeout: a phase keeps its own, shorter timeout if it
    has one. Raises `TotalTimeout` once the overall budget is already spent, so
    the failure is reported as an overall timeout rather than reusing a phase
    timeout of (near) zero.
    """
    budget = remaining(request_extensions)
    if budget is None:
        return

    if budget <= 0:
        raise TotalTimeout("Overall request timeout exceeded.")

    timeouts = request_extensions.get("timeout")
    if not isinstance(timeouts, dict):
        return

    capped = request_extensions.setdefault(TOTAL_CAPPED_EXTENSION, set())
    for phase in _PHASE_TIMEOUTS:
        current = timeouts.get(phase)
        if current is None or current > budget:
            timeouts[phase] = budget
            capped.add(phase)


def coerce_timeout(
    exc: BaseException, request_extensions: typing.Mapping[str, typing.Any]
) -> BaseException:
    """
    Rewrite a timeout imposed by the overall budget as `TotalTimeout`.

    Genuine phase failures -- whose own, shorter timeout fired while budget
    still remained -- are returned unchanged, keeping the two distinguishable.
    An async cancellation is only rewritten when the overall deadline has
    actually been reached, so external task cancellation propagates untouched.
    """
    if isinstance(exc, TimeoutException):
        capped = request_extensions.get(TOTAL_CAPPED_EXTENSION)
        phase = _PHASE_BY_EXCEPTION.get(type(exc))
        if capped and phase is not None and phase in capped:
            return TotalTimeout(str(exc) or "Overall request timeout exceeded.")
        # A generic timeout (no dedicated phase class) is only a total failure
        # once the overall deadline has actually been reached.
        budget = remaining(request_extensions)
        if type(exc) is TimeoutException and budget is not None and budget <= 0:
            return TotalTimeout(str(exc) or "Overall request timeout exceeded.")
        return exc

    # An async cancel scope (`anyio.fail_at`) cancels with a library-specific
    # exception that is *not* an `Exception`. Rewrite it only once the overall
    # deadline is spent; otherwise re-raise the original cancellation.
    budget = remaining(request_extensions)
    if budget is not None and budget <= 0 and _is_cancellation(exc):
        return TotalTimeout("Overall request timeout exceeded.")

    return exc


def _is_cancellation(exc: BaseException) -> bool:
    try:
        import anyio

        cancelled_exc_class = anyio.get_cancelled_exc_class()
    except BaseException:  # pragma: no cover - no event loop / anyio missing
        return False
    return isinstance(exc, cancelled_exc_class)


def _collect_sockets(obj: typing.Any, seen: set[int]) -> typing.Iterator[socket.socket]:
    """
    Best-effort discovery of the live sockets owned by an httpcore pool.

    The pool's internal layout differs between a plain connection pool and a
    proxy, so we walk the object graph and collect anything that looks like a
    socket. Defensive getattr calls keep this resilient to internal refactors.
    """
    if obj is None:
        return
    obj_id = id(obj)
    if obj_id in seen:
        return
    seen.add(obj_id)

    if isinstance(obj, socket.socket):
        yield obj
        return

    for attr in ("_sock", "_socket"):
        candidate = getattr(obj, attr, None)
        if isinstance(candidate, socket.socket):
            yield candidate

    for attr in ("_pool", "_connections", "_connection", "_network_stream"):
        value = getattr(obj, attr, None)
        if value is None:
            continue
        if isinstance(value, (list, tuple, set)):
            for item in value:
                yield from _collect_sockets(item, seen)
        else:
            yield from _collect_sockets(value, seen)


@contextlib.contextmanager
def sync_total_timeout(
    pool: typing.Any, request_extensions: dict[str, typing.Any]
) -> typing.Iterator[None]:
    """
    Enforce the overall budget around a blocking, synchronous exchange.

    A background watchdog interrupts the in-flight socket call once the deadline
    is reached by tightening its timeout, so the operation cannot run past the
    budget even while blocked inside a single read. The interrupted socket call
    surfaces as a phase timeout which the caller converts to `TotalTimeout`.
    """
    budget = remaining(request_extensions)
    if budget is None:
        yield
        return

    deadline = request_extensions[TOTAL_DEADLINE_EXTENSION]
    fired = threading.Event()

    def _watchdog() -> None:
        delay = max(0.0, deadline - time.monotonic())
        if fired.wait(delay):
            return
        # This runs on a background thread and must never raise into the
        # request. If the socket walk is unsuccessful the per-operation timeout
        # (already capped to the remaining budget) still enforces the deadline.
        try:
            for sock in _collect_sockets(pool, set()):
                with contextlib.suppress(OSError):
                    sock.settimeout(_DEADLINE_KICK_TIMEOUT)
        except Exception:
            pass

    timer = threading.Thread(target=_watchdog, daemon=True)
    timer.start()
    try:
        yield
    finally:
        fired.set()
        timer.join(timeout=0.1)


@contextlib.asynccontextmanager
async def async_total_timeout(
    request_extensions: typing.Mapping[str, typing.Any],
) -> typing.AsyncIterator[None]:
    """
    Enforce the overall budget around an asynchronous exchange using an anyio
    cancellation scope anchored to the absolute deadline.
    """
    import anyio

    budget = remaining(request_extensions)
    if budget is None:
        yield
        return

    deadline = request_extensions[TOTAL_DEADLINE_EXTENSION]
    with anyio.fail_at(deadline):
        yield

