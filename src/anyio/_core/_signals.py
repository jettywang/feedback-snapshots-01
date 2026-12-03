from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import AbstractContextManager
from signal import Signals

from ._eventloop import get_async_backend


def open_signal_receiver(
    *signals: Signals,
) -> AbstractContextManager[AsyncIterator[Signals]]:
    """
    Start receiving operating system signals.

    :param signals: signals to receive (e.g. ``signal.SIGINT``)
    :return: an asynchronous context manager for an asynchronous iterator which yields
        signal numbers
    :raises NoEventLoopError: if no supported asynchronous event loop is running in the
        current thread

    .. warning:: Windows does not support signals natively so it is best to avoid
        relying on this in cross-platform applications.

    The receiver temporarily takes over the given signals while the context manager is
    open.  When the block exits (including when entering the context manager fails after
    some signals were already registered), the handler that was registered before this
    receiver is restored: on asyncio this is the previous registration made via
    :meth:`~asyncio.loop.add_signal_handler`, while on Trio the previous Python signal
    handler is restored by the underlying Trio receiver.  If no previous handler existed,
    the signal returns to its default disposition.

    .. warning:: Signal handlers are process-global and can only be installed in the
        main thread; nested or overlapping receivers for the same signal hand the
        registration back to the previous receiver when the inner scope closes.

    """
    return get_async_backend().open_signal_receiver(*signals)
