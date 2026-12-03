Receiving operating system signals
==================================

.. py:currentmodule:: anyio

You may occasionally find it useful to receive signals sent to your application in a
meaningful way. For example, when you receive a ``signal.SIGTERM`` signal, your
application is expected to shut down gracefully. Likewise, ``SIGHUP`` is often used as a
means to ask the application to reload its configuration.

AnyIO provides a simple mechanism for you to receive the signals you're interested in:

.. literalinclude:: snippets/signals/receive_signals.py

.. note:: Signal handlers can only be installed in the main thread, so they will not
   work when the event loop is being run through :class:`~.from_thread.BlockingPortal`,
   for instance.

.. note:: Windows does not natively support signals so do not rely on this in a cross
   platform application.

Restoring the previous handler
------------------------------

While the receiver context manager is open, it temporarily takes over the listed signals.
When the block exits normally -- or when entering the context manager fails after some
signals have already been registered -- the handler that was registered before the
receiver is restored: on asyncio this is the previous
:meth:`~asyncio.loop.add_signal_handler` registration (callback and arguments), and on
Trio the previous Python signal handler installed via :func:`signal.signal`. If no
handler was registered before, the signal returns to its default disposition.

This lets a long-running host process keep its own maintenance signal handler across
short-lived receiver scopes, including nested or restarted receivers for the same
signal. Signal handlers remain process-global and can only be installed in the main
thread.

Handling KeyboardInterrupt and SystemExit
-----------------------------------------

By default, different backends handle the Ctrl+C (or Ctrl+Break on Windows) key
combination and external termination (:exc:`KeyboardInterrupt` and :exc:`SystemExit`,
respectively) differently: Trio raises the relevant exception inside the application
while asyncio shuts down all the tasks and exits. If you need to do your own cleanup in
these situations, you will need to install a signal handler:

.. literalinclude:: snippets/signals/handle_keyboard_interrupt.py

.. note:: Windows does not support the :data:`~signal.SIGTERM` signal so if you need a
   mechanism for graceful shutdown on Windows, you will have to find another way.
