import inspect
import logging
import threading

from ._asyncio_loop import get_running_loop, get_task_loop


def _wake_up_event_loop():
    # This callback is only scheduled through "call_soon_threadsafe()" after a
    # task was submitted from another thread. It does nothing by itself: the
    # thread-safe call writes to the loop self-pipe, which wakes a loop blocked
    # in its selector so the previously queued task's first step is executed.
    pass


class StreamSink:
    """A sink that writes log messages to a stream object.

    Parameters
    ----------
    stream
        A stream object that supports write operations.
    """

    def __init__(self, stream):
        self._stream = stream
        self._flushable = callable(getattr(stream, "flush", None))
        self._stoppable = callable(getattr(stream, "stop", None))
        self._completable = inspect.iscoroutinefunction(getattr(stream, "complete", None))

    def write(self, message):
        """Write a message to the stream.

        Parameters
        ----------
        message
            The message to write.
        """
        self._stream.write(message)
        if self._flushable:
            self._stream.flush()

    def stop(self):
        """Stop the stream if it supports the stop operation."""
        if self._stoppable:
            self._stream.stop()

    def tasks_to_complete(self):
        """Return list of tasks that need to be completed.

        Returns
        -------
        list
            List of tasks to complete.
        """
        if not self._completable:
            return []
        return [self._stream.complete()]


class StandardSink:
    """A sink that writes log messages using the standard logging module.

    Parameters
    ----------
    handler
        A logging handler instance.
    """

    def __init__(self, handler):
        self._handler = handler

    def write(self, message):
        """Write a message using the standard logging handler.

        Parameters
        ----------
        message
            The message to write.
        """
        if message.record["level"].no < self._handler.level:
            return
        raw_record = message.record
        message = str(message)
        exc = raw_record["exception"]
        record = logging.getLogger().makeRecord(
            raw_record["name"],
            raw_record["level"].no,
            raw_record["file"].path,
            raw_record["line"],
            message,
            (),
            (exc.type, exc.value, exc.traceback) if exc else None,
            raw_record["function"],
            {"extra": raw_record["extra"]},
        )

        # By default, the standard logging module will format the exception and assign it to the
        # "exc_text" attribute. Then, the formatted exception will be automatically appended to the
        # message when the record is formatted. This is a problem, because that would cause the
        # exception to be duplicated in the log message, since it's also formatted by Loguru. To
        # avoid this, we set "exc_text" to a simple newline character, which will end the message.
        if exc:
            record.exc_text = "\n"

        record.levelname = raw_record["level"].name

        record.thread = raw_record["thread"].id
        record.threadName = raw_record["thread"].name

        record.process = raw_record["process"].id
        record.processName = raw_record["process"].name

        self._handler.handle(record)

    def stop(self):
        """Close the logging handler."""
        self._handler.close()

    def tasks_to_complete(self):
        """Return list of tasks that need to be completed.

        Returns
        -------
        list
            Empty list as standard sink has no async tasks.
        """
        return []


class AsyncSink:
    """A sink that handles asynchronous logging operations.

    Parameters
    ----------
    function
        The async function to execute.
    loop
        The event loop to use.
    error_interceptor
        An interceptor for handling errors.
    """

    # Safety bound for the synchronous drain performed by ``stop()`` when a
    # destination is withdrawn from another thread than its loop. The wait
    # returns as soon as the backlog is drained; this timeout only prevents a
    # misbehaving sink from blocking the caller indefinitely.
    _DRAIN_TIMEOUT = 5.0

    def __init__(self, function, loop, error_interceptor):
        self._function = function
        self._loop = loop
        self._error_interceptor = error_interceptor

        # Strong references to the tasks currently executing the sink. The
        # event loop only keeps weak references to tasks, so a task without a
        # strong reference could be garbage collected while pending and emit a
        # "Task was destroyed but it is pending!" warning. The set is guarded by
        # ``_tasks_lock`` because tasks are registered on the loop thread while
        # ``write()`` and ``tasks_to_complete()`` can be called from others.
        self._tasks = set()
        self._tasks_lock = threading.Lock()

        # ``_retired`` is set once removal has been requested and every task
        # accepted before the withdrawal has completed. It can be waited on from
        # any thread to implement online replacement without stopping the loop.
        self._retiring = False
        self._retired = threading.Event()

    def write(self, message):
        """Asynchronously write a message.

        Parameters
        ----------
        message
            The message to write.
        """
        if self._retiring:
            return

        try:
            loop = self._loop or get_running_loop()
        except RuntimeError:
            # No explicit loop and no running loop in the current thread: the
            # message is discarded, preserving the historical behavior.
            return

        if loop.is_closed():
            # The owning loop is gone. Skip coroutine creation so the coroutine
            # is not left un-awaited and do not raise into the handler: this is
            # a withdrawn destination whose loop has already been shut down.
            return

        coroutine = self._function(message)

        try:
            task = loop.create_task(coroutine)
        except RuntimeError:
            # The loop may have been closed between the check and task creation.
            coroutine.close()
            return

        task.add_done_callback(self._make_done_callback(message))

        with self._tasks_lock:
            self._tasks.add(task)

        if not self._is_running_loop(loop):
            # The task's first step was queued with "call_soon()", which is not
            # thread-safe and does not wake a loop blocked in its selector. When
            # "write()" is executed from another thread (the Loguru writer thread
            # used with "enqueue=True", or the application/orchestrator thread
            # performing an online cutover), wake the loop through the
            # thread-safe channel so the record is dispatched promptly instead
            # of lingering until unrelated activity or process shutdown.
            try:
                loop.call_soon_threadsafe(_wake_up_event_loop)
            except RuntimeError:
                # The loop closed concurrently; the task cleanup is handled by
                # the loop / the retirement path.
                pass

    def stop(self):
        """Retire the sink after draining its already accepted tasks.

        Removal no longer cancels pending logging tasks: records accepted before
        the withdrawal must still reach the destination on their owning loop.
        The sink marks itself retired when the backlog is empty. When called
        from a thread distinct from the loop thread (the usual online replacement
        path driven by the original/orchestrator thread), this method waits for
        the drain so "logger.remove()" acts as a completion barrier. When called
        from the loop thread itself, waiting would deadlock, so the drain runs
        autonomously and the ``retired`` event is set by the task callbacks.
        """
        with self._tasks_lock:
            already_retiring = self._retiring
            self._retiring = True
            self._mark_retired_if_drained_locked()

        if already_retiring:
            return

        loop = self._loop

        if loop is not None and loop.is_closed():
            with self._tasks_lock:
                for task in list(self._tasks):
                    try:
                        task.cancel()
                    except RuntimeError:
                        pass
                self._tasks.clear()
                self._retired.set()
            return

        # Only block for the drain when the caller is a plain thread without a
        # running event loop (the online cutover/orchestrator thread). If the
        # removal is triggered from a loop thread - including another loop than
        # the sink's own one - waiting here would stall that loop (or deadlock
        # for the sink's own loop); the drain then proceeds autonomously and the
        # ``retired`` event is set by the task callbacks.
        if loop is not None and loop.is_running() and not self._running_loop_in_current_thread():
            self._retired.wait(self._DRAIN_TIMEOUT)

    def wait_retired(self, timeout=None):
        """Block until the sink has drained its backlog and retired.

        Parameters
        ----------
        timeout
            Maximum time to wait in seconds, or ``None`` to wait indefinitely.

        Returns
        -------
        bool
            ``True`` if the sink retired before the timeout, ``False`` otherwise.
        """
        return self._retired.wait(timeout)

    def tasks_to_complete(self):
        """Return list of tasks that need to be completed.

        Returns
        -------
        list
            List of tasks to complete.
        """
        # To avoid errors due to "self._tasks" being mutated while iterated, the
        # "tasks_to_complete()" method snapshots the tasks under the same lock
        # used by "write()" (which happens to be the handler lock in addition to
        # the sink lock). However, the tasks must not be awaited while the lock
        # is acquired as this could lead to a deadlock. Therefore, we first
        # collect the tasks to complete, then return them so that they can be
        # awaited outside of the lock.
        with self._tasks_lock:
            tasks = list(self._tasks)
        return [self._complete_task(task) for task in tasks]

    async def _complete_task(self, task):
        """Complete a single task.

        Parameters
        ----------
        task
            The task to complete.
        """
        loop = get_running_loop()
        if get_task_loop(task) is not loop:
            return
        try:
            await task
        except Exception:
            pass  # Handled in the done callback

    def _make_done_callback(self, message):
        def check_exception(future):
            with self._tasks_lock:
                self._tasks.discard(future)
                self._mark_retired_if_drained_locked()

            if future.cancelled() or future.exception() is None:
                return
            if not self._error_interceptor.should_catch():
                raise future.exception()
            self._error_interceptor.print(message.record, exception=future.exception())

        return check_exception

    @staticmethod
    def _is_running_loop(loop):
        try:
            return get_running_loop() is loop
        except RuntimeError:
            return False

    @staticmethod
    def _running_loop_in_current_thread():
        try:
            get_running_loop()
        except RuntimeError:
            return False
        return True

    def _mark_retired_if_drained_locked(self):
        if self._retiring and not self._tasks:
            self._retired.set()

    def __getstate__(self):
        state = self.__dict__.copy()
        state["_tasks"] = None
        state["_tasks_lock"] = None
        state["_retired"] = None
        return state

    def __setstate__(self, state):
        self.__dict__.update(state)
        self._tasks = set()
        self._tasks_lock = threading.Lock()
        self._retired = threading.Event()


class CallableSink:
    """A sink that executes a callable function for each log message.

    Parameters
    ----------
    function
        The function to call for each message.
    """

    def __init__(self, function):
        self._function = function

    def write(self, message):
        """Write a message by calling the function.

        Parameters
        ----------
        message
            The message to pass to the function.
        """
        self._function(message)

    def stop(self):
        """Stop the sink (no-op for callable sink)."""
        pass

    def tasks_to_complete(self):
        """Return list of tasks that need to be completed.

        Returns
        -------
        list
            Empty list as callable sink has no tasks.
        """
        return []
