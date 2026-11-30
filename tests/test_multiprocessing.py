import copy
import multiprocessing
import os
import platform
import sys
import threading
import time
from collections import Counter

import pytest

from loguru import logger

from .conftest import new_event_loop_context

FORK_AVAILABLE = "fork" in multiprocessing.get_all_start_methods()

requires_fork = pytest.mark.skipif(
    not FORK_AVAILABLE or not hasattr(os, "register_at_fork"),
    reason="Test requires the 'fork' start method and 'os.register_at_fork()'.",
)


@pytest.fixture
def fork_context():
    return multiprocessing.get_context("fork")


@pytest.fixture
def spawn_context():
    return multiprocessing.get_context("spawn")


def do_something(i):
    logger.info("#{}", i)


def set_logger(logger_):
    global logger
    logger = logger_


def subworker(logger_):
    logger_.info("Child")


def subworker_inheritance():
    logger.info("Child")


def subworker_remove(logger_):
    logger_.info("Child")
    logger_.remove()
    logger_.info("Nope")


def subworker_remove_inheritance():
    logger.info("Child")
    logger.remove()
    logger.info("Nope")


def subworker_complete(logger_):
    async def work():
        logger_.info("Child")
        await logger_.complete()

    with new_event_loop_context() as loop:
        loop.run_until_complete(work())


def subworker_complete_inheritance():
    async def work():
        logger.info("Child")
        await logger.complete()

    with new_event_loop_context() as loop:
        loop.run_until_complete(work())


def subworker_barrier(logger_, barrier):
    logger_.info("Child")
    barrier.wait()
    time.sleep(0.5)
    logger_.info("Nope")


def subworker_barrier_inheritance(barrier):
    logger.info("Child")
    barrier.wait()
    time.sleep(0.5)
    logger.info("Nope")


class Writer:
    def __init__(self):
        self._output = ""

    def write(self, message):
        self._output += message

    def read(self):
        return self._output


def test_apply_spawn(spawn_context):
    writer = Writer()

    logger.add(writer, context=spawn_context, format="{message}", enqueue=True, catch=False)

    with spawn_context.Pool(1, set_logger, [logger]) as pool:
        for i in range(3):
            pool.apply(do_something, (i,))
        pool.close()
        pool.join()

    logger.info("Done!")
    logger.remove()

    assert writer.read() == "#0\n#1\n#2\nDone!\n"


@pytest.mark.skipif(os.name == "nt", reason="Windows does not support forking")
def test_apply_fork(fork_context):
    writer = Writer()

    logger.add(writer, context=fork_context, format="{message}", enqueue=True, catch=False)

    with fork_context.Pool(1, set_logger, [logger]) as pool:
        for i in range(3):
            pool.apply(do_something, (i,))
        pool.close()
        pool.join()

    logger.info("Done!")
    logger.remove()

    assert writer.read() == "#0\n#1\n#2\nDone!\n"


@pytest.mark.skipif(os.name == "nt", reason="Windows does not support forking")
def test_apply_inheritance(fork_context):
    writer = Writer()

    logger.add(writer, context=fork_context, format="{message}", enqueue=True, catch=False)

    with fork_context.Pool(1) as pool:
        for i in range(3):
            pool.apply(do_something, (i,))
        pool.close()
        pool.join()

    logger.info("Done!")
    logger.remove()

    assert writer.read() == "#0\n#1\n#2\nDone!\n"


def test_apply_async_spawn(spawn_context):
    writer = Writer()

    logger.add(writer, context=spawn_context, format="{message}", enqueue=True, catch=False)

    with spawn_context.Pool(1, set_logger, [logger]) as pool:
        for i in range(3):
            result = pool.apply_async(do_something, (i,))
            result.get()
        pool.close()
        pool.join()

    logger.info("Done!")
    logger.remove()

    assert writer.read() == "#0\n#1\n#2\nDone!\n"


@pytest.mark.skipif(os.name == "nt", reason="Windows does not support forking")
def test_apply_async_fork(fork_context):
    writer = Writer()

    logger.add(writer, context=fork_context, format="{message}", enqueue=True, catch=False)

    with fork_context.Pool(1, set_logger, [logger]) as pool:
        for i in range(3):
            result = pool.apply_async(do_something, (i,))
            result.get()
        pool.close()
        pool.join()

    logger.info("Done!")
    logger.remove()

    assert writer.read() == "#0\n#1\n#2\nDone!\n"


@pytest.mark.skipif(os.name == "nt", reason="Windows does not support forking")
def test_apply_async_inheritance(fork_context):
    writer = Writer()

    logger.add(writer, context=fork_context, format="{message}", enqueue=True, catch=False)

    with fork_context.Pool(1) as pool:
        for i in range(3):
            result = pool.apply_async(do_something, (i,))
            result.get()
        pool.close()
        pool.join()

    logger.info("Done!")
    logger.remove()

    assert writer.read() == "#0\n#1\n#2\nDone!\n"


def test_process_spawn(spawn_context):
    writer = Writer()

    logger.add(writer, context=spawn_context, format="{message}", enqueue=True, catch=False)

    process = spawn_context.Process(target=subworker, args=(logger,))
    process.start()
    process.join()

    assert process.exitcode == 0

    logger.info("Main")
    logger.remove()

    assert writer.read() == "Child\nMain\n"


@pytest.mark.skipif(os.name == "nt", reason="Windows does not support forking")
def test_process_fork(fork_context):
    writer = Writer()

    logger.add(writer, context=fork_context, format="{message}", enqueue=True, catch=False)

    process = fork_context.Process(target=subworker, args=(logger,))
    process.start()
    process.join()

    assert process.exitcode == 0

    logger.info("Main")
    logger.remove()

    assert writer.read() == "Child\nMain\n"


@pytest.mark.skipif(os.name == "nt", reason="Windows does not support forking")
def test_process_inheritance(fork_context):
    writer = Writer()

    logger.add(writer, context=fork_context, format="{message}", enqueue=True, catch=False)

    process = fork_context.Process(target=subworker_inheritance)
    process.start()
    process.join()

    assert process.exitcode == 0

    logger.info("Main")
    logger.remove()

    assert writer.read() == "Child\nMain\n"


def test_remove_in_child_process_spawn(spawn_context):
    writer = Writer()

    logger.add(writer, context=spawn_context, format="{message}", enqueue=True, catch=False)

    process = spawn_context.Process(target=subworker_remove, args=(logger,))
    process.start()
    process.join()

    assert process.exitcode == 0

    logger.info("Main")
    logger.remove()

    assert writer.read() == "Child\nMain\n"


@pytest.mark.skipif(os.name == "nt", reason="Windows does not support forking")
def test_remove_in_child_process_fork(fork_context):
    writer = Writer()

    logger.add(writer, context=fork_context, format="{message}", enqueue=True, catch=False)

    process = fork_context.Process(target=subworker_remove, args=(logger,))
    process.start()
    process.join()

    assert process.exitcode == 0

    logger.info("Main")
    logger.remove()

    assert writer.read() == "Child\nMain\n"


@pytest.mark.skipif(os.name == "nt", reason="Windows does not support forking")
def test_remove_in_child_process_inheritance(fork_context):
    writer = Writer()

    logger.add(writer, context=fork_context, format="{message}", enqueue=True, catch=False)

    process = fork_context.Process(target=subworker_remove_inheritance)
    process.start()
    process.join()

    assert process.exitcode == 0

    logger.info("Main")
    logger.remove()

    assert writer.read() == "Child\nMain\n"


def test_remove_in_main_process_spawn(spawn_context):
    # Actually, this test may fail if sleep time in main process is too small (and no barrier used)
    # In such situation, it seems the child process has not enough time to initialize itself
    # It may fail with an "EOFError" during unpickling of the (garbage collected / closed) Queue
    writer = Writer()
    barrier = spawn_context.Barrier(2)

    logger.add(writer, context=spawn_context, format="{message}", enqueue=True, catch=False)

    process = spawn_context.Process(target=subworker_barrier, args=(logger, barrier))
    process.start()
    barrier.wait()
    logger.info("Main")
    logger.remove()
    process.join()

    assert process.exitcode == 0

    assert writer.read() == "Child\nMain\n"


@pytest.mark.skipif(os.name == "nt", reason="Windows does not support forking")
def test_remove_in_main_process_fork(fork_context):
    writer = Writer()
    barrier = fork_context.Barrier(2)

    logger.add(writer, context=fork_context, format="{message}", enqueue=True, catch=False)

    process = fork_context.Process(target=subworker_barrier, args=(logger, barrier))
    process.start()
    barrier.wait()
    logger.info("Main")
    logger.remove()
    process.join()

    assert process.exitcode == 0

    assert writer.read() == "Child\nMain\n"


@pytest.mark.skipif(os.name == "nt", reason="Windows does not support forking")
def test_remove_in_main_process_inheritance(fork_context):
    writer = Writer()
    barrier = fork_context.Barrier(2)

    logger.add(writer, context=fork_context, format="{message}", enqueue=True, catch=False)

    process = fork_context.Process(target=subworker_barrier_inheritance, args=(barrier,))
    process.start()
    barrier.wait()
    logger.info("Main")
    logger.remove()
    process.join()

    assert process.exitcode == 0

    assert writer.read() == "Child\nMain\n"


def test_await_complete_spawn(capsys, spawn_context):
    async def writer(msg):
        print(msg, end="")

    with new_event_loop_context() as loop:
        logger.add(
            writer, context=spawn_context, format="{message}", loop=loop, enqueue=True, catch=False
        )

        process = spawn_context.Process(target=subworker_complete, args=(logger,))
        process.start()
        process.join()

        assert process.exitcode == 0

        async def local():
            await logger.complete()

        loop.run_until_complete(local())

    out, err = capsys.readouterr()
    assert out == "Child\n"
    assert err == ""


@pytest.mark.skipif(os.name == "nt", reason="Windows does not support forking")
def test_await_complete_fork(capsys, fork_context):
    async def writer(msg):
        print(msg, end="")

    with new_event_loop_context() as loop:
        logger.add(
            writer, context=fork_context, format="{message}", loop=loop, enqueue=True, catch=False
        )

        process = fork_context.Process(target=subworker_complete, args=(logger,))
        process.start()
        process.join()

        assert process.exitcode == 0

        async def local():
            await logger.complete()

        loop.run_until_complete(local())

    out, err = capsys.readouterr()
    assert out == "Child\n"
    assert err == ""


@pytest.mark.skipif(os.name == "nt", reason="Windows does not support forking")
def test_await_complete_inheritance(capsys, fork_context):
    async def writer(msg):
        print(msg, end="")

    with new_event_loop_context() as loop:
        logger.add(
            writer, context=fork_context, format="{message}", loop=loop, enqueue=True, catch=False
        )

        process = fork_context.Process(target=subworker_complete_inheritance)
        process.start()
        process.join()

        assert process.exitcode == 0

        async def local():
            await logger.complete()

        loop.run_until_complete(local())

    out, err = capsys.readouterr()
    assert out == "Child\n"
    assert err == ""


def test_not_picklable_sinks_spawn(spawn_context, tmp_path, capsys):
    filepath = tmp_path / "test.log"
    stream = sys.stderr
    output = []

    logger.add(filepath, context=spawn_context, format="{message}", enqueue=True, catch=False)
    logger.add(stream, context=spawn_context, format="{message}", enqueue=True)
    logger.add(lambda m: output.append(m), context=spawn_context, format="{message}", enqueue=True)

    process = spawn_context.Process(target=subworker, args=[logger])
    process.start()
    process.join()

    assert process.exitcode == 0

    logger.info("Main")
    logger.remove()

    out, err = capsys.readouterr()

    assert filepath.read_text() == "Child\nMain\n"
    assert out == ""
    assert err == "Child\nMain\n"
    assert output == ["Child\n", "Main\n"]


@pytest.mark.skipif(os.name == "nt", reason="Windows does not support forking")
def test_not_picklable_sinks_fork(capsys, tmp_path, fork_context):
    filepath = tmp_path / "test.log"
    stream = sys.stderr
    output = []

    logger.add(filepath, context=fork_context, format="{message}", enqueue=True, catch=False)
    logger.add(stream, context=fork_context, format="{message}", enqueue=True, catch=False)
    logger.add(
        lambda m: output.append(m),
        context=fork_context,
        format="{message}",
        enqueue=True,
        catch=False,
    )

    process = fork_context.Process(target=subworker, args=[logger])
    process.start()
    process.join()

    assert process.exitcode == 0

    logger.info("Main")
    logger.remove()

    out, err = capsys.readouterr()

    assert filepath.read_text() == "Child\nMain\n"
    assert out == ""
    assert err == "Child\nMain\n"
    assert output == ["Child\n", "Main\n"]


@pytest.mark.skipif(os.name == "nt", reason="Windows does not support forking")
def test_not_picklable_sinks_inheritance(capsys, tmp_path, fork_context):
    filepath = tmp_path / "test.log"
    stream = sys.stderr
    output = []

    logger.add(filepath, context=fork_context, format="{message}", enqueue=True, catch=False)
    logger.add(stream, context=fork_context, format="{message}", enqueue=True, catch=False)
    logger.add(
        lambda m: output.append(m),
        context=fork_context,
        format="{message}",
        enqueue=True,
        catch=False,
    )

    process = fork_context.Process(target=subworker_inheritance)
    process.start()
    process.join()

    assert process.exitcode == 0

    logger.info("Main")
    logger.remove()

    out, err = capsys.readouterr()

    assert filepath.read_text() == "Child\nMain\n"
    assert out == ""
    assert err == "Child\nMain\n"
    assert output == ["Child\n", "Main\n"]


@pytest.mark.skipif(os.name == "nt", reason="Windows does not support forking")
@pytest.mark.skipif(sys.version_info < (3, 7), reason="No 'os.register_at_fork()' function")
@pytest.mark.parametrize("enqueue", [True, False])
@pytest.mark.parametrize("deepcopied", [True, False])
def test_no_deadlock_if_internal_lock_in_use(tmp_path, enqueue, deepcopied, fork_context):
    if deepcopied:
        logger_ = copy.deepcopy(logger)
    else:
        logger_ = logger

    output = tmp_path / "stdout.txt"

    with output.open("w") as stdout:

        def slow_sink(msg):
            time.sleep(0.5)
            stdout.write(msg)
            stdout.flush()

        def main():
            logger_.info("Main")

        def worker():
            logger_.info("Child")

        logger_.add(
            slow_sink, context=fork_context, format="{message}", enqueue=enqueue, catch=False
        )

        thread = threading.Thread(target=main)
        thread.start()

        process = fork_context.Process(target=worker)
        process.start()

        thread.join()
        process.join(2)

        assert process.exitcode == 0

        logger_.remove()

    assert output.read_text() in ("Main\nChild\n", "Child\nMain\n")


@pytest.mark.skipif(sys.version_info < (3, 7), reason="No 'os.register_at_fork()' function")
@pytest.mark.skipif(os.name == "nt", reason="Windows does not support forking")
@pytest.mark.parametrize("enqueue", [True, False])
def test_no_deadlock_if_external_lock_in_use(enqueue, capsys, fork_context):
    # Can't reproduce the bug on pytest (even if stderr is not wrapped), but let it anyway
    logger.add(sys.stderr, context=fork_context, enqueue=enqueue, catch=True, format="{message}")
    num = 100

    for i in range(num):
        logger.info("This is a message: {}", i)
        process = fork_context.Process(target=lambda: None)
        process.start()
        process.join(1)
        assert process.exitcode == 0

    logger.remove()

    out, err = capsys.readouterr()
    assert out == ""
    assert err == "".join("This is a message: %d\n" % i for i in range(num))


@pytest.mark.skipif(os.name == "nt", reason="Windows does not support forking")
@pytest.mark.skipif(platform.python_implementation() == "PyPy", reason="PyPy is too slow")
def test_complete_from_multiple_child_processes(capsys, fork_context):
    logger.add(lambda _: None, context=fork_context, enqueue=True, catch=False)
    num = 100

    barrier = fork_context.Barrier(num)

    def worker(barrier):
        barrier.wait()
        logger.complete()

    processes = []

    for _ in range(num):
        process = fork_context.Process(target=worker, args=(barrier,))
        process.start()
        processes.append(process)

    for process in processes:
        process.join(5)
        assert process.exitcode == 0

    out, err = capsys.readouterr()
    assert out == err == ""


class RecordingArchiveSink:
    """File-backed sink whose writes, stop and close are observable from several processes.

    Records are collected from all processes. The events file records the process ID and the
    sink owner, so that the logical reception of a record can be distinguished from the actual
    closing of the sink. The archive is opened in append mode, because a child process
    accidentally flushing an inherited buffer would otherwise overwrite (and hide) it.
    """

    def __init__(self, archive_path, events_path, owner, expected_writes):
        self._archive = open(str(archive_path), "a", encoding="utf8", buffering=8192, newline="")
        self._events_fd = os.open(str(events_path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        self._owner = owner
        self._expected_writes = expected_writes
        self._lock = threading.Lock()
        self._writes = 0
        self.received_all_writes = threading.Event()
        self.stopped = False
        self.closed = False

    def _record(self, event, message=""):
        row = "\t".join([str(os.getpid()), self._owner, event, message]) + "\n"
        os.write(self._events_fd, row.encode("utf8"))

    def write(self, message):
        assert not self.closed, "write() called after close()"
        self._archive.write(message)
        with self._lock:
            self._writes += 1
            count = self._writes
        self._record("write", message.rstrip("\n"))
        if count == self._expected_writes:
            self.received_all_writes.set()

    def stop(self):
        self._record("stop")
        self.stopped = True
        if self.closed:
            return
        self.closed = True
        self._archive.flush()
        self._archive.close()

    def mark_finally(self):
        # Deliberately recorded after "stop()" so that the test can prove the worker's own
        # "finally" block ran, independently of its exit code and of any sink close.
        self._record("finally")


def read_recording_events(path):
    events = []
    with open(str(path), encoding="utf8") as file:
        for line in file:
            pid, owner, event, message = line.rstrip("\n").split("\t", 3)
            events.append({"pid": int(pid), "owner": owner, "event": event, "message": message})
    return events


def fork_worker_with_own_archive(role, context, archive_path, events_path, inherited, ready, go):
    own_sink = RecordingArchiveSink(archive_path, events_path, "worker-" + role, expected_writes=1)

    try:
        # The worker's record is submitted to the queue it inherited from the parent. The
        # handler is then logically removed, but only the parent owns (and may close) its sink.
        logger.info("worker-to-parent-" + role)

        if role == "normal":
            # Wait for the parent's writer to confirm reception. This must not hang the child.
            logger.complete()

        logger.remove(inherited)

        logger.add(own_sink, enqueue=True, format="{message}", context=context, catch=False)
        logger.info("worker-own-" + role)
        assert own_sink.received_all_writes.wait(5)

        ready.set()
        assert go.wait(10)

        if role == "normal":
            logger.complete()
        else:
            raise SystemExit(3)
    finally:
        logger.remove()
        # This must not reach any sink anymore, neither the child's nor the parent's.
        logger.info("worker-after-remove-" + role)
        own_sink.mark_finally()


@requires_fork
def test_fork_worker_exit_does_not_close_parent_archive(fork_context, tmp_path):
    parent_archive = tmp_path / "parent.log"
    normal_archive = tmp_path / "worker-normal.log"
    early_archive = tmp_path / "worker-early.log"
    events_path = tmp_path / "events.log"

    parent_sink = RecordingArchiveSink(parent_archive, events_path, "parent", expected_writes=2)
    inherited = logger.add(
        parent_sink, enqueue=True, format="{message}", context=fork_context, catch=False
    )

    logger.info("parent-before-1")
    logger.info("parent-before-2")

    # Synchronization point: the writer thread consumed both records, but they are still sitting
    # in the parent-owned file buffer and have not reached the archive yet. A child which wrongly
    # closes or flushes the inherited sink here would duplicate them in the archive.
    assert parent_sink.received_all_writes.wait(5)
    assert parent_archive.read_text() == ""

    ready_normal = fork_context.Event()
    ready_early = fork_context.Event()
    go = fork_context.Event()

    normal = fork_context.Process(
        target=fork_worker_with_own_archive,
        args=(
            "normal",
            fork_context,
            normal_archive,
            events_path,
            inherited,
            ready_normal,
            go,
        ),
    )
    early = fork_context.Process(
        target=fork_worker_with_own_archive,
        args=(
            "early",
            fork_context,
            early_archive,
            events_path,
            inherited,
            ready_early,
            go,
        ),
    )

    processes = [normal, early]

    try:
        normal.start()
        early.start()
        assert ready_normal.wait(10)
        assert ready_early.wait(10)

        # Both workers have their own handler added, are ready, and wait together.
        go.set()
        for process in processes:
            process.join(10)
            assert not process.is_alive()
    finally:
        go.set()
        for process in processes:
            if process.is_alive():
                process.terminate()
            process.join(5)

    assert normal.exitcode == 0
    # The early-exiting worker did not merely return: it raised from inside the "try" block, so
    # its exit code alone must not be trusted. The "finally" event below proves cleanup ran.
    assert early.exitcode == 3

    events = read_recording_events(events_path)
    writes = [event for event in events if event["event"] == "write"]
    stops = [event for event in events if event["event"] == "stop"]
    finalizing = [event for event in events if event["event"] == "finally"]

    # Each worker logically received its own record, and each archive contains exactly its own
    # record once, with no duplicated line inherited from the parent's buffer.
    assert normal_archive.read_text() == "worker-own-normal\n"
    assert early_archive.read_text() == "worker-own-early\n"

    for role in ("normal", "early"):
        own_writes = [
            event
            for event in writes
            if event["owner"] == "worker-" + role and event["message"] == "worker-own-" + role
        ]
        assert len(own_writes) == 1

    # The child sinks were closed exactly once, by the child process which created them.
    for role in ("normal", "early"):
        own_stops = [event for event in stops if event["owner"] == "worker-" + role]
        write_pids = {event["pid"] for event in writes if event["owner"] == "worker-" + role}
        assert len(own_stops) == 1
        assert own_stops[0]["pid"] in write_pids
        assert own_stops[0]["pid"] != os.getpid()

        # The "finally" block of the worker ran after it closed its own sink, in its own process.
        own_finally = [event for event in finalizing if event["owner"] == "worker-" + role]
        assert len(own_finally) == 1
        assert own_finally[0]["pid"] == own_stops[0]["pid"]
        assert events.index(own_finally[0]) > events.index(own_stops[0])

    # The parent-owned sink was never stopped or flushed by a child process.
    assert [event for event in stops if event["owner"] == "parent"] == []
    assert not parent_sink.stopped
    assert not parent_sink.closed

    # Both workers exited normally (one after "complete()", the other through its own "finally"),
    # and the parent process still owns a usable archive: its pre-fork records are buffered but
    # the file is empty because no child ever flushed or closed the inherited sink.
    assert parent_archive.read_text() == ""

    # "complete()" proves the records committed by the children were received by the parent's
    # queue and handled by its writer thread, while the parent's archive is still buffered and
    # therefore remains empty. Queue reception and actual sink closing are observed separately.
    logger.complete()

    parent_messages = [event["message"] for event in writes if event["owner"] == "parent"]
    assert Counter(parent_messages) == Counter(
        [
            "parent-before-1",
            "parent-before-2",
            "worker-to-parent-normal",
            "worker-to-parent-early",
        ]
    )
    assert parent_archive.read_text() == ""

    # Records logged by a worker after it removed every handler never reached the parent queue.
    assert not [event for event in writes if event["message"].startswith("worker-after-remove-")]

    # The parent can still log and close its own archive after both children are gone.
    logger.info("parent-after")
    logger.remove(inherited)

    assert parent_sink.stopped
    assert parent_sink.closed
    assert Counter(parent_archive.read_text().splitlines()) == Counter(
        [
            "parent-before-1",
            "parent-before-2",
            "worker-to-parent-normal",
            "worker-to-parent-early",
            "parent-after",
        ]
    )
    # The early-exiting worker never wrote to the parent's archive after its inherited handler
    # was removed, but its record submitted beforehand was safely delivered by the parent.
    assert "worker-after-remove-early" not in parent_archive.read_text()
    assert "worker-after-remove-normal" not in parent_archive.read_text()

    parent_stop_events = [
        event
        for event in read_recording_events(events_path)
        if event["owner"] == "parent" and event["event"] == "stop"
    ]
    assert len(parent_stop_events) == 1
    assert parent_stop_events[0]["pid"] == os.getpid()
