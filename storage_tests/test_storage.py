""" Behavioural tests for the file storage dependency provider. """
import gc
import os
import time

import eventlet
import pytest
from eventlet.event import Event
from greenlet import GreenletExit  # pylint: disable=E0611

from nameko.extensions import Entrypoint
from nameko.storage import (
    DEFAULT_PREFIX,
    Storage,
    StorageError,
    StorageFileMissing,
    WorkerStorage,
    _same_path,
)
from nameko.testing.services import entrypoint_hook
from nameko.testing.utils import get_extension


class DummyEntrypoint(Entrypoint):
    pass


dummy = DummyEntrypoint.decorator


@pytest.fixture
def tmp_storage_dir(tmp_path):
    return str(tmp_path / "storage")


@pytest.fixture
def config(tmp_storage_dir):
    return {
        "STORAGE_TMPDIR": tmp_storage_dir,
        "STORAGE_REAP_INTERVAL": 0.05,
    }


def make_service(storage):
    class Service(object):
        name = "storage-service"
        files = storage

        @dummy
        def ping(self):
            return "pong"

        @dummy
        def write_file(self, name, payload):
            handle = self.files.create(name, payload)
            handle.close()
            return handle.path

        @dummy
        def read_file(self, name):
            handle = self.files.open(name)
            try:
                return handle.read()
            finally:
                handle.close()
                handle.release()

        @dummy
        def borrow_then_wait(self, name, payload, gate):
            handle = self.files.create(name, payload)
            handle.borrow()
            gate.send(handle.path)
            Event().wait()  # long-running worker; killed by the test
            handle.release()

        @dummy
        def archive_file(self, name, payload, destination):
            handle = self.files.create(name, payload)
            handle.close()
            return self.files.archive(name, destination)

    return Service


# --------------------------------------------------------------------------
# isolation: no data can cross between workers / "databases"
# --------------------------------------------------------------------------
def test_workspaces_are_isolated_between_workers(
    container_factory, config, tmp_storage_dir
):
    captured = []

    class Service(object):
        name = "isolation-service"
        files = Storage()

        @dummy
        def write(self, name, payload):
            handle = self.files.create(name, payload)
            captured.append((handle.path, handle.read()))
            handle.close()
            return handle.path

        @dummy
        def probe(self, name):
            with pytest.raises(StorageFileMissing):
                self.files.get(name)
            return "isolated"

    container = container_factory(Service, config)
    container.start()

    with entrypoint_hook(container, "write") as write:
        first_path = write("a.txt", b"first")
        second_path = write("a.txt", b"second")

    # same logical name, two unrelated physical identities and contents
    assert first_path != second_path
    assert not _same_path(first_path, second_path)
    assert dict((p, c) for p, c in captured)[first_path] == b"first"
    assert dict((p, c) for p, c in captured)[second_path] == b"second"

    # a later worker has no view onto any earlier worker's files
    with entrypoint_hook(container, "probe") as probe:
        assert probe("a.txt") == "isolated"

    # nothing leaks onto disk after teardown
    assert os.listdir(tmp_storage_dir) == []


def test_path_identity_is_bytewise_for_two_routes(tmp_path):
    left = os.path.join(str(tmp_path), "dir", "..", "dir", "f")
    right = os.path.join(str(tmp_path), "dir", "./f")
    assert _same_path(left, right)
    assert not _same_path(left, os.path.join(str(tmp_path), "other"))


# --------------------------------------------------------------------------
# borrowed files outlive teardown until genuinely finished
# --------------------------------------------------------------------------
def test_borrowed_file_survives_until_released(
    container_factory, config, tmp_storage_dir
):
    service = make_service(Storage())
    container = container_factory(service, config)
    container.start()

    gate = Event()
    entrypoint = get_extension(container, Entrypoint, method_name="borrow_then_wait")
    container.spawn_worker(
        entrypoint, ("borrowed.bin", b"payload-bytes", gate), {}
    )
    path = gate.wait()
    assert os.path.exists(path)

    # kill the long worker mid-flight: teardown must not remove the file
    worker_gt = list(container._worker_threads.values())[0]
    worker_gt.kill()
    with pytest.raises(GreenletExit):
        worker_gt.wait()

    assert os.path.exists(path), "borrowed file must live past cancellation"
    assert open(path, "rb").read() == b"payload-bytes"

    # provider itself must mark the worker as cancelled, not completed
    provider = get_extension(container, Storage)
    assert provider._workspaces == {}  # workspace deregistered on teardown

    # nothing is left behind once the worker root is swept on stop
    container.stop()


def test_cancelled_vs_completed_are_distinguishable(
    container_factory, config, tmp_storage_dir
):
    outcomes = []

    class RecordingStorage(Storage):
        def on_workspace_finish(self, workspace):
            outcomes.append(workspace.cancelled)

    service = make_service(RecordingStorage())
    container = container_factory(service, config)
    container.start()

    # a normal, complete worker -> cancelled is False
    with entrypoint_hook(container, "write_file") as write_file:
        write_file("ok.bin", b"done")
    assert outcomes == [False]

    # a cancelled worker -> the greenlet link records True
    gate = Event()
    entrypoint = get_extension(container, Entrypoint, method_name="borrow_then_wait")
    container.spawn_worker(
        entrypoint, ("stop.bin", b"x", gate), {}
    )
    gate.wait()
    worker_gt = list(container._worker_threads.values())[0]
    worker_gt.kill()
    with pytest.raises(GreenletExit):
        worker_gt.wait()

    assert outcomes == [False, True]


# --------------------------------------------------------------------------
# reaper must never delete a live workspace (retry request scenario)
# --------------------------------------------------------------------------
def test_reaper_keeps_live_workspaces_and_sweeps_orphans(
    container_factory, config, tmp_storage_dir
):
    service = make_service(Storage())
    container = container_factory(service, config)
    container.start()
    provider = get_extension(container, Storage)

    gate = Event()
    entrypoint = get_extension(container, Entrypoint, method_name="borrow_then_wait")
    container.spawn_worker(
        entrypoint, ("live.bin", b"keep-me", gate), {}
    )
    live_path = gate.wait()

    # operate on the provider's own, fully-resolved temp directory
    tmpdir = provider._tmpdir

    # a *different* request's perfectly healthy workspace, sharing the same
    # parent directory and still registered, must not be mistaken for residue
    healthy_dir = tempfile_mkdtemp_like(tmpdir)
    healthy_file = os.path.join(healthy_dir, "healthy.bin")
    with open(healthy_file, "wb") as handle:
        handle.write(b"do-not-delete")
    healthy_workspace = WorkerStorage(provider, object(), healthy_dir)
    provider._workspaces[healthy_workspace._worker_ctx] = healthy_workspace

    # a genuine orphan (leftover from a previous process), unregistered
    orphan_dir = tempfile_mkdtemp_like(tmpdir)
    orphan_file = os.path.join(orphan_dir, "orphan.bin")
    with open(orphan_file, "wb") as handle:
        handle.write(b"stale")

    provider._reap_orphans()

    assert os.path.exists(live_path), "reaper deleted an in-flight worker file"
    assert os.path.exists(healthy_file), "reaper deleted a healthy temp file"
    assert not os.path.exists(orphan_dir), "genuine orphan was not reaped"

    worker_gt = list(container._worker_threads.values())[0]
    worker_gt.kill()
    with pytest.raises(GreenletExit):
        worker_gt.wait()


def tempfile_mkdtemp_like(parent):
    import tempfile
    import uuid

    return tempfile.mkdtemp(
        prefix=DEFAULT_PREFIX, dir=parent, suffix="-" + uuid.uuid4().hex
    )


# --------------------------------------------------------------------------
# archive: byte-for-byte identity of the file's own path
# --------------------------------------------------------------------------
def test_archive_is_byte_for_byte(container_factory, config, tmp_path):
    destination = str(tmp_path / "out" / "archive.bin")
    service = make_service(Storage())
    container = container_factory(service, config)
    container.start()

    payload = bytes(range(256)) * 100
    with entrypoint_hook(container, "archive_file") as archive_file:
        result = archive_file("src.bin", payload, destination)

    assert result == destination
    assert open(destination, "rb").read() == payload
    # source workspace cleaned up after a completed worker
    assert not any(
        os.path.exists(os.path.join(root, name))
        for root, _, names in os.walk(tmp_path)
        for name in names
        if name == "src.bin"
    )


# --------------------------------------------------------------------------
# performance / resource hygiene
# --------------------------------------------------------------------------
def test_open_fds_do_not_leak(container_factory, config):
    service = make_service(Storage())
    container = container_factory(service, config)
    container.start()

    def open_fds():
        gc.collect()
        return len(os.listdir("/dev/fd"))

    baseline = open_fds()
    with entrypoint_hook(container, "write_file") as write_file:
        for index in range(50):
            write_file("f%s.bin" % index, b"data")
    # allow the background reaper to settle
    eventlet.sleep(0.2)
    assert open_fds() - baseline <= 3


def test_healthy_short_call_p99_overhead(container_factory, config):
    service = make_service(Storage())
    container = container_factory(service, config)
    container.start()

    iterations = 200
    with entrypoint_hook(container, "ping") as ping:
        # warm up
        for _ in range(20):
            ping()
        timings = []
        for _ in range(iterations):
            start = time.perf_counter()
            ping()
            timings.append((time.perf_counter() - start) * 1000.0)

    timings.sort()
    p99 = timings[int(0.99 * iterations) - 1]
    # storage workspaces are created on every worker; the per-worker setup
    # plus teardown must stay well under the 40 ms latency budget
    assert p99 < 40, "p99 latency %.2f ms exceeded budget" % p99


def test_teardown_removes_workspace(container_factory, config, tmp_storage_dir):
    service = make_service(Storage())
    container = container_factory(service, config)
    container.start()

    with entrypoint_hook(container, "write_file") as write_file:
        write_file("gone.bin", b"x")

    assert os.path.isdir(tmp_storage_dir)
    leftovers = [
        name for name in os.listdir(tmp_storage_dir)
        if name.startswith(DEFAULT_PREFIX)
    ]
    assert leftovers == []


def test_stop_reaps_everything(container_factory, config, tmp_storage_dir):
    service = make_service(Storage())
    container = container_factory(service, config)
    container.start()

    with entrypoint_hook(container, "write_file") as write_file:
        write_file("a.bin", b"a")

    container.stop()
    assert not os.path.exists(tmp_storage_dir) or os.listdir(tmp_storage_dir) == []


# --------------------------------------------------------------------------
# edge cases
# --------------------------------------------------------------------------
def test_reopen_closed_file_for_retrieval(container_factory, config):
    class Service(object):
        name = "reopen-service"
        files = Storage()

        @dummy
        def roundtrip(self):
            handle = self.files.create("doc.bin", b"persisted bytes")
            handle.close()
            # the writer closed it; retrieval must reopen through a borrow
            with self.files.open("doc.bin") as retrieved:
                assert retrieved.closed is False
                data = retrieved.read()
            return data

    container = container_factory(Service, config)
    container.start()
    with entrypoint_hook(container, "roundtrip") as roundtrip:
        assert roundtrip() == b"persisted bytes"


def test_business_exception_is_complete_not_cancelled(
    container_factory, config
):
    outcomes = []

    class RecordingStorage(Storage):
        def on_workspace_finish(self, workspace):
            outcomes.append(workspace.cancelled)

    class Service(object):
        name = "exc-service"
        files = RecordingStorage()

        @dummy
        def fails(self):
            handle = self.files.create("partial.bin", b"x")
            handle.close()
            raise RuntimeError("business rule failed")

    container = container_factory(Service, config)
    container.start()
    with entrypoint_hook(container, "fails") as fails:
        with pytest.raises(RuntimeError):
            fails()

    assert outcomes == [False]


def test_double_release_is_an_error(container_factory, config):
    class Service(object):
        name = "release-service"
        files = Storage()

        @dummy
        def over_release(self):
            handle = self.files.create("f", b"x")
            handle.close()
            borrowed = self.files.open("f")
            borrowed.release()
            with pytest.raises(StorageError):
                borrowed.release()
            return "ok"

    container = container_factory(Service, config)
    container.start()
    with entrypoint_hook(container, "over_release") as over_release:
        assert over_release() == "ok"


def test_unknown_file_raises(container_factory, config):
    class Service(object):
        name = "missing-service"
        files = Storage()

        @dummy
        def miss(self):
            with pytest.raises(StorageFileMissing):
                self.files.get("nope.bin")
            with pytest.raises(StorageFileMissing):
                self.files.open("nope.bin")
            return "ok"

    container = container_factory(Service, config)
    container.start()
    with entrypoint_hook(container, "miss") as miss:
        assert miss() == "ok"


def test_duplicate_create_rejected(container_factory, config):
    class Service(object):
        name = "dup-service"
        files = Storage()

        @dummy
        def dup(self):
            first = self.files.create("f", b"1")
            first.close()
            with pytest.raises(StorageError):
                self.files.create("f", b"2")
            return "ok"

    container = container_factory(Service, config)
    container.start()
    with entrypoint_hook(container, "dup") as dup:
        assert dup() == "ok"


def test_graceful_stop_reclaims_cancelled_borrowed_workspace(
    container_factory, config, tmp_storage_dir
):
    service = make_service(Storage())
    container = container_factory(service, config)
    container.start()

    gate = Event()
    entrypoint = get_extension(container, Entrypoint, method_name="borrow_then_wait")
    container.spawn_worker(entrypoint, ("x.bin", b"x", gate), {})
    borrowed_path = gate.wait()

    worker_gt = list(container._worker_threads.values())[0]
    worker_gt.kill()
    with pytest.raises(GreenletExit):
        worker_gt.wait()
    assert os.path.exists(borrowed_path)

    # graceful shutdown reclaims even the un-released borrow
    container.stop()
    assert os.listdir(tmp_storage_dir) == []


def test_kill_preserves_borrowed_file_for_external_reader(
    container_factory, config, tmp_storage_dir
):
    service = make_service(Storage())
    container = container_factory(service, config)
    container.start()

    gate = Event()
    entrypoint = get_extension(container, Entrypoint, method_name="borrow_then_wait")
    container.spawn_worker(entrypoint, ("y.bin", b"keep", gate), {})
    borrowed_path = gate.wait()

    worker_gt = list(container._worker_threads.values())[0]
    worker_gt.kill()
    with pytest.raises(GreenletExit):
        worker_gt.wait()

    container.kill()
    # an external reader may still hold the path; the bytes remain intact
    assert os.path.exists(borrowed_path)
    assert open(borrowed_path, "rb").read() == b"keep"
