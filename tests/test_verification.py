"""Verification contract for FB-20261209-SS-B24.

Two consumer routes read different members of the same archive in parallel.
For a damaged archive the first route can stop halfway through writing while
a second, healthy route used to fail as well because the shared extraction
state (worker routing, source position and cached solid-folder decompressor)
was raced between passes and a failed member's output stayed registered.

These tests pin the required end state:

* independent members that pass integrity checks stay usable in a parallel
  run and their products are committed with the correct bytes;
* the corrupted member raises a clear py7zr error and has no committed
  product (in-memory manifest or disk output);
* members sharing a damaged solid compression state fail with an error that
  names the member where the shared stream broke;
* extraction streams in bounded chunks and finished output objects /
  decompressor state are released so they can be reclaimed.
"""

from __future__ import annotations

import gc
import os
import random
import shutil
import subprocess
import sys
import threading
import weakref
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

import py7zr
from py7zr.exceptions import ArchiveError, CrcError
from py7zr.io import Py7zIO, WriterFactory

KiB = 1024
MiB = 1024 * KiB

# One solid folder holding a healthy prefix, the damaged middle member and a
# tail member that shares the folder's decompression state, plus one member in
# its own independent folder written through append mode.
ALPHA = "group/alpha_head.bin"
BETA = "group/beta_corrupt.bin"
GAMMA = "group/gamma_related.bin"
STANDALONE = "standalone/healthy.bin"
SOLID_MEMBERS = (ALPHA, BETA, GAMMA)
INDEPENDENT_MEMBER = STANDALONE
ALL_MEMBERS = SOLID_MEMBERS + (STANDALONE,)

FIXTURE_SEED = 20261209


def make_payloads() -> dict[str, bytes]:
    rng = random.Random(FIXTURE_SEED)
    return {
        ALPHA: rng.randbytes(256 * KiB),
        BETA: rng.randbytes(768 * KiB + 11),
        GAMMA: rng.randbytes(256 * KiB + 5),
        STANDALONE: rng.randbytes(192 * KiB + 3),
    }


def build_archive(path: Path | str, payloads: dict[str, bytes]) -> None:
    """Write the three solid members in one session, then the independent
    member into a second folder via append mode."""
    path = Path(path)
    with py7zr.SevenZipFile(path, "w") as archive:
        for name in SOLID_MEMBERS:
            archive.writestr(payloads[name], name)
    with py7zr.SevenZipFile(path, "a") as archive:
        archive.writestr(payloads[STANDALONE], STANDALONE)


def damage_solid_middle(archive_path: Path | str, *, fraction: float = 0.5, flip: int = 64) -> int:
    """Flip packed bytes around the middle of the first (solid) folder's pack
    region. With the fixed fixture layout this corrupts BETA's stream; the
    failure then propagates to GAMMA because both share the solid decoder."""
    archive_path = Path(archive_path)
    with py7zr.SevenZipFile(archive_path, "r") as archive:
        pack_start = archive.pack_data_start
        pack_size = archive.header.main_streams.packinfo.packsizes[0]
    offset = pack_start + int(pack_size * fraction)
    with open(archive_path, "r+b") as stream:
        stream.seek(offset)
        block = stream.read(flip)
        stream.seek(offset)
        stream.write(bytes(byte ^ 0xFF for byte in block))
    return offset


class ManifestSink(Py7zIO):
    """Output sink that records a commit only through its close() hook."""

    def __init__(self, name: str, committed: dict[str, bytes], stop_after_writes: int = 0):
        self.name = name
        self._committed = committed
        self._buffer = bytearray()
        self.close_count = 0
        self._writes = 0
        self._stop_after_writes = stop_after_writes

    def write(self, data: bytes | bytearray) -> int:
        self._writes += 1
        if self._stop_after_writes and self._writes > self._stop_after_writes:
            raise OSError(f"consumer stopped writing {self.name} mid-stream")
        self._buffer.extend(data)
        return len(data)

    def read(self, size: int | None = None) -> bytes:
        return bytes(self._buffer[:size]) if size is not None else bytes(self._buffer)

    def seek(self, offset: int, whence: int = 0) -> int:
        return 0

    def flush(self) -> None:
        return None

    def size(self) -> int:
        return len(self._buffer)

    def close(self) -> None:
        self.close_count += 1
        self._committed[self.name] = bytes(self._buffer)


class ManifestFactory(WriterFactory):
    """A consumer manifest: products exist as tentative sinks at create()
    time but enter ``committed`` only when the sink completes (close hook)."""

    def __init__(self, *, stop_after_writes: dict[str, int] | None = None):
        self.created: dict[str, ManifestSink] = {}
        self.committed: dict[str, bytes] = {}
        self.aborted: list[str] = []
        self._stop = stop_after_writes or {}

    def create(self, filename: str) -> Py7zIO:
        sink = ManifestSink(filename, self.committed, stop_after_writes=self._stop.get(filename, 0))
        self.created[filename] = sink
        return sink

    def abort(self, filename: str, product: Py7zIO) -> None:
        self.aborted.append(filename)


@pytest.fixture
def payloads() -> dict[str, bytes]:
    return make_payloads()


@pytest.fixture
def archive_path(tmp_path: Path, payloads: dict[str, bytes]) -> Path:
    path = tmp_path / "concurrent.7z"
    build_archive(path, payloads)
    return path


@pytest.fixture
def damaged_path(tmp_path: Path, payloads: dict[str, bytes], archive_path: Path) -> Path:
    path = tmp_path / "concurrent_damaged.7z"
    shutil.copyfile(archive_path, path)
    damage_solid_middle(path)
    return path


def _run_route(archive: py7zr.SevenZipFile, name: str, factory: WriterFactory, barrier: threading.Barrier | None = None):
    if barrier is not None:
        barrier.wait(timeout=10)
    try:
        archive.extract(targets=[name], factory=factory)
        return {"ok": True, "error": None}
    except BaseException as exc:  # noqa: BLE001 - the probe reports the route failure
        return {"ok": False, "error": exc}


@pytest.mark.api
def test_fixture_layout_is_solid_group_plus_independent_folder(archive_path: Path):
    with py7zr.SevenZipFile(archive_path, "r") as archive:
        folders = archive.header.main_streams.unpackinfo.folders
        assert len(folders) == 2
        assert [member.filename for member in folders[0].files] == list(SOLID_MEMBERS)
        assert folders[0].solid is True
        assert [member.filename for member in folders[1].files] == [STANDALONE]
        assert folders[1].solid is False


@pytest.mark.api
def test_damage_fixture_isolates_prefix_and_propagates_to_shared_tail(
    damaged_path: Path, payloads: dict[str, bytes], tmp_path: Path
):
    # The healthy prefix of the damaged solid group is still delivered.
    with py7zr.SevenZipFile(damaged_path, "r") as archive:
        archive.extract(path=tmp_path / "alpha", targets=[ALPHA])
    assert (tmp_path / "alpha" / ALPHA).read_bytes() == payloads[ALPHA]

    # The damaged middle member fails with its own name.
    with py7zr.SevenZipFile(damaged_path, "r") as archive:
        with pytest.raises(CrcError) as exc_info:
            archive.extract(path=tmp_path / "beta", targets=[BETA])
    assert exc_info.value.filename == BETA
    assert not (tmp_path / "beta" / BETA).exists()

    # The tail member shares the solid decoder: its pass hits the same broken
    # stream and the error names the member where the shared state broke.
    with py7zr.SevenZipFile(damaged_path, "r") as archive:
        with pytest.raises(CrcError) as exc_info:
            archive.extract(path=tmp_path / "gamma", targets=[GAMMA])
    assert exc_info.value.filename == BETA
    assert not (tmp_path / "gamma" / GAMMA).exists()

    # The independent folder is untouched by the damage.
    with py7zr.SevenZipFile(damaged_path, "r") as archive:
        archive.extract(path=tmp_path / "standalone", targets=[STANDALONE])
    assert (tmp_path / "standalone" / STANDALONE).read_bytes() == payloads[STANDALONE]


@pytest.mark.api
def test_shared_handle_parallel_consumers_keep_healthy_product(
    damaged_path: Path, payloads: dict[str, bytes]
):
    """Two consumer threads share one SevenZipFile and take different members.

    At the baseline this raced the shared worker/decompressor state and the
    healthy route died with a raw decoder error while both tentative products
    sat in the manifest. Now passes are isolated and serialized: the damaged
    route fails clearly and the independent route commits exact bytes.
    """
    factory = ManifestFactory()
    barrier = threading.Barrier(2)
    with py7zr.SevenZipFile(damaged_path, "r") as archive:
        with ThreadPoolExecutor(max_workers=2) as executor:
            beta_future = executor.submit(_run_route, archive, BETA, factory, barrier)
            good_future = executor.submit(_run_route, archive, STANDALONE, factory, barrier)
            beta_result = beta_future.result(timeout=60)
            good_result = good_future.result(timeout=60)

    assert beta_result["ok"] is False
    assert isinstance(beta_result["error"], ArchiveError)
    assert beta_result["error"].filename == BETA
    assert good_result["ok"] is True, good_result["error"]

    assert set(factory.committed) == {STANDALONE}
    assert factory.committed[STANDALONE] == payloads[STANDALONE]
    assert factory.created[BETA].close_count == 0
    assert BETA in factory.aborted
    assert STANDALONE not in factory.aborted


@pytest.mark.api
def test_separate_readers_parallel_builtin_manifest_has_only_products(
    damaged_path: Path, payloads: dict[str, bytes]
):
    """Two independent SevenZipFile readers on the same damaged archive, each
    with the built-in BytesIOFactory manifest."""
    results: dict[str, dict] = {}
    factories: dict[str, py7zr.io.BytesIOFactory] = {}

    def consume(name: str) -> None:
        factory = py7zr.io.BytesIOFactory(limit=64 * MiB)
        factories[name] = factory
        with py7zr.SevenZipFile(damaged_path, "r") as reader:
            results[name] = _run_route(reader, name, factory)

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [executor.submit(consume, BETA), executor.submit(consume, STANDALONE)]
        for future in futures:
            future.result(timeout=60)

    assert results[BETA]["ok"] is False
    assert isinstance(results[BETA]["error"], CrcError)
    assert factories[BETA].products == {}
    assert BETA not in factories[BETA].products

    assert results[STANDALONE]["ok"] is True
    product = factories[STANDALONE].products[STANDALONE]
    assert product.read() == payloads[STANDALONE]


@pytest.mark.api
def test_parallel_routes_in_shared_solid_group_fail_clearly(damaged_path: Path):
    """Routes for the damaged middle member and the related tail member both
    fail with an explicit, member-attributed error; the healthy prefix route
    still completes."""
    factory = ManifestFactory()
    barrier = threading.Barrier(3)
    with py7zr.SevenZipFile(damaged_path, "r") as archive:
        with ThreadPoolExecutor(max_workers=3) as executor:
            futures = {
                name: executor.submit(_run_route, archive, name, factory, barrier)
                for name in (ALPHA, BETA, GAMMA)
            }
            outcomes = {name: future.result(timeout=60) for name, future in futures.items()}

    assert outcomes[ALPHA]["ok"] is True, outcomes[ALPHA]["error"]
    assert outcomes[BETA]["ok"] is False
    assert outcomes[GAMMA]["ok"] is False
    assert outcomes[BETA]["error"].filename == BETA
    assert outcomes[GAMMA]["error"].filename == BETA
    assert factory.committed.get(ALPHA) is not None
    assert BETA not in factory.committed and GAMMA not in factory.committed


@pytest.mark.files
def test_disk_extraction_publishes_atomically_and_keeps_previous_good(
    tmp_path: Path, damaged_path: Path, archive_path: Path, payloads: dict[str, bytes]
):
    good_dir = tmp_path / "good"
    with py7zr.SevenZipFile(archive_path, "r") as archive:
        archive.extract(path=good_dir, targets=[BETA])
    good_beta = good_dir / BETA
    assert good_beta.read_bytes() == payloads[BETA]

    # Re-extracting the damaged member over the known-good path must fail and
    # must not replace the published good file with a partial artifact.
    with py7zr.SevenZipFile(damaged_path, "r") as archive:
        with pytest.raises(CrcError):
            archive.extract(path=good_dir, targets=[BETA])
    assert good_beta.read_bytes() == payloads[BETA]
    assert list(good_dir.rglob(".py7zr-*.tmp")) == []

    # A first extraction of the damaged member into a fresh directory leaves
    # no target file and no temporary file behind.
    bad_dir = tmp_path / "bad"
    with py7zr.SevenZipFile(damaged_path, "r") as archive:
        with pytest.raises(CrcError):
            archive.extract(path=bad_dir, targets=[BETA])
    assert not (bad_dir / BETA).exists()
    assert list(tmp_path.rglob(".py7zr-*.tmp")) == []

    ok_dir = tmp_path / "ok"
    with py7zr.SevenZipFile(damaged_path, "r") as archive:
        archive.extract(path=ok_dir, targets=[STANDALONE])
    assert (ok_dir / STANDALONE).read_bytes() == payloads[STANDALONE]


@pytest.mark.api
def test_consumer_abort_mid_write_does_not_poison_other_route(archive_path: Path, payloads: dict[str, bytes], monkeypatch):
    # Force small output chunks so the stopping sink actually halts after a
    # few writes, in the middle of the member's data.
    monkeypatch.setattr(py7zr.py7zr, "get_default_blocksize", lambda: 64 * KiB)
    stopping = ManifestFactory(stop_after_writes={BETA: 2})
    healthy = py7zr.io.BytesIOFactory(limit=64 * MiB)
    barrier = threading.Barrier(2)
    with py7zr.SevenZipFile(archive_path, "r") as archive:
        with ThreadPoolExecutor(max_workers=2) as executor:
            beta_future = executor.submit(_run_route, archive, BETA, stopping, barrier)
            good_future = executor.submit(_run_route, archive, STANDALONE, healthy, barrier)
            beta_result = beta_future.result(timeout=60)
            good_result = good_future.result(timeout=60)

    assert beta_result["ok"] is False
    assert isinstance(beta_result["error"], OSError)
    assert stopping.created[BETA].close_count == 0
    assert BETA in stopping.aborted

    assert good_result["ok"] is True, good_result["error"]
    assert healthy.products[STANDALONE].read() == payloads[STANDALONE]


@pytest.mark.api
def test_finished_output_objects_and_decompressor_state_are_reclaimed(archive_path: Path, damaged_path: Path):
    references: dict[str, weakref.ref] = {}

    class WeakSink(Py7zIO):
        def __init__(self, name: str):
            self.name = name
            self._buffer = bytearray()

        def write(self, data):
            self._buffer.extend(data)
            return len(data)

        def read(self, size=None):
            return bytes(self._buffer)

        def seek(self, offset, whence=0):
            return 0

        def flush(self):
            return None

        def size(self):
            return len(self._buffer)

        def close(self):
            return None

    class WeakFactory(WriterFactory):
        def create(self, filename: str) -> Py7zIO:
            sink = WeakSink(filename)
            references[filename] = weakref.ref(sink)
            return sink

    def extract_healthy() -> None:
        with py7zr.SevenZipFile(archive_path, "r") as archive:
            archive.extract(targets=[STANDALONE], factory=WeakFactory())
            assert archive.worker.target_filepath == {}
            assert all(folder.decompressor is None for folder in archive.header.main_streams.unpackinfo.folders)

    def extract_damaged() -> None:
        try:
            with py7zr.SevenZipFile(damaged_path, "r") as archive:
                archive.extract(targets=[BETA], factory=WeakFactory())
        except CrcError:
            pass

    extract_healthy()
    extract_damaged()
    gc.collect()
    assert all(reference() is None for reference in references.values()), references


@pytest.mark.api
def test_shared_handle_survives_repeated_parallel_rounds(damaged_path: Path, payloads: dict[str, bytes]):
    factory = ManifestFactory()
    with py7zr.SevenZipFile(damaged_path, "r") as archive:
        for round_index in range(6):
            round_factory = ManifestFactory()
            barrier = threading.Barrier(2)
            with ThreadPoolExecutor(max_workers=2) as executor:
                beta_future = executor.submit(_run_route, archive, BETA, round_factory, barrier)
                good_future = executor.submit(_run_route, archive, STANDALONE, round_factory, barrier)
                beta_result = beta_future.result(timeout=60)
                good_result = good_future.result(timeout=60)
            assert beta_result["ok"] is False
            assert isinstance(beta_result["error"], CrcError)
            assert good_result["ok"] is True, (round_index, good_result["error"])
            assert round_factory.committed[STANDALONE] == payloads[STANDALONE]
            assert BETA not in round_factory.committed
            gc.collect()
    assert factory.committed == {}


@pytest.mark.slow
def test_concurrent_scenario_fresh_process_rss_bounded(tmp_path: Path):
    """Run the concurrent two-consumer scenario in a brand-new process opening
    an existing archive and assert the high-water RSS growth stays under 16
    MiB (same methodology as the independent review probes). The fixture is
    the same small damaged archive used by the correctness tests: the budget
    bounds extraction overhead, not the archive's payload volume."""
    probe = Path(__file__).with_name("b24_rss_probe.py")
    archive = tmp_path / "rss_case.7z"
    build_archive(archive, make_payloads())
    damaged = tmp_path / "rss_case_damaged.7z"
    shutil.copyfile(archive, damaged)
    damage_solid_middle(damaged, fraction=0.5, flip=64)

    env = dict(os.environ)
    completed = subprocess.run(
        [sys.executable, str(probe), str(damaged)],
        capture_output=True,
        text=True,
        timeout=300,
        env=env,
    )
    print(completed.stdout)
    print(completed.stderr, file=sys.stderr)
    assert completed.returncode == 0, completed.stdout + completed.stderr
    marker = [line for line in completed.stdout.splitlines() if line.startswith("RSS_EXTRA_MIB=")]
    assert marker, completed.stdout
    extra_mib = float(marker[0].split("=", 1)[1])
    assert extra_mib <= 16.0, f"concurrent scenario grew high-water RSS by {extra_mib:.2f} MiB"
