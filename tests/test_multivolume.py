"""Tests for the validating split (multi-volume) 7z reader.

These cover the three distinguishable read outcomes of a split archive:

* a missing numbered volume raises :class:`MissingVolumeError`;
* a non-final volume that ends early raises :class:`VolumeShortReadError`;
* the genuine end of the archive reads as empty bytes, like an ordinary file.

A member whose packed data straddles a volume boundary must be reassembled
byte-for-byte under both random addressing and sequential reading, while a
damaged archive must fail before any data that depends on the broken region
is delivered.
"""

import os
import pathlib
import random

import multivolumefile
import psutil
import pytest

import py7zr
from py7zr import MissingVolumeError, MultiVolumeReader, VolumePosition, VolumeShortReadError
from py7zr.io import BytesIOFactory, NullIOFactory

os.umask(0o022)

SMALL_VOLUME_SIZE = 10_000
# 48 MiB of payload for the RSS regression check, split into many small volumes
# so every read crosses several volume boundaries.
LARGE_PAYLOAD_SIZE = 48 * 1024 * 1024
LARGE_VOLUME_SIZE = 1024 * 1024
RSS_BUDGET_BYTES = 14 * 1024 * 1024


def _write_split_archive(base: pathlib.Path, payload: bytes, volume_size: int) -> list[pathlib.Path]:
    """Create a COPY-method split archive whose packed data spans volumes."""
    for existing in base.parent.glob(base.name + ".*"):
        existing.unlink()
    source = base.parent / (base.name + ".payload")
    source.write_bytes(payload)
    with multivolumefile.open(base, mode="wb", volume=volume_size) as mvf:
        with py7zr.SevenZipFile(mvf, "w", filters=[{"id": py7zr.FILTER_COPY}]) as archive:
            archive.write(source, "payload.bin")
    source.unlink()
    return sorted(base.parent.glob(base.name + ".*"))


@pytest.fixture(scope="module")
def small_archive(tmp_path_factory) -> tuple[pathlib.Path, bytes, list[pathlib.Path]]:
    tmp_path = tmp_path_factory.mktemp("small_multivolume")
    payload = random.Random(20261208).randbytes(22_000)
    base = tmp_path / "small.7z"
    volumes = _write_split_archive(base, payload, SMALL_VOLUME_SIZE)
    assert len(volumes) == 3
    assert [volume.stat().st_size for volume in volumes[:-1]] == [SMALL_VOLUME_SIZE] * 2
    return base, payload, volumes


def _clone_volumes(volumes: list[pathlib.Path], target_dir: pathlib.Path, name: str) -> list[pathlib.Path]:
    cloned = []
    for index, volume in enumerate(volumes, start=1):
        destination = target_dir / f"{name}.{index:04d}"
        destination.write_bytes(volume.read_bytes())
        cloned.append(destination)
    return cloned


@pytest.mark.files
def test_reader_matches_logical_concatenation(small_archive, tmp_path):
    base, payload, volumes = small_archive
    logical = b"".join(volume.read_bytes() for volume in volumes)
    with MultiVolumeReader(base) as reader:
        assert reader.total_size == len(logical)
        assert reader.volume_count == len(volumes)
        assert reader.stat().st_size == len(logical)

        reader.seek(0)
        sequential = b""
        while True:
            chunk = reader.read(37)
            if not chunk:
                break
            sequential += chunk
        assert sequential == logical

        rng = random.Random(7)
        for _ in range(50):
            offset = rng.randrange(len(logical))
            size = rng.randint(1, 4_096)
            reader.seek(offset)
            assert reader.read(size) == logical[offset : offset + size]


@pytest.mark.files
def test_position_info_tracks_volume_and_logical_offsets(small_archive):
    base, _payload, volumes = small_archive
    volume_size = volumes[0].stat().st_size
    with MultiVolumeReader(base) as reader:
        reader.seek(volume_size - 4)
        before = reader.position_info()
        assert before == VolumePosition(0, volume_size - 4, volume_size - 4)
        reader.read(10)  # straddles the boundary between volume 0 and 1
        after = reader.position_info()
        assert after == VolumePosition(1, 6, volume_size + 6)

        reader.seek(reader.total_size)
        end = reader.position_info()
        assert end.volume_index == len(volumes) - 1
        assert end.logical_offset == reader.total_size
        assert reader.read(128) == b""


@pytest.mark.files
def test_read_across_boundaries_reassembles_member(small_archive):
    base, payload, _volumes = small_archive
    with MultiVolumeReader(base) as reader:
        with py7zr.SevenZipFile(reader, "r") as archive:
            factory = BytesIOFactory(len(payload) + 1024)
            archive.extract(targets=["payload.bin"], factory=factory)
    assert factory.get("payload.bin").read() == payload


@pytest.mark.files
def test_random_seek_extraction_matches_sequential(small_archive):
    base, payload, _volumes = small_archive

    def extract_once() -> bytes:
        with MultiVolumeReader(base) as reader:
            with py7zr.SevenZipFile(reader, "r") as archive:
                # Exercise random addressing before streaming the member.
                reader.seek(0)
                assert reader.read(6) == py7zr.properties.MAGIC_7Z[:6]
                reader.seek(0)
                factory = BytesIOFactory(len(payload) + 1024)
                archive.extract(targets=["payload.bin"], factory=factory)
                return factory.get("payload.bin").read()

    assert extract_once() == payload


@pytest.mark.files
def test_missing_middle_volume_raises(small_archive, tmp_path):
    base, _payload, volumes = small_archive
    cloned = _clone_volumes(volumes, tmp_path, "missing.7z")
    cloned[1].unlink()
    damaged_base = tmp_path / "missing.7z"
    with pytest.raises(MissingVolumeError) as excinfo:
        MultiVolumeReader(damaged_base)
    assert excinfo.value.volume_index == 1


@pytest.mark.files
def test_missing_first_volume_raises_filenotfound(small_archive, tmp_path):
    base, _payload, volumes = small_archive
    cloned = _clone_volumes(volumes, tmp_path, "nofirst.7z")
    cloned[0].unlink()
    # The remaining numbered suffixes start at volume 2, so no archive can be
    # opened from the expected base name at all.
    with pytest.raises((FileNotFoundError, MissingVolumeError)):
        MultiVolumeReader(tmp_path / "nofirst.7z")


@pytest.mark.files
def test_truncated_middle_volume_raises_short_read(small_archive, tmp_path):
    base, _payload, volumes = small_archive
    cloned = _clone_volumes(volumes, tmp_path, "truncated.7z")
    truncated = cloned[1]
    truncated.write_bytes(truncated.read_bytes()[:4_000])
    with pytest.raises(VolumeShortReadError) as excinfo:
        MultiVolumeReader(tmp_path / "truncated.7z")
    error = excinfo.value
    assert error.volume_index == 1
    assert error.expected_size == SMALL_VOLUME_SIZE
    assert error.actual_size == 4_000
    # Logical offset points at where the truncated volume should have ended.
    assert error.logical_offset == 2 * SMALL_VOLUME_SIZE


@pytest.mark.files
def test_short_read_delivers_no_later_volume_data(small_archive, tmp_path):
    base, _payload, volumes = small_archive
    cloned = _clone_volumes(volumes, tmp_path, "nodata.7z")
    cloned[1].write_bytes(cloned[1].read_bytes()[:4_000])
    damaged_base = tmp_path / "nodata.7z"
    output = tmp_path / "out"
    output.mkdir()
    # Construction fails before SevenZipFile can read any member content.
    with pytest.raises(VolumeShortReadError):
        with MultiVolumeReader(damaged_base) as reader:
            with py7zr.SevenZipFile(reader, "r") as archive:
                archive.extractall(path=output)
    assert list(output.glob("**/*")) == []


@pytest.mark.files
def test_normal_end_reads_empty_without_error(small_archive):
    base, _payload, volumes = small_archive
    with MultiVolumeReader(base) as reader:
        reader.seek(reader.total_size)
        assert reader.read(1) == b""
        assert reader.read(4_096) == b""
        assert reader.tell() == reader.total_size


@pytest.mark.files
def test_legacy_multivolumefile_handle_is_validated(small_archive, tmp_path):
    base, payload, volumes = small_archive
    cloned = _clone_volumes(volumes, tmp_path, "legacy.7z")
    legacy_base = tmp_path / "legacy.7z"

    handle = multivolumefile.open(legacy_base, mode="rb")
    try:
        with py7zr.SevenZipFile(handle, "r") as archive:
            factory = BytesIOFactory(len(payload) + 1024)
            archive.extract(targets=["payload.bin"], factory=factory)
            assert factory.get("payload.bin").read() == payload
        # The caller still owns the original handle; py7zr must not have closed it.
        assert not handle.closed
    finally:
        handle.close()

    cloned[1].unlink()
    with multivolumefile.open(legacy_base, mode="rb") as damaged:
        with pytest.raises(MissingVolumeError):
            py7zr.SevenZipFile(damaged, "r")


@pytest.mark.files
def test_three_volume_naming_variants(small_archive, tmp_path):
    base, _payload, volumes = small_archive
    # 3-digit suffixes (.001/.002/.003), as produced by some 7-Zip builds.
    variant_dir = tmp_path / "three_digit"
    variant_dir.mkdir()
    for index, volume in enumerate(volumes, start=1):
        (variant_dir / f"variant.7z.{index:03d}").write_bytes(volume.read_bytes())
    with MultiVolumeReader(variant_dir / "variant.7z") as reader:
        assert reader.volume_count == 3
        assert reader.read(8) == py7zr.properties.MAGIC_7Z[:6] + b"\x00\x04"


@pytest.mark.slow
@pytest.mark.files
def test_large_archive_extraction_rss_budget(tmp_path_factory):
    """A 48 MiB compliant split archive must not balloon reader memory.

    The reader streams volume files without accumulating their contents, so
    the extra peak RSS over an idle baseline stays below 14 MiB even though
    extraction crosses dozens of volume boundaries.
    """
    tmp_path = tmp_path_factory.mktemp("large_multivolume")
    rng = random.Random(48)
    # Chunked generation keeps the fixture itself out of the measured RSS.
    payload_path = tmp_path / "payload.bin"
    remaining = LARGE_PAYLOAD_SIZE
    with payload_path.open("wb") as sink:
        while remaining:
            chunk_size = min(1024 * 1024, remaining)
            sink.write(rng.randbytes(chunk_size))
            remaining -= chunk_size

    base = tmp_path / "large.7z"
    with multivolumefile.open(base, mode="wb", volume=LARGE_VOLUME_SIZE) as mvf:
        with py7zr.SevenZipFile(mvf, "w", filters=[{"id": py7zr.FILTER_COPY}]) as archive:
            archive.write(payload_path, "payload.bin")
    payload_path.unlink()
    volumes = sorted(tmp_path.glob("large.7z.*"))
    assert len(volumes) > 10

    process = psutil.Process()
    baseline_rss = process.memory_info().rss
    peak_rss = baseline_rss

    def sample_rss() -> None:
        nonlocal peak_rss
        peak_rss = max(peak_rss, process.memory_info().rss)

    with MultiVolumeReader(base) as reader:
        assert reader.total_size >= LARGE_PAYLOAD_SIZE
        # Re-sample at every volume boundary: the reader is fully exercised
        # there, so a regression that buffers whole volumes becomes visible.
        original_read = reader.read

        def instrumented_read(size: int = -1) -> bytes:
            sample_rss()
            return original_read(size)

        reader.read = instrumented_read  # type: ignore[method-assign]
        with py7zr.SevenZipFile(reader, "r") as archive:
            archive.extractall(path=None, factory=NullIOFactory())
        sample_rss()

    assert peak_rss - baseline_rss <= RSS_BUDGET_BYTES
