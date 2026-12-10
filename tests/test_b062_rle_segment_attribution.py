"""B062 / UID 78144: synthetic RLE padding versus truncated segment.

The task scenario uses offline synthesized DICOM RLE files:

* a *control* file whose final segment carries legal non-conformant padding
  (the decoded segment is longer than the declared sample plane);
* a *bad* file in which a compressed segment is actually short of content, so
  one pixel band (a full row) is missing even though the header dimensions are
  unchanged.

The acceptance contract exercised here:

* complete frames have identical pixel order and digests through the decode
  (``pydicom.pixels.pixel_array`` / ``Dataset.pixel_array``) and frame
  iteration (``pydicom.pixels.iter_pixels`` / ``Decoder.iter_array``) entries;
* legal segment padding keeps working (warning + truncation to the declared
  plane);
* a confirmed shortage raises a single locatable error naming the owning
  frame and the segment position, and no partial frame reaches the caller;
* an independent healthy file remains readable after the failure;
* the historical ``ValueError`` message wording and the low-level decoders keep
  working.

The fixtures are generated in ``tmp_path`` and use only files bundled with
pydicom, so the module never downloads test data.
"""

from __future__ import annotations

import hashlib
import warnings
from pathlib import Path

import pytest

try:
    import numpy as np

    HAVE_NP = True
except ImportError:  # pragma: no cover
    HAVE_NP = False

from pydicom import dcmread, dcmwrite
from pydicom.data import get_testdata_file
from pydicom.dataset import Dataset, FileMetaDataset
from pydicom.encaps import encapsulate, get_frame
from pydicom.errors import RLESegmentDecodeError
from pydicom.pixels import iter_pixels, pixel_array
from pydicom.pixels.decoders import RLELosslessDecoder
from pydicom.pixels.decoders.native import (
    _rle_decode_frame as native_rle_decode_frame,
)
from pydicom.pixels.encoders.native import _encode_rle_row
from pydicom.pixel_data_handlers.rle_handler import (
    _rle_decode_frame as legacy_rle_decode_frame,
)
from pydicom.uid import RLELossless, generate_uid

pytestmark = pytest.mark.skipif(not HAVE_NP, reason="NumPy is not available")


ROWS = 8
COLS = 16


# ---------------------------------------------------------------------------
# Synthetic RLE / DICOM builders
# ---------------------------------------------------------------------------


def _plane(frame_index: int, rows: int = ROWS, cols: int = COLS) -> bytes:
    """Deterministic row/column gradient plane, distinct per frame."""
    return bytes(
        (r * 7 + c * 3 + frame_index * 101) & 0xFF
        for r in range(rows)
        for c in range(cols)
    )


def _rle_segment(
    plane: bytes,
    columns: int = COLS,
    *,
    drop_last_row: bool = False,
    tail_cut: int = 0,
    extra: bytes = b"",
) -> bytes:
    """Encode one 8-bit RLE segment, optionally mutating its tail."""
    rows = [plane[i : i + columns] for i in range(0, len(plane), columns)]
    parts: list[bytes] = []
    for index, row in enumerate(rows):
        if drop_last_row and index == len(rows) - 1:
            continue
        parts.append(_encode_rle_row(row))
    segment = b"".join(parts)
    if tail_cut:
        segment = segment[:-tail_cut]
    return segment + extra


def _rle_frame(segments: list[bytes]) -> bytes:
    """Wrap encoded segments in a 64-byte little-endian RLE header."""
    import struct

    header = bytearray(64)
    nr_segments = len(segments)
    struct.pack_into("<L", header, 0, nr_segments)
    offsets = [64]
    for segment in segments[:-1]:
        offsets.append(offsets[-1] + len(segment))
    for index, offset in enumerate(offsets):
        struct.pack_into("<L", header, 4 + 4 * index, offset)
    return bytes(header) + b"".join(segments)


def _write_dicom(
    path: Path,
    frames: list[bytes],
    *,
    rows: int = ROWS,
    columns: int = COLS,
    samples: int = 1,
    bits: int = 8,
    photometric: str = "MONOCHROME2",
    planar_configuration: int | None = None,
) -> Path:
    file_meta = FileMetaDataset()
    file_meta.MediaStorageSOPClassUID = "1.2.840.10008.5.1.4.1.1.7"
    file_meta.MediaStorageSOPInstanceUID = generate_uid()
    file_meta.TransferSyntaxUID = RLELossless
    file_meta.ImplementationClassUID = generate_uid()

    ds = Dataset()
    ds.file_meta = file_meta
    ds.SOPClassUID = file_meta.MediaStorageSOPClassUID
    ds.SOPInstanceUID = file_meta.MediaStorageSOPInstanceUID
    ds.Modality = "CT"
    ds.PatientName = "B062"
    ds.Rows = rows
    ds.Columns = columns
    ds.SamplesPerPixel = samples
    ds.PhotometricInterpretation = photometric
    ds.BitsAllocated = bits
    ds.BitsStored = bits
    ds.HighBit = bits - 1
    ds.PixelRepresentation = 0
    ds.NumberOfFrames = len(frames)
    if planar_configuration is not None:
        ds.PlanarConfiguration = planar_configuration
    ds.PixelData = encapsulate(frames)

    dcmwrite(str(path), ds, enforce_file_format=True)
    return path


def _digest(array: np.ndarray) -> str:
    return hashlib.sha256(np.ascontiguousarray(array).tobytes()).hexdigest()


def _plane_array(plane: bytes, rows: int = ROWS, cols: int = COLS) -> np.ndarray:
    return np.frombuffer(plane, dtype=np.uint8).reshape(rows, cols).copy()


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture()
def planes() -> list[bytes]:
    return [_plane(0), _plane(1)]


@pytest.fixture()
def control_pad_path(tmp_path: Path, planes: list[bytes]) -> Path:
    """Two healthy frames; frame 1's only segment has one legal extra band."""
    extra_band = _encode_rle_row(bytes([0x5A]) * COLS)
    frames = []
    for index, plane in enumerate(planes):
        segment = _rle_segment(plane, extra=extra_band if index == 1 else b"")
        frames.append(_rle_frame([segment]))
    return _write_dicom(tmp_path / "control_padded_last_segment.dcm", frames)


@pytest.fixture()
def bad_band_path(tmp_path: Path, planes: list[bytes]) -> Path:
    """Frame 1's segment omits the encoded last row: exactly one band short."""
    frames = []
    for index, plane in enumerate(planes):
        segment = _rle_segment(plane, drop_last_row=index == 1)
        frames.append(_rle_frame([segment]))
    return _write_dicom(tmp_path / "bad_missing_band.dcm", frames)


@pytest.fixture()
def bad_tail_path(tmp_path: Path, planes: list[bytes]) -> Path:
    """Frame 1's compressed fragment is cut a few bytes at its tail."""
    frames = []
    for index, plane in enumerate(planes):
        segment = _rle_segment(plane, tail_cut=3 if index == 1 else 0)
        frames.append(_rle_frame([segment]))
    return _write_dicom(tmp_path / "bad_truncated_tail.dcm", frames)


@pytest.fixture()
def bad16_path(tmp_path: Path) -> tuple[Path, int, int]:
    """Three 16-bit frames (2 segments each); frame 1 header segment 1 cut."""

    def plane16(frame_index: int) -> bytes:
        values = [
            (r * 1000 + c * 7 + frame_index * 5000) & 0xFFFF
            for r in range(ROWS)
            for c in range(COLS)
        ]
        return b"".join(struct_pack_u16(value) for value in values)

    def struct_pack_u16(value: int) -> bytes:
        return bytes((value & 0xFF, (value >> 8) & 0xFF))

    frames = []
    for frame_index in range(3):
        plane = plane16(frame_index)
        segments = []
        # The encoder orders the high-byte plane at header segment 0 and the
        # low-byte plane at header segment 1.
        for header_index, byte_offset in enumerate((1, 0)):
            sample_plane = plane[byte_offset::2]
            segment = _rle_segment(sample_plane)
            if frame_index == 1 and header_index == 1:
                segment = segment[:-4]
            segments.append(segment)
        frames.append(_rle_frame(segments))

    path = _write_dicom(tmp_path / "bad_16bit_segment1.dcm", frames, bits=16)
    return path, 1, 1


@pytest.fixture()
def bad_rgb_path(tmp_path: Path) -> tuple[Path, int, int]:
    """Two 8-bit RGB frames (3 segments); frame 1 segment 2 is truncated."""
    frames = []
    for frame_index in range(2):
        channels = [
            bytes(
                (r * 3 + c + ch * 17 + frame_index * 101) & 0xFF
                for r in range(ROWS)
                for c in range(COLS)
            )
            for ch in range(3)
        ]
        segments = []
        for segment_index, channel in enumerate(channels):
            segment = _rle_segment(channel)
            if frame_index == 1 and segment_index == 2:
                segment = segment[:-3]
            segments.append(segment)
        frames.append(_rle_frame(segments))

    path = _write_dicom(
        tmp_path / "bad_rgb_segment2.dcm",
        frames,
        samples=3,
        photometric="RGB",
        planar_configuration=1,
    )
    return path, 1, 2


@pytest.fixture()
def good_path(tmp_path: Path, planes: list[bytes]) -> Path:
    segment = _rle_segment(planes[0])
    return _write_dicom(tmp_path / "independent_good.dcm", [_rle_frame([segment])])


# ---------------------------------------------------------------------------
# Legal padding and cross-entry parity for complete frames
# ---------------------------------------------------------------------------


def test_b062_control_padding_still_decodes_with_warning(
    control_pad_path: Path, planes: list[bytes]
) -> None:
    """The padded control is accepted; the extra band is truncated away."""
    ds = dcmread(str(control_pad_path))
    with pytest.warns(UserWarning, match="non-conformant padding"):
        all_frames = pixel_array(ds, raw=True)

    assert all_frames.shape == (2, ROWS, COLS)
    np.testing.assert_array_equal(all_frames[0], _plane_array(planes[0]))
    np.testing.assert_array_equal(all_frames[1], _plane_array(planes[1]))

    # The same warning is produced by the legacy handler backend.
    legacy_ds = dcmread(str(control_pad_path))
    legacy_ds.pixel_array_options(use_v2_backend=True)
    with pytest.warns(UserWarning, match="non-conformant padding"):
        legacy_all = legacy_ds.pixel_array
    np.testing.assert_array_equal(legacy_all, all_frames)


@pytest.mark.parametrize("entry", ["index", "iterator", "aggregate", "path_iter"])
def test_b062_complete_frames_have_same_order_and_digest(
    control_pad_path: Path, planes: list[bytes], entry: str
) -> None:
    """Every entry yields the canonical frame order and identical digests."""
    expected = [_plane_array(plane) for plane in planes]
    expected_digests = [_digest(frame) for frame in expected]

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        if entry == "index":
            got = [
                pixel_array(dcmread(str(control_pad_path)), index=i, raw=True)
                for i in range(2)
            ]
        elif entry == "iterator":
            got = list(iter_pixels(dcmread(str(control_pad_path)), raw=True))
        elif entry == "aggregate":
            aggregate = pixel_array(dcmread(str(control_pad_path)), raw=True)
            got = [aggregate[i] for i in range(2)]
        else:
            got = list(iter_pixels(str(control_pad_path), raw=True))

    assert [_digest(frame) for frame in got] == expected_digests
    for frame, want in zip(got, expected):
        np.testing.assert_array_equal(frame, want)


def test_b062_healthy_16bit_entries_agree_on_realistic_layout(
    tmp_path: Path,
) -> None:
    """16-bit multi-segment frames match across all four entry styles."""
    values = [
        (r * 1000 + c * 7 + i * 5000) & 0xFFFF
        for i in range(3)
        for r in range(ROWS)
        for c in range(COLS)
    ]
    planes16 = [
        np.asarray(
            values[i * ROWS * COLS : (i + 1) * ROWS * COLS], dtype="<u2"
        ).reshape(ROWS, COLS)
        for i in range(3)
    ]
    frames = []
    for frame_index in range(3):
        plane_bytes = planes16[frame_index].astype("<u2").tobytes()
        segments = [_rle_segment(plane_bytes[byte_offset::2]) for byte_offset in (1, 0)]
        frames.append(_rle_frame(segments))
    path = _write_dicom(tmp_path / "good16.dcm", frames, bits=16)

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        aggregate = pixel_array(dcmread(str(path)), raw=True)
        indexed = [pixel_array(dcmread(str(path)), index=i, raw=True) for i in range(3)]
        iterated = list(iter_pixels(dcmread(str(path)), raw=True))
        decoder_frames = [
            arr
            for arr, _ in RLELosslessDecoder.iter_array(dcmread(str(path)), raw=True)
        ]

    for i, want in enumerate(planes16):
        np.testing.assert_array_equal(aggregate[i], want)
        np.testing.assert_array_equal(indexed[i], want)
        np.testing.assert_array_equal(iterated[i], want)
        np.testing.assert_array_equal(decoder_frames[i], want)
        assert _digest(indexed[i]) == _digest(iterated[i]) == _digest(aggregate[i])


# ---------------------------------------------------------------------------
# Truncation attribution and no output downstream
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "fixture_name,frame_index,segment_index,exact_actual",
    [
        ("bad_band_path", 1, 0, ROWS * COLS - COLS),
        ("bad_tail_path", 1, 0, None),
    ],
)
def test_b062_truncated_8bit_failure_is_located(
    request: pytest.FixtureRequest,
    fixture_name: str,
    frame_index: int,
    segment_index: int,
    exact_actual: int | None,
) -> None:
    path: Path = request.getfixturevalue(fixture_name)

    def assert_attributed(exc: RLESegmentDecodeError) -> None:
        assert isinstance(exc, ValueError)
        assert exc.frame_index == frame_index
        assert exc.segment_index == segment_index
        assert exc.expected_length == ROWS * COLS
        assert exc.actual_length < exc.expected_length
        if exact_actual is not None:
            assert exc.actual_length == exact_actual
        message = str(exc)
        assert f"frame_index={frame_index}" in message
        assert f"segment_index={segment_index}" in message
        assert "doesn't match the expected amount" in message

    entries = [
        lambda: pixel_array(str(path), raw=True),
        lambda: pixel_array(dcmread(str(path)), raw=True),
        lambda: pixel_array(dcmread(str(path)), index=frame_index, raw=True),
        lambda: list(iter_pixels(dcmread(str(path)), raw=True)),
        lambda: list(iter_pixels(dcmread(str(path)), indices=[frame_index], raw=True)),
        lambda: dcmread(str(path)).pixel_array,
        lambda: RLELosslessDecoder.as_array(
            dcmread(str(path)), index=frame_index, raw=True
        ),
        lambda: list(RLELosslessDecoder.iter_array(dcmread(str(path)), raw=True)),
    ]
    for entry in entries:
        with pytest.raises(RLESegmentDecodeError) as exc_info:
            entry()
        assert_attributed(exc_info.value)

    # The deprecated PDH backend reports the same coordinates/type.
    legacy_ds = dcmread(str(path))
    legacy_ds.pixel_array_options(use_v2_backend=True)
    with pytest.raises(RLESegmentDecodeError) as exc_info:
        legacy_ds.pixel_array
    assert_attributed(exc_info.value)


def test_b062_truncated_16bit_names_physical_segment(
    bad16_path: tuple[Path, int, int],
) -> None:
    path, frame_index, segment_index = bad16_path
    with pytest.raises(RLESegmentDecodeError) as exc_info:
        pixel_array(dcmread(str(path)), raw=True)
    exc = exc_info.value
    assert exc.frame_index == frame_index
    assert exc.segment_index == segment_index
    assert exc.expected_length == ROWS * COLS
    assert exc.actual_length == ROWS * COLS - 4
    assert f"frame_index={frame_index}" in str(exc)
    assert f"segment_index={segment_index}" in str(exc)


def test_b062_truncated_rgb_names_channel_segment(
    bad_rgb_path: tuple[Path, int, int],
) -> None:
    path, frame_index, segment_index = bad_rgb_path
    with pytest.raises(RLESegmentDecodeError) as exc_info:
        list(iter_pixels(dcmread(str(path)), raw=True))
    exc = exc_info.value
    assert exc.frame_index == frame_index
    assert exc.segment_index == segment_index
    assert exc.expected_length == ROWS * COLS


def test_b062_stream_yields_good_prefix_then_stops_at_owner(
    bad_band_path: Path, planes: list[bytes]
) -> None:
    """The good frame is delivered; the bad frame is never yielded."""
    iterator = iter_pixels(dcmread(str(bad_band_path)), raw=True)
    first = next(iterator)
    np.testing.assert_array_equal(first, _plane_array(planes[0]))

    with pytest.raises(RLESegmentDecodeError) as exc_info:
        next(iterator)
    assert exc_info.value.frame_index == 1
    assert exc_info.value.segment_index == 0

    # A fresh handle reproduces the same single locatable failure.
    with pytest.raises(RLESegmentDecodeError) as again:
        pixel_array(dcmread(str(bad_band_path)), index=1, raw=True)
    assert again.value.frame_index == 1
    assert again.value.segment_index == 0


def test_b062_aggregate_returns_no_partial_array(bad_band_path: Path) -> None:
    with pytest.raises(RLESegmentDecodeError):
        pixel_array(dcmread(str(bad_band_path)), raw=True)


# ---------------------------------------------------------------------------
# Isolation and backward compatibility
# ---------------------------------------------------------------------------


def test_b062_independent_good_file_stays_readable(
    bad_band_path: Path,
    bad16_path: tuple[Path, int, int],
    control_pad_path: Path,
    good_path: Path,
    planes: list[bytes],
) -> None:
    """Failures on one file must not poison access to independent files."""
    for path in (bad_band_path, bad16_path[0]):
        with pytest.raises(RLESegmentDecodeError):
            pixel_array(dcmread(str(path)), raw=True)
        with pytest.raises(RLESegmentDecodeError):
            list(iter_pixels(str(path), raw=True))

    good_array = pixel_array(str(good_path), raw=True)
    np.testing.assert_array_equal(good_array, _plane_array(planes[0]))
    good_iter = list(iter_pixels(good_path, raw=True))
    np.testing.assert_array_equal(good_iter[0], _plane_array(planes[0]))
    np.testing.assert_array_equal(dcmread(str(good_path)).pixel_array, good_array)

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        control = pixel_array(str(control_pad_path), raw=True)
    assert control.shape == (2, ROWS, COLS)


def test_b062_low_level_keeps_historical_message_and_adds_location() -> None:
    """The bundled truncated MR_small_RLE frame keeps the old wording."""
    ds = dcmread(get_testdata_file("MR_small_RLE.dcm"))
    frame = get_frame(ds.PixelData, 0)
    kwargs = dict(
        rows=ds.Rows,
        columns=ds.Columns,
        nr_samples=ds.SamplesPerPixel,
        nr_bits=ds.BitsAllocated,
    )

    for decode in (native_rle_decode_frame, legacy_rle_decode_frame):
        with pytest.raises(
            RLESegmentDecodeError, match=r"amount \(4095 vs\. 4096 bytes\)"
        ) as exc_info:
            decode(frame[:-1], frame_index=3, **kwargs)
        exc = exc_info.value
        assert exc.frame_index == 3
        assert exc.segment_index == 1
        assert exc.actual_length == 4095
        assert exc.expected_length == 4096


def test_b062_exception_is_value_error_and_carries_coordinates() -> None:
    exc = RLESegmentDecodeError(
        "boom",
        frame_index=2,
        segment_index=4,
        expected_length=10,
        actual_length=6,
    )
    assert isinstance(exc, ValueError)
    assert exc.frame_index == 2
    assert exc.segment_index == 4
    assert exc.expected_length == 10
    assert exc.actual_length == 6
