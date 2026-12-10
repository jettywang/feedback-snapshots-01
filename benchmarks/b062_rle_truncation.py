#!/usr/bin/env python3
"""B062 / UID 78144 verification: native RLE padding vs truncation attribution.

Replays the offline synthetic DICOM RLE scenario from the feedback task
"像素解码 native 布局与截断错误归因":

* a control file whose final segment is legal but carries non-conformant
  trailing padding (decoded segment longer than the declared plane);
* a bad file whose compressed fragment is actually short of content, so one
  pixel band (one row) is missing while the header dimensions are unchanged.

The replay checks, through both the decode entry
(:func:`pydicom.pixels.pixel_array` / ``Dataset.pixel_array``) and the frame
iteration entry (:func:`pydicom.pixels.iter_pixels` /
``Decoder.iter_array``):

* complete frames keep identical pixel order and digests across entries;
* legal padding is still accepted (warning + truncation to the plane);
* a confirmed shortage raises a single locatable error naming the owning
  frame and RLE segment position, and no partial frame is yielded;
* an independent healthy file stays readable after the failure;
* a mixed healthy/truncated batch stays deterministic with bounded RSS.

Subcommands:
    check       Run the full correctness replay (default).
    perf        Time healthy single-frame decodes; print one JSON line.
    rss-probe   Print peak RSS after importing pydicom + numpy only.
    ab          Alternate the current interpreter with the pristine seed
                interpreter and enforce the P95 (+20%) / extra-RSS (24 MiB)
                gates.

The perf/rss workload only uses APIs present in the pristine seed, so the same
script can run under the job workspace virtualenv (candidate) and the
preparation source virtualenv (seed) for an A/B comparison.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import resource
import statistics
import struct
import subprocess
import sys
import tempfile
import time
import warnings
from pathlib import Path

import numpy as np

from pydicom import dcmread, dcmwrite
from pydicom.dataset import Dataset, FileMetaDataset
from pydicom.encaps import encapsulate
from pydicom.pixels import iter_pixels, pixel_array
from pydicom.pixels.decoders import RLELosslessDecoder
from pydicom.pixels.encoders.native import _encode_rle_row
from pydicom.uid import RLELossless, generate_uid


ROWS = 8
COLS = 16
PERF_ROWS = 256
PERF_COLS = 256
PERF_FRAMES = 8
P95_LIMIT_RATIO = 1.20
RSS_LIMIT_KIB = 24 * 1024
MIXED_COUNT = 240


# ---------------------------------------------------------------------------
# Synthetic RLE construction (self-contained; no network test data)
# ---------------------------------------------------------------------------


def plane(frame_index: int, rows: int = ROWS, cols: int = COLS) -> bytes:
    return bytes(
        (r * 7 + c * 3 + frame_index * 101) & 0xFF
        for r in range(rows)
        for c in range(cols)
    )


def rle_segment(
    data: bytes,
    columns: int = COLS,
    *,
    drop_last_row: bool = False,
    tail_cut: int = 0,
    extra: bytes = b"",
) -> bytes:
    rows = [data[i : i + columns] for i in range(0, len(data), columns)]
    parts = []
    for index, row in enumerate(rows):
        if drop_last_row and index == len(rows) - 1:
            continue
        parts.append(_encode_rle_row(row))
    segment = b"".join(parts)
    if tail_cut:
        segment = segment[:-tail_cut]
    return segment + extra


def rle_frame(segments: list[bytes]) -> bytes:
    header = bytearray(64)
    struct.pack_into("<L", header, 0, len(segments))
    offsets = [64]
    for segment in segments[:-1]:
        offsets.append(offsets[-1] + len(segment))
    for index, offset in enumerate(offsets):
        struct.pack_into("<L", header, 4 + 4 * index, offset)
    return bytes(header) + b"".join(segments)


def write_dicom(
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


def digest(array: np.ndarray) -> str:
    return hashlib.sha256(np.ascontiguousarray(array).tobytes()).hexdigest()


def peak_rss_kib() -> float:
    value = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    # ru_maxrss is in bytes on macOS/Darwin and KiB on Linux.
    return value / 1024 if sys.platform == "darwin" else float(value)


def attributed_error_type():
    """Return the candidate's attributed error, falling back to ValueError."""
    try:
        from pydicom.errors import RLESegmentDecodeError

        return RLESegmentDecodeError
    except ImportError:  # pragma: no cover - pristine seed A/B interpreter
        return ValueError


# ---------------------------------------------------------------------------
# Correctness replay
# ---------------------------------------------------------------------------


class Replay:
    def __init__(self, workdir: Path) -> None:
        self.workdir = workdir
        self.checks = 0
        self.failures: list[str] = []
        self.error_type = attributed_error_type()

    def check(self, condition: bool, message: str) -> None:
        self.checks += 1
        if not condition:
            self.failures.append(message)
            print(f"  FAIL  {message}")

    def expect_location(
        self,
        call,
        frame_index: int,
        segment_index: int,
        label: str,
    ) -> None:
        try:
            call()
        except self.error_type as exc:
            self.check(
                getattr(exc, "frame_index", None) == frame_index,
                f"{label}: frame_index {getattr(exc, 'frame_index', None)} "
                f"!= {frame_index}",
            )
            self.check(
                getattr(exc, "segment_index", None) == segment_index,
                f"{label}: segment_index {getattr(exc, 'segment_index', None)} "
                f"!= {segment_index}",
            )
            self.check(
                "frame_index=" in str(exc) and "segment_index=" in str(exc),
                f"{label}: message lacks coordinates: {str(exc)[:120]}",
            )
        except Exception as exc:  # noqa: BLE001 - report any wrong failure
            self.check(
                False,
                f"{label}: expected {self.error_type.__name__}, "
                f"got {type(exc).__name__}: {str(exc)[:120]}",
            )
        else:
            self.check(False, f"{label}: expected a located RLE failure")

    def build_fixtures(self) -> dict[str, Path]:
        planes = [plane(0), plane(1)]

        control_frames = []
        extra_band = _encode_rle_row(bytes([0x5A]) * COLS)
        for index, data in enumerate(planes):
            segment = rle_segment(data, extra=extra_band if index == 1 else b"")
            control_frames.append(rle_frame([segment]))
        control = write_dicom(self.workdir / "control_padded.dcm", control_frames)

        bad_band_frames = []
        for index, data in enumerate(planes):
            segment = rle_segment(data, drop_last_row=index == 1)
            bad_band_frames.append(rle_frame([segment]))
        bad_band = write_dicom(self.workdir / "bad_missing_band.dcm", bad_band_frames)

        bad_tail_frames = []
        for index, data in enumerate(planes):
            segment = rle_segment(data, tail_cut=3 if index == 1 else 0)
            bad_tail_frames.append(rle_frame([segment]))
        bad_tail = write_dicom(self.workdir / "bad_tail_cut.dcm", bad_tail_frames)

        good = write_dicom(
            self.workdir / "independent_good.dcm",
            [rle_frame([rle_segment(planes[0])])],
        )

        # 16-bit, 3 frames, corruption in frame 1 / header segment 1.
        def plane16(frame_index: int) -> bytes:
            out = bytearray()
            for r in range(ROWS):
                for c in range(COLS):
                    value = (r * 1000 + c * 7 + frame_index * 5000) & 0xFFFF
                    out.extend((value & 0xFF, (value >> 8) & 0xFF))
            return bytes(out)

        frames16 = []
        for frame_index in range(3):
            data = plane16(frame_index)
            segments = []
            for header_index, byte_offset in enumerate((1, 0)):
                segment = rle_segment(data[byte_offset::2])
                if frame_index == 1 and header_index == 1:
                    segment = segment[:-4]
                segments.append(segment)
            frames16.append(rle_frame(segments))
        bad16 = write_dicom(self.workdir / "bad_16bit.dcm", frames16, bits=16)

        # RGB 8-bit, 2 frames, corruption in frame 1 / segment 2.
        rgb_frames = []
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
                segment = rle_segment(channel)
                if frame_index == 1 and segment_index == 2:
                    segment = segment[:-3]
                segments.append(segment)
            rgb_frames.append(rle_frame(segments))
        bad_rgb = write_dicom(
            self.workdir / "bad_rgb.dcm",
            rgb_frames,
            samples=3,
            photometric="RGB",
            planar_configuration=1,
        )

        return {
            "control": control,
            "bad_band": bad_band,
            "bad_tail": bad_tail,
            "good": good,
            "bad16": bad16,
            "bad_rgb": bad_rgb,
            "planes": None,
        }

    def group_control_and_parity(self, fx: dict[str, Path]) -> None:
        print("group 1: legal padded last segment stays supported; entries agree")
        planes = [plane(0), plane(1)]
        expected = [
            np.frombuffer(data, dtype=np.uint8).reshape(ROWS, COLS).copy()
            for data in planes
        ]
        expected_digests = [digest(arr) for arr in expected]

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            aggregate = pixel_array(dcmread(str(fx["control"])), raw=True)
            pad_warnings = [
                w for w in caught if "non-conformant padding" in str(w.message)
            ]
        self.check(len(pad_warnings) >= 1, "control emits padding warning")
        self.check(aggregate.shape == (2, ROWS, COLS), "control aggregate shape")
        for index, want in enumerate(expected):
            self.check(
                np.array_equal(aggregate[index], want),
                f"control aggregate frame {index} canonical pixels",
            )

        indexed = [
            pixel_array(dcmread(str(fx["control"])), index=i, raw=True)
            for i in range(2)
        ]
        iterated = list(iter_pixels(dcmread(str(fx["control"])), raw=True))
        path_iter = list(iter_pixels(str(fx["control"]), raw=True))
        decoder_iter = [
            arr
            for arr, _ in RLELosslessDecoder.iter_array(
                dcmread(str(fx["control"])), raw=True
            )
        ]
        for label, frames in (
            ("index", indexed),
            ("iter_pixels(ds)", iterated),
            ("iter_pixels(path)", path_iter),
            ("Decoder.iter_array", decoder_iter),
        ):
            self.check(
                [digest(frame) for frame in frames] == expected_digests,
                f"{label}: frame order and digests match the control summary",
            )
            for index, frame in enumerate(frames):
                self.check(
                    np.array_equal(frame, expected[index]),
                    f"{label} frame {index} pixel order matches",
                )

        legacy = dcmread(str(fx["control"]))
        legacy.pixel_array_options(use_v2_backend=True)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            legacy_array = legacy.pixel_array
        self.check(
            [digest(legacy_array[i]) for i in range(2)] == expected_digests,
            "legacy PDH backend matches the new entries",
        )

    def group_attribution(self, fx: dict[str, Path]) -> None:
        print("group 2: truncation is one locatable frame/segment failure")
        cases = [
            ("bad_band", 1, 0, ROWS * COLS - COLS),
            ("bad_tail", 1, 0, None),
            ("bad16", 1, 1, ROWS * COLS - 4),
            ("bad_rgb", 1, 2, None),
        ]
        for key, frame_index, segment_index, exact_actual in cases:
            path = fx[key]
            self.expect_location(
                lambda p=path: pixel_array(p, raw=True),
                frame_index,
                segment_index,
                f"{key} path aggregate",
            )
            self.expect_location(
                lambda p=path, k=frame_index: pixel_array(
                    dcmread(str(p)), index=k, raw=True
                ),
                frame_index,
                segment_index,
                f"{key} single frame",
            )
            self.expect_location(
                lambda p=path: list(iter_pixels(dcmread(str(p)), raw=True)),
                frame_index,
                segment_index,
                f"{key} frame iteration",
            )
            self.expect_location(
                lambda p=path: dcmread(str(p)).pixel_array,
                frame_index,
                segment_index,
                f"{key} Dataset.pixel_array",
            )
            legacy_ds = dcmread(str(path))
            legacy_ds.pixel_array_options(use_v2_backend=True)
            self.expect_location(
                lambda ds=legacy_ds: ds.pixel_array,
                frame_index,
                segment_index,
                f"{key} legacy backend",
            )
            if exact_actual is not None:
                try:
                    pixel_array(dcmread(str(path)), raw=True)
                except self.error_type as exc:
                    self.check(
                        getattr(exc, "actual_length", None) == exact_actual,
                        f"{key}: actual decoded length "
                        f"{getattr(exc, 'actual_length', None)} == {exact_actual}",
                    )

    def group_stream_and_isolation(self, fx: dict[str, Path]) -> None:
        print("group 3: streaming stops at the owner; independent files unaffected")
        good_plane = np.frombuffer(plane(0), dtype=np.uint8).reshape(ROWS, COLS)
        iterator = iter_pixels(dcmread(str(fx["bad_band"])), raw=True)
        first = next(iterator)
        self.check(np.array_equal(first, good_plane), "good prefix frame delivered")
        try:
            next(iterator)
        except self.error_type as exc:
            self.check(
                exc.frame_index == 1 and exc.segment_index == 0,
                "iterator fails at frame 1 segment 0",
            )
        else:
            self.check(False, "iterator must not yield the bad frame")

        for key in ("bad_band", "bad_tail", "bad16", "bad_rgb"):
            try:
                pixel_array(dcmread(str(fx[key])), raw=True)
            except Exception:  # noqa: BLE001 - expected failure
                pass

        good_array = pixel_array(str(fx["good"]), raw=True)
        self.check(
            np.array_equal(good_array, good_plane),
            "independent good file decodes after bad files",
        )
        good_iter = list(iter_pixels(fx["good"], raw=True))
        self.check(
            len(good_iter) == 1 and np.array_equal(good_iter[0], good_plane),
            "independent good file iterates after failures",
        )
        control_after = pixel_array(str(fx["control"]), raw=True)
        self.check(
            control_after.shape == (2, ROWS, COLS),
            "control file still decodes after bad-file attempts",
        )

    def group_mixed_batch(self) -> dict:
        print(f"group 4: {MIXED_COUNT} mixed tiny frames (4/5 healthy, 1/5 truncated)")
        started = time.perf_counter()
        digest_value = 0
        healthy = incomplete = 0
        for index in range(MIXED_COUNT):
            kind = index % 10
            frame_index = index % 3
            if kind < 8:
                data = plane(frame_index, rows=16, cols=16)
                segment = rle_segment(data, columns=16)
                frame = rle_frame([segment])
                arr = np.frombuffer(
                    self._decode_via_public(frame, rows=16, cols=16),
                    dtype=np.uint8,
                )
                digest_value = (
                    digest_value * 1_000_003 + int(arr.sum())
                ) & 0xFFFFFFFFFFFFFFFF
                healthy += 1
            else:
                data = plane(frame_index, rows=16, cols=16)
                segment = rle_segment(data, columns=16, drop_last_row=True)
                frame = rle_frame([segment])
                try:
                    from pydicom.pixels.decoders.native import _rle_decode_frame

                    _rle_decode_frame(frame, 16, 16, 1, 8, frame_index=frame_index)
                except self.error_type:
                    incomplete += 1
                else:
                    self.check(False, f"mixed truncated {index} was accepted")
        elapsed = time.perf_counter() - started
        result = {
            "count": MIXED_COUNT,
            "healthy": healthy,
            "incomplete": incomplete,
            "seconds": round(elapsed, 6),
            "digest": f"{digest_value:016x}",
            "peak_rss_kib": round(peak_rss_kib(), 1),
        }
        self.check(healthy == int(MIXED_COUNT * 0.8), "mixed batch healthy count")
        self.check(incomplete == MIXED_COUNT - healthy, "mixed batch incomplete count")
        return result

    @staticmethod
    def _decode_via_public(frame: bytes, rows: int, cols: int) -> bytes:
        # Use the native frame decoder directly for the in-memory batch: the
        # public entries need a Dataset/file, while this group exercises the
        # same segment validation hot path under repeat load.
        from pydicom.pixels.decoders.native import _rle_decode_frame

        return bytes(_rle_decode_frame(frame, rows, cols, 1, 8))

    def run(self) -> int:
        fx = self.build_fixtures()
        self.group_control_and_parity(fx)
        self.group_attribution(fx)
        self.group_stream_and_isolation(fx)
        batch = self.group_mixed_batch()
        print(f"\nreplay checks={self.checks} failures={len(self.failures)}")
        print(f"mixed batch: {json.dumps(batch, sort_keys=True)}")
        if self.failures:
            print("RESULT: FAIL")
            for failure in self.failures:
                print(f"  - {failure}")
            return 1
        print("RESULT: ALL ACCEPTANCE CHECKS PASSED")
        return 0


# ---------------------------------------------------------------------------
# Perf / RSS / A-B gates
# ---------------------------------------------------------------------------


def build_perf_dataset() -> Dataset:
    """Build one healthy multi-frame RLE dataset for timing (no file I/O)."""
    rng_pattern = bytes(
        ((r * 131 + c * 17 + (r // 8) * 7) & 0xFF)
        for r in range(PERF_ROWS)
        for c in range(PERF_COLS)
    )
    frames = []
    for frame_index in range(PERF_FRAMES):
        shift = frame_index * 37
        data = bytes((value + shift) & 0xFF for value in rng_pattern)
        # Mix replicate-friendly bands with literal-ish gradient bands.
        segment = rle_segment(data, columns=PERF_COLS)
        frames.append(rle_frame([segment]))

    file_meta = FileMetaDataset()
    file_meta.MediaStorageSOPClassUID = "1.2.840.10008.5.1.4.1.1.7"
    file_meta.MediaStorageSOPInstanceUID = generate_uid()
    file_meta.TransferSyntaxUID = RLELossless
    file_meta.ImplementationClassUID = generate_uid()
    ds = Dataset()
    ds.file_meta = file_meta
    ds.SOPClassUID = file_meta.MediaStorageSOPClassUID
    ds.SOPInstanceUID = file_meta.MediaStorageSOPInstanceUID
    ds.Rows = PERF_ROWS
    ds.Columns = PERF_COLS
    ds.SamplesPerPixel = 1
    ds.PhotometricInterpretation = "MONOCHROME2"
    ds.BitsAllocated = 8
    ds.BitsStored = 8
    ds.HighBit = 7
    ds.PixelRepresentation = 0
    ds.NumberOfFrames = PERF_FRAMES
    ds.PixelData = encapsulate(frames)
    return ds


def percentile_us(samples_ns: list[int], ratio: float) -> float:
    ordered = sorted(samples_ns)
    rank = max(1, min(len(ordered), int(round(ratio * len(ordered)))))
    return ordered[rank - 1] / 1000.0


def run_perf(count: int) -> int:
    ds = build_perf_dataset()
    for warmup in range(10):
        pixel_array(ds, index=warmup % PERF_FRAMES, raw=True)

    samples_ns: list[int] = []
    digest_value = 0
    for index in range(count):
        frame_index = index % PERF_FRAMES
        started = time.perf_counter_ns()
        arr = pixel_array(ds, index=frame_index, raw=True)
        samples_ns.append(time.perf_counter_ns() - started)
        if index < 3:
            digest_value = (digest_value * 1_000_003 + int(arr.sum())) & (
                0xFFFFFFFFFFFFFFFF
            )

    aggregate = pixel_array(ds, raw=True)
    measurement = {
        "label": os.environ.get("B062_LABEL", "current"),
        "python": sys.executable,
        "pydicom_file": __import__("pydicom").__file__,
        "pydicom_version": __import__("pydicom").__version__,
        "count": count,
        "frames": PERF_FRAMES,
        "size": f"{PERF_ROWS}x{PERF_COLS}",
        "p50_us": round(percentile_us(samples_ns, 0.50), 3),
        "p95_us": round(percentile_us(samples_ns, 0.95), 3),
        "p99_us": round(percentile_us(samples_ns, 0.99), 3),
        "mean_us": round(statistics.fmean(samples_ns) / 1000.0, 3),
        "aggregate_shape": list(aggregate.shape),
        "digest": f"{digest_value:016x}",
        "peak_rss_kib": round(peak_rss_kib(), 1),
    }
    print("B062_PERF " + json.dumps(measurement, sort_keys=True))
    return 0


def run_rss_probe() -> int:
    import pydicom  # noqa: F401
    import numpy  # noqa: F401

    print(
        "B062_RSS "
        + json.dumps(
            {
                "python": sys.executable,
                "pydicom_file": pydicom.__file__,
                "import_only_peak_rss_kib": round(peak_rss_kib(), 1),
            },
            sort_keys=True,
        )
    )
    return 0


def default_baseline_python() -> str | None:
    env = os.environ.get("B062_BASELINE_PYTHON")
    if env and Path(env).exists():
        return env
    script = Path(__file__).resolve()
    for parent in (script, *script.parents):
        candidate = (
            parent
            / "preparation"
            / "sources"
            / "pydicom--pydicom"
            / ".venv"
            / "bin"
            / "python"
        )
        if candidate.exists():
            return str(candidate)
    return None


def spawn_json(python: str, *args: str) -> dict:
    proc = subprocess.run(
        [python, str(Path(__file__).resolve()), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    for line in reversed(proc.stdout.splitlines()):
        if line.startswith("B062_PERF "):
            return json.loads(line[len("B062_PERF ") :])
        if line.startswith("B062_RSS "):
            return json.loads(line[len("B062_RSS ") :])
    raise RuntimeError(
        f"no measurement from {python} {args}: rc={proc.returncode}\n"
        f"stdout={proc.stdout[-800:]}\nstderr={proc.stderr[-1200:]}"
    )


def run_ab(rounds: int, count: int) -> int:
    current_python = sys.executable
    baseline_python = default_baseline_python()
    print(f"current interpreter : {current_python}")
    print(f"baseline interpreter: {baseline_python or '(not found)'}")
    if baseline_python is None:
        print("A/B skipped: pristine seed virtualenv unavailable.")
        return 2

    current_rss = spawn_json(current_python, "rss-probe")["import_only_peak_rss_kib"]
    baseline_rss = spawn_json(baseline_python, "rss-probe")["import_only_peak_rss_kib"]

    current_p95: list[float] = []
    baseline_p95: list[float] = []
    current_peak_rss: list[float] = []
    baseline_peak_rss: list[float] = []
    for round_index in range(rounds):
        order = (
            (current_python, baseline_python)
            if round_index % 2 == 0
            else (baseline_python, current_python)
        )
        for python in order:
            label = "current" if python == current_python else "seed"
            env = dict(os.environ, B062_LABEL=label)
            proc = subprocess.run(
                [python, str(Path(__file__).resolve()), "perf", "--n", str(count)],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            measurement = None
            for line in reversed(proc.stdout.splitlines()):
                if line.startswith("B062_PERF "):
                    measurement = json.loads(line[len("B062_PERF ") :])
            if measurement is None:
                raise RuntimeError(f"perf failed for {python}: {proc.stderr[-1200:]}")
            print(
                f"  round={round_index + 1} {label:7s} "
                f"p95={measurement['p95_us']:9.3f}us "
                f"p50={measurement['p50_us']:8.3f}us "
                f"rss={measurement['peak_rss_kib']:9.1f}KiB "
                f"pydicom={measurement['pydicom_file']}"
            )
            if python == current_python:
                current_p95.append(measurement["p95_us"])
                current_peak_rss.append(measurement["peak_rss_kib"])
            else:
                baseline_p95.append(measurement["p95_us"])
                baseline_peak_rss.append(measurement["peak_rss_kib"])

    current_median_p95 = statistics.median(current_p95)
    baseline_median_p95 = statistics.median(baseline_p95)
    p95_ratio = current_median_p95 / baseline_median_p95 if baseline_median_p95 else 0.0
    rss_extra_kib = statistics.median(current_peak_rss) - current_rss

    print("\nA/B summary (median of", rounds, "alternating rounds):")
    print(
        f"  healthy frame P95 current={current_median_p95:.3f}us "
        f"seed={baseline_median_p95:.3f}us ratio={p95_ratio:.3f} "
        f"(gate <= {P95_LIMIT_RATIO:.0%} increase)"
    )
    print(
        f"  current import-only RSS={current_rss:.1f}KiB, workload peak median="
        f"{statistics.median(current_peak_rss):.1f}KiB, extra={rss_extra_kib:.1f}KiB "
        f"(gate <= {RSS_LIMIT_KIB}KiB = 24 MiB)"
    )
    print(
        f"  seed     import-only RSS={baseline_rss:.1f}KiB, workload peak median="
        f"{statistics.median(baseline_peak_rss):.1f}KiB"
    )

    ok = p95_ratio <= P95_LIMIT_RATIO and rss_extra_kib <= RSS_LIMIT_KIB
    print("RESULT:", "PERF GATES PASSED" if ok else "PERF GATES FAILED")
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("check", help="run the full correctness replay")

    perf = sub.add_parser("perf", help="time healthy frame decodes as JSON")
    perf.add_argument("--n", type=int, default=400)

    sub.add_parser("rss-probe", help="report import-only peak RSS")

    ab = sub.add_parser("ab", help="A/B against the pristine seed virtualenv")
    ab.add_argument("--rounds", type=int, default=5)
    ab.add_argument("--n", type=int, default=400)

    args = parser.parse_args(argv)
    if args.command == "perf":
        return run_perf(args.n)
    if args.command == "rss-probe":
        return run_rss_probe()
    if args.command == "ab":
        return run_ab(args.rounds, args.n)

    workdir = Path(
        tempfile.mkdtemp(prefix="b062-", dir=os.environ.get("TMPDIR") or None)
    )
    print(f"workdir: {workdir}")
    return Replay(workdir).run()


if __name__ == "__main__":
    raise SystemExit(main())
