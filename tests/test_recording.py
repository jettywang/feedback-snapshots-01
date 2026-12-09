"""
Tests for the streaming, byte-faithful recording toolkit.

Covers the FB-20261209-SS-B16 acceptance criteria: byte-exact preservation
of complete unknown extensions (including empty bodies), an explicit failure
boundary for a truncated trailing extension, order preservation across
independent outer session boundaries, terminal boundary/round-trip reports,
graceful handling of prefix/fuzz inputs, and the 16 MiB / 8 MiB RSS budget.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import random
import struct
import subprocess
import sys
from pathlib import Path

import pytest

import hyperframe
from hyperframe.exceptions import RecordingFormatError, TruncatedFrameError
from hyperframe.frame import DataFrame, ExtensionFrame, PingFrame, SettingsFrame
from hyperframe.recording import (
    CHUNK_SIZE,
    RECORDING_HEADER,
    SESSION_MAGIC,
    FrameBoundary,
    copy_recording,
    iter_frame_boundaries,
    iter_frames,
    main,
    pack_sessions,
    scan_recording,
    scan_session_blobs,
    verify_files,
)


def wire_frame(frame_type: int, flags: int, stream_id: int, body: bytes) -> bytes:
    """Build a raw HTTP/2 frame with a 24-bit length header."""
    return (
        struct.pack(">I", len(body))[1:]
        + bytes((frame_type, flags))
        + struct.pack(">I", stream_id & 0x7FFFFFFF)
        + body
    )


def header_declaring(length: int, frame_type: int = 0x7E, flags: int = 0x00, stream_id: int = 2) -> bytes:
    return struct.pack(">I", length)[1:] + bytes((frame_type, flags)) + struct.pack(">I", stream_id)


@pytest.fixture(scope="module")
def sessions() -> dict[str, bytes]:
    """Three-session regression fixture.

    Session 0 is healthy with standard frames plus unknown extensions
    (including an empty one).  Session 1 ends with an extension whose header
    declares 64 body bytes but only 13 are present.  Session 2 is fully legal
    and must be delivered in order after the outer boundary recovery.
    """
    session0 = b"".join(
        [
            SettingsFrame(0, settings={0x01: 4096}).serialize(),
            PingFrame(0, opaque_data=b"pingdata").serialize(),
            wire_frame(0x7F, 0x00, 1, b"ext-one!"),
            wire_frame(0x0B, 0x00, 0, b""),
        ]
    )

    before_damage = PingFrame(0, opaque_data=b"before!!").serialize()
    damaged_ext_header = header_declaring(64, frame_type=0x7E, stream_id=2)
    partial_body = b"0123456789abc"  # exactly 13 of the declared 64 bytes
    session1 = before_damage + damaged_ext_header + partial_body
    assert len(partial_body) == 13

    session2 = b"".join(
        [
            wire_frame(0x0C, 0x00, 0, b"after-ext"),
            DataFrame(5, data=b"y" * 5000).serialize(),
            PingFrame(0, opaque_data=b"after!!1").serialize(),
            wire_frame(0x0D, 0x00, 7, b""),
        ]
    )

    return {"s0": session0, "s1": session1, "s2": session2}


def write_container(path: Path, payloads: list[bytes]) -> Path:
    pack_sessions(payloads, path)
    return path


def session_payload_offsets(payloads: list[bytes]) -> list[int]:
    """File offset of each session payload start in a packed container."""
    offsets: list[int] = []
    cursor = len(RECORDING_HEADER)
    for payload in payloads:
        cursor += 8  # session envelope: magic (4) + uint32 length (4)
        offsets.append(cursor)
        cursor += len(payload)
    return offsets


class SlowReader:
    """Binary source that never returns more than ``cap`` bytes per read."""

    def __init__(self, data: bytes, cap: int = 3) -> None:
        self._buffer = io.BytesIO(data)
        self.cap = cap

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            return self._buffer.read()
        return self._buffer.read(min(size, self.cap))


class TestContainerLayoutAndRoundTrip:
    def test_pack_writes_explicit_session_boundaries(self, tmp_path: Path, sessions: dict[str, bytes]) -> None:
        recording = tmp_path / "rec.hfr"
        result = pack_sessions([sessions["s0"], sessions["s2"]], recording)

        data = recording.read_bytes()
        assert data.startswith(RECORDING_HEADER)
        assert result.sessions == 2
        assert result.bytes_written == len(data)

        envelope = data[len(RECORDING_HEADER):len(RECORDING_HEADER) + 8]
        magic, length = struct.unpack(">4sI", envelope)
        assert magic == SESSION_MAGIC
        assert length == len(sessions["s0"])
        payload_start = len(RECORDING_HEADER) + 8
        assert data[payload_start:payload_start + length] == sessions["s0"]

        second_start = payload_start + length
        magic2, length2 = struct.unpack(">4sI", data[second_start:second_start + 8])
        assert magic2 == SESSION_MAGIC
        assert length2 == len(sessions["s2"])

    def test_healthy_copy_is_byte_identical(self, tmp_path: Path, sessions: dict[str, bytes]) -> None:
        recording = write_container(tmp_path / "healthy.hfr", [sessions["s0"], sessions["s2"]])
        target = tmp_path / "copy.hfr"

        result = copy_recording(recording, target)

        source_bytes = recording.read_bytes()
        assert target.read_bytes() == source_bytes
        assert result.bytes_copied == len(source_bytes)
        assert result.sha256 == hashlib.sha256(source_bytes).hexdigest()
        assert verify_files(recording, target).identical

    def test_damaged_copy_preserves_every_present_byte(self, tmp_path: Path, sessions: dict[str, bytes]) -> None:
        recording = write_container(
            tmp_path / "damaged.hfr", [sessions["s0"], sessions["s1"], sessions["s2"]]
        )
        target = tmp_path / "damaged-copy.hfr"

        copy_recording(recording, target)

        # Archival transfer is byte-exact even when a frame inside is truncated.
        assert target.read_bytes() == recording.read_bytes()
        assert verify_files(recording, target).identical

    def test_verify_detects_a_changed_byte(self, tmp_path: Path, sessions: dict[str, bytes]) -> None:
        recording = write_container(tmp_path / "a.hfr", [sessions["s0"]])
        target = tmp_path / "b.hfr"
        copy_recording(recording, target)

        mutated = bytearray(target.read_bytes())
        mutated[40] ^= 0xFF
        target.write_bytes(bytes(mutated))

        comparison = verify_files(recording, target)
        assert not comparison.identical
        assert comparison.sha256_source != comparison.sha256_target
        assert comparison.mismatch_offset == 40

    def test_pack_accepts_in_memory_stream(self, sessions: dict[str, bytes]) -> None:
        buffer = io.BytesIO()
        result = pack_sessions([sessions["s0"]], buffer)
        assert result.sessions == 1
        packed = buffer.getvalue()
        assert packed.startswith(RECORDING_HEADER)
        summary = scan_recording(io.BytesIO(packed))
        assert summary.sessions == 1
        assert summary.frames == 4


class TestFrameBoundariesAndPreservation:
    def test_boundaries_match_exact_spans_and_order(self, sessions: dict[str, bytes]) -> None:
        payloads = [sessions["s0"], sessions["s2"]]
        seen: list[FrameBoundary] = []
        summary = scan_recording(io.BytesIO(_pack_bytes(payloads)), on_frame=seen.append)

        expected = [
            (0, 0x04, 6, 0),
            (0, 0x06, 8, 15),
            (0, 0x7F, 8, 32),
            (0, 0x0B, 0, 49),
            (1, 0x0C, 9, 0),
            (1, 0x00, 5000, 18),
            (1, 0x06, 8, 5027),
            (1, 0x0D, 0, 5044),
        ]
        actual = [(b.session_index, b.type, b.body_length, b.offset) for b in seen]
        assert actual == expected
        assert summary.frames == 8
        assert summary.extension_frames == 4
        assert summary.empty_extensions == 2
        assert summary.known_frames == 4

        # Spans tile each session payload exactly with no overlap or gap.
        for session_index, payload in enumerate(payloads):
            session_boundaries = [b for b in seen if b.session_index == session_index]
            cursor = 0
            for boundary in session_boundaries:
                assert boundary.offset == cursor
                cursor = boundary.end_offset
            assert cursor == len(payload)

        offsets = session_payload_offsets(payloads)
        for boundary in seen:
            assert boundary.file_offset == offsets[boundary.session_index] + boundary.offset
            assert boundary.end_offset == boundary.offset + 9 + boundary.body_length

    def test_empty_extension_is_a_real_frame(self, sessions: dict[str, bytes]) -> None:
        empty_frames = [b for b in iter_frame_boundaries(io.BytesIO(sessions["s0"])) if b.is_empty]
        assert len(empty_frames) == 1
        boundary = empty_frames[0]
        assert boundary.type == 0x0B
        assert boundary.body_length == 0
        assert boundary.known_type is False
        assert boundary.type_name == "EXTENSION_0x0B"
        assert boundary.end_offset == boundary.offset + 9

    def test_unknown_extension_round_trips_through_hyperframe(self, sessions: dict[str, bytes]) -> None:
        frames = list(iter_frames(io.BytesIO(sessions["s0"])))
        extensions = [(boundary, frame) for boundary, frame in frames if isinstance(frame, ExtensionFrame)]
        assert len(extensions) == 2

        for boundary, frame in extensions:
            assert frame.type == boundary.type
            assert frame.body == sessions["s0"][boundary.offset + 9:boundary.end_offset]
            # Raw header (including the flag byte) plus body serializes back
            # to the exact original wire span.
            assert frame.serialize() == sessions["s0"][boundary.offset:boundary.end_offset]

        empty_boundary, empty_frame = extensions[1]
        assert empty_boundary.type == 0x0B
        assert empty_frame.body == b""
        assert empty_frame.serialize() == sessions["s0"][empty_boundary.offset:empty_boundary.end_offset]

    @pytest.mark.parametrize("body_size", [0, 1, 7, 8, 64, 4096, 65535])
    def test_standard_frames_of_various_sizes(self, body_size: int) -> None:
        wire = DataFrame(1, data=b"z" * body_size).serialize()
        boundaries = list(iter_frame_boundaries(io.BytesIO(wire)))
        assert len(boundaries) == 1
        assert boundaries[0].body_length == body_size
        assert boundaries[0].end_offset == len(wire)

        parsed = list(iter_frames(io.BytesIO(wire)))
        assert isinstance(parsed[0][1], DataFrame)
        assert parsed[0][1].data == b"z" * body_size

    def test_raw_stream_is_detected_without_container(self, sessions: dict[str, bytes]) -> None:
        summary = scan_recording(io.BytesIO(sessions["s0"]))
        assert summary.mode == "raw"
        assert summary.sessions == 1
        assert summary.sessions_ok == 1
        assert summary.frames == 4

    def test_short_read_source_is_handled(self, sessions: dict[str, bytes]) -> None:
        boundaries = list(iter_frame_boundaries(SlowReader(sessions["s0"], cap=3)))
        assert [(b.type, b.body_length) for b in boundaries] == [
            (0x04, 6),
            (0x06, 8),
            (0x7F, 8),
            (0x0B, 0),
        ]
        summary = scan_recording(SlowReader(sessions["s0"], cap=2))
        assert summary.mode == "raw"
        assert summary.sessions_ok == 1
        assert summary.frames == 4


class TestTruncationBoundaryAndRecovery:
    def test_truncated_body_extension_has_exact_boundary(
        self, tmp_path: Path, sessions: dict[str, bytes]
    ) -> None:
        payloads = [sessions["s0"], sessions["s1"], sessions["s2"]]
        recording = write_container(tmp_path / "damaged.hfr", payloads)

        seen: list[FrameBoundary] = []
        summary = scan_recording(recording, on_frame=seen.append)

        assert summary.sessions == 3
        assert summary.sessions_ok == 2
        assert summary.sessions_failed == 1
        assert len(summary.errors) == 1
        error = summary.errors[0]
        assert isinstance(error, TruncatedFrameError)
        assert error.stage == "body"
        assert error.session_index == 1
        assert error.frame_index == 1
        assert error.frame_type == 0x7E
        assert error.declared_length == 64
        assert error.available == 13
        assert error.offset == 17
        assert error.expected_end == 17 + 9 + 64
        assert error.session_length == len(sessions["s1"])
        payload_offsets = session_payload_offsets(payloads)
        assert error.file_offset == payload_offsets[1] + 17
        assert "truncated" in str(error).lower()
        assert "0x7E" in str(error)

        # The complete PING preceding the damage is still delivered.
        session1_frames = [b for b in seen if b.session_index == 1]
        assert [(b.type, b.offset) for b in session1_frames] == [(0x06, 0)]

        # Recovery lands exactly on session 2's first frame at offset zero;
        # the outer envelope bytes are never parsed as frames (no fake record).
        session2_frames = [b for b in seen if b.session_index == 2]
        assert [(b.type, b.offset) for b in session2_frames] == [
            (0x0C, 0),
            (0x00, 18),
            (0x06, 5027),
            (0x0D, 5044),
        ]
        assert all(b.type != ord("H") for b in seen)
        assert summary.frames == 9  # 4 + 1 + 4 complete frames

    def test_strict_scan_raises_at_the_boundary(self, tmp_path: Path, sessions: dict[str, bytes]) -> None:
        recording = write_container(tmp_path / "damaged.hfr", [sessions["s0"], sessions["s1"], sessions["s2"]])
        with pytest.raises(TruncatedFrameError) as excinfo:
            scan_recording(recording, strict=True)
        assert excinfo.value.declared_length == 64
        assert excinfo.value.available == 13

    def test_raw_iterator_raises_on_truncated_body(self, sessions: dict[str, bytes]) -> None:
        iterator = iter_frame_boundaries(io.BytesIO(sessions["s1"]))
        first = next(iterator)
        assert first.type == 0x06
        with pytest.raises(TruncatedFrameError) as excinfo:
            next(iterator)
        error = excinfo.value
        assert error.stage == "body"
        assert error.declared_length == 64
        assert error.available == 13

    @pytest.mark.parametrize("prefix", [b"", b"\x00", b"\x00\x00", b"\x00\x00\x00\x7f", b"\x00\x00\x00\x7f\x00"])
    def test_truncated_header_has_boundary(self, prefix: bytes) -> None:
        if not prefix:
            boundaries = list(iter_frame_boundaries(io.BytesIO(prefix)))
            assert boundaries == []
            return
        with pytest.raises(TruncatedFrameError) as excinfo:
            list(iter_frame_boundaries(io.BytesIO(prefix)))
        error = excinfo.value
        assert error.stage == "header"
        assert error.available == len(prefix)
        assert error.declared_length is None

        summary = scan_recording(io.BytesIO(prefix))
        assert summary.sessions_failed == 1
        assert isinstance(summary.errors[0], TruncatedFrameError)

    def test_naive_cross_session_walk_fabricates_record_but_ours_does_not(
        self, sessions: dict[str, bytes]
    ) -> None:
        """Reproduce the reported bug mechanism and pin the correct behavior.

        A reader that concatenates session payloads and advances purely by the
        declared length lets the over-long extension run into session 2's
        DATA body and decodes a bogus extra record.  The session-aware scanner
        stops at the outer boundary and delivers exactly the real frames.
        """
        payloads = [sessions["s0"], sessions["s1"], sessions["s2"]]
        concatenated = b"".join(payloads)

        naive_records: list[tuple[int, int, int]] = []
        pos = 0
        while pos + 9 <= len(concatenated):
            length = int.from_bytes(concatenated[pos:pos + 3], "big")
            frame_type = concatenated[pos + 3]
            naive_records.append((pos, frame_type, length))
            pos += 9 + length

        # Real complete header starts in the concatenated layout.
        real_starts = [0, 15, 32, 49, 58, 97, 115, 5124, 5141]
        damaged_header_start = 75  # 58 (s1 base) + 17
        assert damaged_header_start in [record[0] for record in naive_records]
        fake_positions = [record[0] for record in naive_records
                          if record[0] not in real_starts and record[0] != damaged_header_start]
        assert fake_positions, "naive walk should desync into following bytes"
        # The fabricated record lands inside session 2's large DATA body.
        assert any(124 <= fake < 5124 for fake in fake_positions)

        seen: list[FrameBoundary] = []
        summary = scan_recording(io.BytesIO(_pack_bytes(payloads)), on_frame=seen.append)
        assert summary.sessions_failed == 1
        assert [b.offset for b in seen if b.session_index == 2][0] == 0
        assert len(seen) == 9


class TestFuzzAndPrefixRobustness:
    def test_every_prefix_is_reported_not_crashed(self, sessions: dict[str, bytes]) -> None:
        data = _pack_bytes([sessions["s0"], sessions["s1"], sessions["s2"]])
        for length in range(len(data) + 1):
            summary = scan_recording(io.BytesIO(data[:length]))
            assert summary is not None
            assert summary.mode in ("container", "raw")

    def test_random_mutations_never_escape_unexpected_errors(self, sessions: dict[str, bytes]) -> None:
        data = bytearray(_pack_bytes([sessions["s0"], sessions["s1"], sessions["s2"]]))
        rng = random.Random(20261209)
        for _ in range(300):
            mutated = bytearray(data)
            for _ in range(rng.randint(1, 3)):
                kind = rng.randrange(3)
                index = rng.randrange(len(mutated))
                if kind == 0:
                    mutated[index] = rng.randrange(256)
                elif kind == 1 and len(mutated) > 1:
                    del mutated[index]
                else:
                    mutated.insert(index, rng.randrange(256))
            summary = scan_recording(io.BytesIO(bytes(mutated)))
            assert summary is not None


class TestCli:
    def test_pack_inspect_copy_verify_text_flow(
        self, tmp_path: Path, sessions: dict[str, bytes], capsys: pytest.CaptureFixture[str]
    ) -> None:
        s0_file = tmp_path / "s0.bin"
        s2_file = tmp_path / "s2.bin"
        s0_file.write_bytes(sessions["s0"])
        s2_file.write_bytes(sessions["s2"])
        recording = tmp_path / "rec.hfr"
        copy_target = tmp_path / "copy.hfr"

        assert main(["pack", str(s0_file), str(s2_file), "-o", str(recording)]) == 0
        pack_out = capsys.readouterr().out
        assert "pack: stored 2 session(s)" in pack_out

        assert main(["inspect", str(recording)]) == 0
        inspect_out = capsys.readouterr().out
        assert "session 0: OK — 4 frame(s)" in inspect_out
        assert "session 1: OK — 4 frame(s)" in inspect_out
        assert "EXTENSION_0x0B" in inspect_out
        assert "[unknown-extension empty]" in inspect_out
        assert "result: HEALTHY" in inspect_out
        assert "sha256=" in inspect_out

        assert main(["copy", str(recording), "-o", str(copy_target)]) == 0
        copy_out = capsys.readouterr().out
        assert "roundtrip: IDENTICAL" in copy_out
        assert copy_target.read_bytes() == recording.read_bytes()

        assert main(["verify", str(recording), str(copy_target)]) == 0
        verify_out = capsys.readouterr().out
        assert "verify: IDENTICAL" in verify_out

    def test_cli_damaged_report_shows_boundary_and_continuation(
        self, tmp_path: Path, sessions: dict[str, bytes], capsys: pytest.CaptureFixture[str]
    ) -> None:
        recording = write_container(
            tmp_path / "damaged.hfr", [sessions["s0"], sessions["s1"], sessions["s2"]]
        )

        assert main(["inspect", str(recording)]) == 2
        output = capsys.readouterr()
        assert "TRUNCATED at boundary" in output.out
        assert "TruncatedFrameError" in output.out
        assert "declares 64 body bytes but only 13 are available" in output.out
        assert "session 2: OK — 4 frame(s)" in output.out
        assert "result: DAMAGED" in output.out
        assert output.err == ""

        assert main(["inspect", str(recording), "--strict"]) == 2
        strict_output = capsys.readouterr()
        assert "TruncatedFrameError" in strict_output.err

    def test_cli_copy_damaged_reports_failure_but_identical_archive(
        self, tmp_path: Path, sessions: dict[str, bytes], capsys: pytest.CaptureFixture[str]
    ) -> None:
        recording = write_container(
            tmp_path / "damaged.hfr", [sessions["s0"], sessions["s1"], sessions["s2"]]
        )
        target = tmp_path / "copy.hfr"
        assert main(["copy", str(recording), "-o", str(target)]) == 2
        output = capsys.readouterr().out
        assert "roundtrip: IDENTICAL" in output
        assert "result: DAMAGED" in output
        assert target.read_bytes() == recording.read_bytes()

    def test_cli_jsonl_events(self, tmp_path: Path, sessions: dict[str, bytes], capsys: pytest.CaptureFixture[str]) -> None:
        recording = write_container(tmp_path / "healthy.hfr", [sessions["s0"], sessions["s2"]])
        assert main(["inspect", str(recording), "--format", "jsonl"]) == 0
        lines = [line for line in capsys.readouterr().out.splitlines() if line.strip()]
        events = [json.loads(line) for line in lines]
        assert [event["event"] for event in events].count("session_start") == 2
        frame_events = [event for event in events if event["event"] == "frame"]
        assert len(frame_events) == 8
        empty_events = [event for event in frame_events if event["empty"]]
        assert {(event["session"], event["type"]) for event in empty_events} == {(0, 0x0B), (1, 0x0D)}
        summary_event = next(event for event in events if event["event"] == "summary")
        assert summary_event["sessions_failed"] == 0
        assert summary_event["extension_frames"] == 4
        assert summary_event["empty_extensions"] == 2

    def test_cli_verify_mismatch_exit_code(
        self, tmp_path: Path, sessions: dict[str, bytes], capsys: pytest.CaptureFixture[str]
    ) -> None:
        source = write_container(tmp_path / "a.hfr", [sessions["s0"]])
        target = tmp_path / "b.hfr"
        target.write_bytes(source.read_bytes() + b"x")
        assert main(["verify", str(source), str(target)]) == 1
        assert "MISMATCH" in capsys.readouterr().out


class TestMemoryBudget:
    def test_16mib_recording_extra_rss_under_8mib(self, tmp_path: Path) -> None:
        recording = tmp_path / "big-recording.hfr"
        output = tmp_path / "big-copy.hfr"

        session_a = tmp_path / "big-a.bin"
        session_b = tmp_path / "big-b.bin"
        big_body = 8 * 1024 * 1024
        block = b"m" * CHUNK_SIZE

        with open(session_a, "wb") as handle:
            handle.write(PingFrame(0, opaque_data=b"rss-ping").serialize())
            handle.write(wire_frame(0x0B, 0x00, 0, b""))
            handle.write(header_declaring(big_body, frame_type=0x00, stream_id=1))
            written = 0
            while written < big_body:
                chunk = block[: min(CHUNK_SIZE, big_body - written)]
                handle.write(chunk)
                written += len(chunk)
            handle.write(wire_frame(0x0E, 0x00, 1, b""))

        with open(session_b, "wb") as handle:
            handle.write(wire_frame(0x77, 0x00, 0, b""))
            handle.write(header_declaring(big_body, frame_type=0x77, stream_id=0))
            written = 0
            while written < big_body:
                chunk = block[: min(CHUNK_SIZE, big_body - written)]
                handle.write(chunk)
                written += len(chunk)
            handle.write(PingFrame(0, opaque_data=b"rss-pong").serialize())

        assert session_a.stat().st_size >= big_body
        assert session_b.stat().st_size >= big_body
        pack_sessions([session_a, session_b], recording)
        assert recording.stat().st_size >= 16 * 1024 * 1024

        src_dir = str(Path(hyperframe.__file__).resolve().parents[1])
        probe = (
            "import resource, sys\n"
            "from hyperframe.recording import copy_recording\n"
            f"src = {str(recording)!r}\n"
            f"dst = {str(output)!r}\n"
            "def rss():\n"
            "    value = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss\n"
            "    return value if sys.platform == 'darwin' else value * 1024\n"
            "baseline = rss()\n"
            "result = copy_recording(src, dst)\n"
            "peak = rss()\n"
            "print('RSS_DELTA', max(0, peak - baseline))\n"
            "print('RSS_COPIED', result.bytes_copied)\n"
        )
        env = {**os.environ, "PYTHONPATH": src_dir}
        process = subprocess.run(
            [sys.executable, "-c", probe],
            capture_output=True,
            text=True,
            env=env,
            timeout=180,
            check=False,
        )
        assert process.returncode == 0, process.stderr
        measurements = dict(
            line.split(maxsplit=1) for line in process.stdout.splitlines() if line.startswith("RSS_")
        )
        delta = int(measurements["RSS_DELTA"])
        copied = int(measurements["RSS_COPIED"])
        assert copied >= 16 * 1024 * 1024
        assert delta < 8 * 1024 * 1024, {"delta": delta, "copied": copied}
        assert verify_files(recording, output).identical


def _pack_bytes(payloads: list[bytes]) -> bytes:
    buffer = io.BytesIO()
    pack_sessions(payloads, buffer)
    return buffer.getvalue()


class TestEdgePathsAndReporterModes:
    def test_pack_seekable_stream_and_copy_to_memory(self, sessions: dict[str, bytes]) -> None:
        packed_dest = io.BytesIO()
        pack_result = pack_sessions([io.BytesIO(sessions["s0"])], packed_dest)
        assert pack_result.sessions == 1
        packed = packed_dest.getvalue()
        assert scan_recording(io.BytesIO(packed)).frames == 4

        output = io.BytesIO()
        copy_result = copy_recording(io.BytesIO(packed), output)
        assert output.getvalue() == packed
        assert copy_result.bytes_copied == len(packed)
        assert copy_result.destination is None

    def test_truncated_session_envelope_is_format_error(self) -> None:
        data = RECORDING_HEADER + b"HFS"  # only 3 of the 8 envelope bytes
        summary = scan_recording(io.BytesIO(data))
        assert summary.sessions_failed == 1
        assert isinstance(summary.errors[0], RecordingFormatError)
        with pytest.raises(RecordingFormatError):
            scan_recording(io.BytesIO(data), strict=True)

    def test_bad_session_magic_still_recovers_at_declared_length(
        self, tmp_path: Path, sessions: dict[str, bytes]
    ) -> None:
        payloads = [sessions["s0"], sessions["s2"]]
        corrupted = bytearray(_pack_bytes(payloads))
        second_env_offset = len(RECORDING_HEADER) + 8 + len(sessions["s0"])
        assert bytes(corrupted[second_env_offset:second_env_offset + 4]) == SESSION_MAGIC
        corrupted[second_env_offset] = ord("X")
        recording = tmp_path / "bad-magic.hfr"
        recording.write_bytes(bytes(corrupted))

        seen: list[FrameBoundary] = []
        summary = scan_recording(recording, on_frame=seen.append)

        assert summary.sessions == 2
        assert any(
            isinstance(error, RecordingFormatError) and "bad session magic" in str(error)
            for error in summary.errors
        )
        # The mislabeled session is still walked by its declared outer length,
        # so its legal frames keep their order and are delivered.
        assert [boundary.type for boundary in seen if boundary.session_index == 1] == [
            0x0C,
            0x00,
            0x06,
            0x0D,
        ]

    def test_cli_jsonl_pack_copy_verify(
        self, tmp_path: Path, sessions: dict[str, bytes], capsys: pytest.CaptureFixture[str]
    ) -> None:
        session_file = tmp_path / "s0.bin"
        session_file.write_bytes(sessions["s0"])
        recording = tmp_path / "rec.hfr"
        copy_target = tmp_path / "copy.hfr"

        assert main(["pack", str(session_file), "-o", str(recording), "--format", "jsonl"]) == 0
        pack_events = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.strip()]
        assert pack_events[-1]["event"] == "pack"
        assert pack_events[-1]["sessions"] == 1

        assert main(["copy", str(recording), "-o", str(copy_target), "--format", "jsonl"]) == 0
        copy_events = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.strip()]
        assert any(event["event"] == "summary" for event in copy_events)
        assert any(event["event"] == "roundtrip" and event["identical"] for event in copy_events)

        assert main(["verify", str(recording), str(copy_target), "--format", "jsonl"]) == 0
        verify_events = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.strip()]
        assert verify_events[0]["event"] == "verify"
        assert verify_events[0]["identical"] is True


def test_damage_in_first_session_still_recovers_later_sessions(
    tmp_path: Path, sessions: dict[str, bytes]
) -> None:
    recording = write_container(tmp_path / "damage-first.hfr", [sessions["s1"], sessions["s0"], sessions["s2"]])
    seen: list[FrameBoundary] = []
    summary = scan_recording(recording, on_frame=seen.append)

    assert summary.sessions == 3
    assert summary.sessions_failed == 1
    assert summary.session_reports[0].status == "truncated"
    assert summary.session_reports[1].status == "ok"
    assert summary.session_reports[2].status == "ok"
    # Sessions after the damaged one keep their original frame order.
    assert [boundary.session_index for boundary in seen] == [
        0,  # the complete PING inside damaged session 1 (now index 0)
        1, 1, 1, 1,  # healthy session 0's four frames
        2, 2, 2, 2,  # healthy session 2's four frames
    ]
    assert [boundary.type for boundary in seen if boundary.session_index == 2] == [0x0C, 0x00, 0x06, 0x0D]

    copied = tmp_path / "out.hfr"
    copy_recording(recording, copied)
    assert verify_files(recording, copied).identical


def test_raw_frame_stream_copy_is_byte_identical(tmp_path: Path) -> None:
    raw = b"".join(
        [
            SettingsFrame(0, settings={0x01: 1024}).serialize(),
            PingFrame(0, opaque_data=b"rawping!").serialize(),
            wire_frame(0x33, 0x00, 1, b"raw-extension-body"),
            wire_frame(0x34, 0xFF, 0, b""),
            DataFrame(2, data=b"d" * 100_000).serialize(),
        ]
    )
    source = tmp_path / "raw.bin"
    target = tmp_path / "raw-copy.bin"
    source.write_bytes(raw)

    result = copy_recording(source, target)

    assert target.read_bytes() == raw
    assert result.bytes_copied == len(raw)
    assert verify_files(source, target).identical
    summary = scan_recording(source)
    assert summary.mode == "raw"
    assert summary.frames == 5
    assert summary.extension_frames == 2
    assert summary.empty_extensions == 1
    assert summary.sessions_failed == 0


def test_scan_session_blobs_with_foreign_length_prefixes(sessions: dict[str, bytes]) -> None:
    """Caller-owned outer framing (u32 length per session) maps onto blobs."""
    payloads = [sessions["s0"], sessions["s1"], sessions["s2"]]
    foreign_outer = b"".join(struct.pack(">I", len(payload)) + payload for payload in payloads)

    # The outer layer is parsed by the caller; each length-prefixed session is
    # handed to the toolkit as an independent bounded blob.
    blobs: list[bytes] = []
    cursor = 0
    while cursor < len(foreign_outer):
        (length,) = struct.unpack(">I", foreign_outer[cursor:cursor + 4])
        cursor += 4
        blobs.append(foreign_outer[cursor:cursor + length])
        cursor += length
    assert blobs == payloads

    seen: list[FrameBoundary] = []
    summary = scan_session_blobs(blobs, on_frame=seen.append)

    assert summary.mode == "sessions"
    assert (summary.sessions, summary.sessions_ok, summary.sessions_failed) == (3, 2, 1)
    assert isinstance(summary.errors[0], TruncatedFrameError)
    assert summary.errors[0].declared_length == 64
    assert [boundary.session_index for boundary in seen] == [0, 0, 0, 0, 1, 2, 2, 2, 2]
    assert [b.type for b in seen if b.session_index == 2] == [0x0C, 0x00, 0x06, 0x0D]

    with pytest.raises(TruncatedFrameError):
        scan_session_blobs(blobs, strict=True)
