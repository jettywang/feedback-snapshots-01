"""
Acceptance tests for the HTTP/2 PING recording audit tool.

These tests encode the feedback scenario FB-20261209-SS-B18:

* PING requests and ACKs are paired by both the ACK flag and the exact eight
  opaque bytes, strictly inside one session;
* recordings with missing bytes (truncated headers/bodies or mid-stream gaps)
  and PING frames with abnormal lengths produce explicit issues and are never
  paired as successful;
* identical PING data in two parallel sessions keeps independent status;
* other sessions and healthy control frames (SETTINGS, WINDOW_UPDATE, GOAWAY,
  extension frames) remain readable;
* results are identical at every read granularity;
* healthy batch throughput stays high and bad input resolves within 100 ms.
"""

from __future__ import annotations

import io
import struct
import time

import pytest

from hyperframe.exceptions import InvalidFrameError
from hyperframe.frame import (
    DataFrame,
    Frame,
    GoAwayFrame,
    PingFrame,
    SettingsFrame,
    WindowUpdateFrame,
)
from hyperframe.ping_audit import (
    MALFORMED_FRAME,
    PING_MATCHED,
    PING_STRAY_ACK,
    PING_UNANSWERED,
    TRUNCATED_BODY,
    TRUNCATED_HEADER,
    AuditReport,
    FrameStreamReader,
    SessionReport,
    audit_buffer,
    audit_path,
    audit_recordings,
    audit_session,
    build_session_report,
    main,
)

PING_A = b"01234567"
PING_B = b"abcdefgh"

FRAME_HEADER_STRUCT = struct.Struct(">HBBBL")


def raw_header(length: int, frame_type: int, flags: int = 0, stream_id: int = 0) -> bytes:
    """Build a raw 9-byte HTTP/2 frame header with a 24-bit length."""
    return FRAME_HEADER_STRUCT.pack(
        (length >> 8) & 0xFFFF,
        length & 0xFF,
        frame_type,
        flags,
        stream_id & 0x7FFFFFFF,
    )


def ping_request(data: bytes = PING_A) -> bytes:
    return PingFrame(0, opaque_data=data).serialize()


def ping_ack(data: bytes = PING_A) -> bytes:
    return PingFrame(0, flags=["ACK"], opaque_data=data).serialize()


def settings_params() -> bytes:
    return SettingsFrame(0, {1: 4096, 5: 16384}).serialize()


def settings_ack_empty() -> bytes:
    return SettingsFrame(0, flags=["ACK"]).serialize()


def window_update() -> bytes:
    return WindowUpdateFrame(0, 65535).serialize()


def goaway() -> bytes:
    return GoAwayFrame(0, last_stream_id=3, error_code=0, additional_data=b"bye").serialize()


def extension_frame(frame_type: int = 0x2F, body: bytes = b"trace-bytes") -> bytes:
    return raw_header(len(body), frame_type) + body


def rich_healthy_wire() -> bytes:
    """A healthy recording mixing control frames and one PING round trip."""
    return b"".join([
        settings_params(),
        settings_ack_empty(),
        window_update(),
        goaway(),
        ping_request(PING_A),
        ping_ack(PING_A),
        extension_frame(),
    ])


def large_healthy_wire(cycles: int = 12000) -> bytes:
    """Many PING round trips interleaved with health control frames."""
    parts: list[bytes] = []
    for index in range(cycles):
        payload = struct.pack(">Q", index)
        parts.append(settings_params())
        parts.append(ping_request(payload))
        parts.append(ping_ack(payload))
        parts.append(window_update())
    return b"".join(parts)


def chunked(data: bytes, size: int) -> list[bytes]:
    return [data[start:start + size] for start in range(0, len(data), size)]


class TestPingPairing:
    def test_request_and_ack_paired_by_flag_and_exact_data(self) -> None:
        report = audit_session("session-1", ping_request(PING_A) + ping_ack(PING_A))

        assert isinstance(report, SessionReport)
        assert report.integrity == "complete"
        assert report.verified is True
        assert report.frame_count == 2
        assert report.ping_request_count == 1
        assert report.ping_ack_count == 1
        assert report.matched_count == 1
        assert report.unanswered_count == 0
        assert report.stray_ack_count == 0
        assert report.issues == []
        assert report.frame_type_counts == {6: 2}
        assert report.frame_name_counts == {"PingFrame": 2}

        match = report.ping_matches[0]
        assert match.state == PING_MATCHED
        assert match.opaque_data == PING_A
        assert match.request_offset == 0
        assert match.ack_offset == 9 + 8
        assert match.request_index == 0
        assert match.ack_index == 1

    def test_ack_with_different_data_is_not_a_match(self) -> None:
        report = audit_session("session-1", ping_request(PING_A) + ping_ack(PING_B))

        assert report.matched_count == 0
        assert report.unanswered_count == 1
        assert report.stray_ack_count == 1
        assert report.verified is False
        states = {(match.opaque_data, match.state) for match in report.ping_matches}
        assert (PING_A, PING_UNANSWERED) in states
        assert (PING_B, PING_STRAY_ACK) in states

    def test_eight_opaque_bytes_are_compared_in_full(self) -> None:
        prefix_a = b"1234567A"
        prefix_b = b"1234567B"
        report = audit_session("session-1", ping_request(prefix_a) + ping_ack(prefix_b))
        assert report.matched_count == 0

    def test_short_opaque_data_is_zero_padded_and_still_matches(self) -> None:
        wire = (
            PingFrame(0, opaque_data=b"ping").serialize()
            + PingFrame(0, flags=["ACK"], opaque_data=b"ping").serialize()
        )
        report = audit_session("session-1", wire)
        assert report.verified is True
        assert report.matched_count == 1
        assert report.ping_matches[0].opaque_data == b"ping\x00\x00\x00\x00"

    def test_ack_without_request_is_stray_ack_never_success(self) -> None:
        report = audit_session("session-1", ping_ack(PING_A))
        assert report.ping_ack_count == 1
        assert report.matched_count == 0
        assert report.stray_ack_count == 1
        assert report.ping_matches[0].state == PING_STRAY_ACK
        assert report.ping_matches[0].ack_offset == 0

    def test_request_without_ack_is_unanswered(self) -> None:
        report = audit_session("session-1", ping_request(PING_A))
        assert report.ping_request_count == 1
        assert report.matched_count == 0
        assert report.unanswered_count == 1
        assert report.ping_matches[0].state == PING_UNANSWERED
        assert report.ping_matches[0].request_offset == 0

    def test_duplicate_payloads_pair_fifo_with_exact_counts(self) -> None:
        wire = b"".join([
            ping_request(PING_A),
            ping_request(PING_A),
            ping_ack(PING_A),
            ping_ack(PING_A),
        ])
        report = audit_session("session-1", wire)

        assert report.matched_count == 2
        assert report.unanswered_count == 0
        assert report.stray_ack_count == 0
        assert report.verified is True
        assert [(match.request_index, match.ack_index) for match in report.ping_matches] == [(0, 2), (1, 3)]
        assert [(match.request_offset, match.ack_offset) for match in report.ping_matches] == [(0, 34), (17, 51)]

    def test_report_is_json_serializable(self) -> None:
        import json

        report = audit_session("session-1", ping_request(PING_A) + ping_ack(PING_A))
        encoded = json.dumps(report.to_dict(), ensure_ascii=False)
        decoded = json.loads(encoded)
        assert decoded["verified"] is True
        assert decoded["ping_matches"][0]["opaque_data_hex"] == PING_A.hex()


class TestSessionIsolation:
    def test_identical_ping_data_in_two_sessions_keeps_separate_status(self) -> None:
        wire = ping_request(PING_A) + ping_ack(PING_A)
        report = audit_recordings({"session-1": wire, "session-2": wire})

        assert isinstance(report, AuditReport)
        assert report.session_count == 2
        assert report.verified is True
        assert report.session("session-1").matched_count == 1
        assert report.session("session-2").matched_count == 1
        assert report.session("session-1").ping_matches[0].session_id == "session-1"
        assert report.session("session-2").ping_matches[0].session_id == "session-2"

    def test_session_with_only_request_does_not_borrow_other_session_ack(self) -> None:
        full = ping_request(PING_A) + ping_ack(PING_A)
        report = audit_recordings([
            ("only-request", ping_request(PING_A)),
            ("full", full),
        ])

        assert report.verified is False
        only_request = report.session("only-request")
        full_session = report.session("full")
        assert only_request.unanswered_count == 1
        assert only_request.matched_count == 0
        assert full_session.verified is True
        assert full_session.matched_count == 1

    def test_one_bad_session_does_not_reject_healthy_bypass_sessions(self) -> None:
        bad = ping_request(PING_A)[:9 + 3]
        healthy = ping_request(PING_A) + ping_ack(PING_A) + settings_params()
        report = audit_recordings({"bad-capture": bad, "healthy-session": healthy})

        assert report.verified is False
        bad_report = report.session("bad-capture")
        good_report = report.session("healthy-session")
        assert bad_report.integrity == "truncated"
        assert len(bad_report.issues) == 1
        assert good_report.integrity == "complete"
        assert good_report.verified is True
        assert good_report.frame_count == 3

    def test_audit_path_reads_file_and_matches(self, tmp_path) -> None:
        path = tmp_path / "capture.bin"
        path.write_bytes(ping_request(PING_A) + ping_ack(PING_A))
        report = audit_path("file-session", path)
        assert report.session_id == "file-session"
        assert report.verified is True


class TestMalformedRecording:
    def test_truncated_ping_body_is_explicit_issue_and_not_paired(self) -> None:
        wire = ping_request(PING_A)[:9 + 3]
        report = audit_session("capture", wire)

        assert report.integrity == "truncated"
        assert report.verified is False
        assert report.ping_matches == []
        assert report.matched_count == 0
        issue = report.issues[0]
        assert issue.kind == TRUNCATED_BODY
        assert issue.offset == 0
        assert issue.declared_length == 8
        assert issue.available_length == 3
        assert "8 body bytes" in issue.message

    def test_truncated_header_is_explicit_issue(self) -> None:
        report = audit_session("capture", b"\x00\x00\x08\x06\x01")
        assert report.integrity == "truncated"
        issue = report.issues[0]
        assert issue.kind == TRUNCATED_HEADER
        assert issue.offset == 0
        assert issue.available_length == 5

    def test_empty_recording_is_a_clean_complete_result(self) -> None:
        report = audit_session("capture", b"")
        assert report.integrity == "complete"
        assert report.frame_count == 0
        assert report.issues == []
        assert report.verified is True

    @pytest.mark.parametrize("declared_length", [0, 1, 7, 9, 16])
    def test_ping_abnormal_length_is_malformed_and_never_pairs(self, declared_length: int) -> None:
        wire = raw_header(declared_length, 0x06) + b"x" * declared_length
        report = audit_session("capture", wire)

        assert report.integrity == "malformed"
        assert report.verified is False
        issue = report.issues[0]
        assert issue.kind == MALFORMED_FRAME
        assert issue.frame_type == 0x06
        assert issue.declared_length == declared_length
        assert "PING frame must have 8 byte length" in issue.message
        assert report.ping_matches == []

    def test_malformed_ping_skips_boundary_and_later_control_frame_is_read(self) -> None:
        bad_ping = raw_header(7, 0x06) + b"1234567"
        healthy_settings_ack = settings_ack_empty()
        report = audit_session("capture", bad_ping + healthy_settings_ack)

        assert report.integrity == "malformed"
        assert report.issues[0].kind == MALFORMED_FRAME
        assert report.frame_count == 1
        assert report.frame_type_counts == {0x04: 1}
        assert report.frame_name_counts == {"SettingsFrame": 1}

    def test_huge_declared_length_at_eof_is_classified_fast(self) -> None:
        wire = raw_header(0xFFFFFF, 0x06) + b"\x01\x02"
        report = audit_session("capture", wire)
        assert report.issues[0].kind == TRUNCATED_BODY
        assert report.issues[0].declared_length == 0xFFFFFF
        assert report.issues[0].available_length == 2

    def test_middle_byte_gap_recording_never_shows_success(self) -> None:
        wire = settings_params() + ping_request(PING_A) + ping_ack(PING_A) + settings_ack_empty()
        damaged = wire[:30] + wire[35:]

        report = audit_session("gap-capture", damaged)

        assert report.verified is False
        assert report.matched_count == 0
        assert report.issues
        assert report.integrity in ("truncated", "malformed")
        # No PING outcome may claim the missing exchange was answered.
        assert all(match.state != PING_MATCHED for match in report.ping_matches)

    def test_ping_on_nonzero_stream_is_rejected_but_later_control_frame_reads(self) -> None:
        # Mirrors the http2-frame-test-case error fixture ping-frame-stream:
        # a PING (here an ACK) carrying stream id 1 is a protocol violation.
        bad_ping_on_stream = raw_header(8, 0x06, flags=0x01, stream_id=1) + b"A" * 8
        report = audit_session("capture", bad_ping_on_stream + settings_ack_empty())

        assert report.integrity == "malformed"
        assert report.matched_count == 0
        assert report.ping_matches == []
        assert report.issues[0].kind == MALFORMED_FRAME
        assert "Stream ID must be zero for PingFrame" in report.issues[0].message
        # The scanner recovers at the declared boundary and reads the healthy
        # SETTINGS ACK that follows.
        assert report.frame_count == 1
        assert report.frame_type_counts == {0x04: 1}

    def test_short_header_buffer_raises_identifiable_frame_error(self) -> None:
        with pytest.raises(InvalidFrameError, match="expected 9 bytes, got 3"):
            Frame.parse_frame_header(memoryview(b"\x00\x00\x08"))
        with pytest.raises(InvalidFrameError, match="expected 9 bytes, got 0"):
            Frame.parse_frame_header(b"")

    def test_direct_ping_parser_rejects_short_and_long_body(self) -> None:
        frame = PingFrame(0)
        with pytest.raises(InvalidFrameError, match="got 7"):
            frame.parse_body(memoryview(b"\x01\x02\x03\x04\x05\x06\x07"))
        with pytest.raises(InvalidFrameError, match="got 9"):
            frame.parse_body(memoryview(b"\x01\x02\x03\x04\x05\x06\x07\x08\x09"))


class TestReadGranularity:
    @pytest.mark.parametrize("chunk_size", [1, 2, 3, 5, 8, 9, 13, 64, 4096])
    def test_chunked_reads_produce_identical_report_to_bulk(self, chunk_size: int) -> None:
        wire = rich_healthy_wire()
        bulk = audit_session("g", wire).to_dict()
        chunked_report = audit_session("g", chunked(wire, chunk_size)).to_dict()
        assert chunked_report == bulk

    @pytest.mark.parametrize("chunk_size", [1, 7, 4096])
    def test_file_like_read_granularity_does_not_change_result(self, chunk_size: int) -> None:
        wire = rich_healthy_wire()
        bulk = audit_session("g", wire).to_dict()
        streamed = audit_session("g", io.BytesIO(wire), chunk_size=chunk_size).to_dict()
        assert streamed == bulk

    @pytest.mark.parametrize("chunk_size", [1, 2, 5, 13])
    def test_chunked_damaged_recording_matches_bulk_classification(self, chunk_size: int) -> None:
        wire = rich_healthy_wire()
        damaged = wire[:40] + wire[48:]
        bulk = audit_session("g", damaged).to_dict()
        chunked_report = audit_session("g", chunked(damaged, chunk_size)).to_dict()
        assert [issue["kind"] for issue in chunked_report["issues"]] == [
            issue["kind"] for issue in bulk["issues"]
        ]
        assert chunked_report["integrity"] == bulk["integrity"]
        assert [match["state"] for match in chunked_report["ping_matches"]] == [
            match["state"] for match in bulk["ping_matches"]
        ]

    def test_byte_at_a_time_truncated_tail_is_clear_issue_not_plain_eof(self) -> None:
        wire = ping_request(PING_A)[:12]
        report = audit_session("g", (bytes([byte]) for byte in wire))
        assert report.integrity == "truncated"
        assert report.issues[0].kind == TRUNCATED_BODY

    def test_incremental_stream_reader_agrees_with_bulk_scan(self) -> None:
        wire = rich_healthy_wire()
        reader = FrameStreamReader("g")
        for start in range(0, len(wire), 3):
            reader.feed(wire[start:start + 3])
        residue_issues = reader.finish()
        assert residue_issues == []
        streamed_report = build_session_report("g", reader.records, reader.issues)
        bulk_report = audit_session("g", wire)

        assert streamed_report.frame_count == bulk_report.frame_count == len(reader.records) == 7
        assert [match.to_dict() for match in streamed_report.ping_matches] == [
            match.to_dict() for match in bulk_report.ping_matches
        ]
        # Exact frame boundaries of rich_healthy_wire (offsets, declared lengths).
        assert [(record.offset, record.length) for record in reader.records] == [
            (0, 12),   # SETTINGS with two parameters
            (21, 0),   # empty SETTINGS ACK
            (30, 4),   # WINDOW_UPDATE
            (43, 11),  # GOAWAY with 3-byte additional data
            (63, 8),   # PING request
            (80, 8),   # PING ACK
            (97, 11),  # unknown extension frame
        ]
        for record in reader.records:
            header, length = Frame.parse_frame_header(memoryview(wire[record.offset:record.offset + 9]))
            assert length == record.length
            assert type(header) is type(record.frame)


class TestHealthyControlFrames:
    def test_mixed_control_and_extension_frames_all_readable(self) -> None:
        wire = rich_healthy_wire()
        report = audit_session("health", wire)

        assert report.integrity == "complete"
        assert report.verified is True
        assert report.frame_count == 7
        assert report.frame_type_counts == {4: 2, 8: 1, 7: 1, 6: 2, 0x2F: 1}
        assert report.frame_name_counts["SettingsFrame"] == 2
        assert report.frame_name_counts["WindowUpdateFrame"] == 1
        assert report.frame_name_counts["GoAwayFrame"] == 1
        assert report.frame_name_counts["PingFrame"] == 2
        assert report.frame_name_counts["ExtensionFrame"] == 1
        assert report.matched_count == 1

        extension_records = [
            record for record in _reader_records(wire) if record.frame.type == 0x2F
        ]
        assert len(extension_records) == 1
        assert extension_records[0].frame.body == b"trace-bytes"

    def test_legal_empty_control_frames_are_not_confused_with_bad_ping_length(self) -> None:
        wire = settings_ack_empty() + DataFrame(1).serialize()
        report = audit_session("health", wire)
        assert report.integrity == "complete"
        assert report.frame_count == 2
        assert report.frame_type_counts == {0x04: 1, 0x00: 1}
        assert report.issues == []

    def test_parallel_sessions_with_control_traffic_all_stay_readable(self) -> None:
        healthy = rich_healthy_wire()
        recordings = {f"session-{index}": healthy for index in range(4)}
        report = audit_recordings(recordings)
        assert report.verified is True
        assert all(session.frame_count == 7 for session in report.sessions)


class TestWireRoundTrip:
    def test_parsed_frames_reserialize_to_identical_recording_bytes(self) -> None:
        wire = rich_healthy_wire()
        reader = FrameStreamReader("roundtrip")
        reader.feed(wire)
        assert reader.finish() == []

        rebuilt = b"".join(record.frame.serialize() for record in reader.records)
        assert rebuilt == wire

        # The same guarantee holds through the single-pass audit scan.
        report = audit_session("roundtrip", memoryview(wire))
        assert report.verified is True
        assert report.to_dict()["frame_count"] == 7

    def test_audit_accepts_memoryview_and_bytearray_sources(self) -> None:
        wire = ping_request(PING_A) + ping_ack(PING_A)
        for source in (memoryview(wire), bytearray(wire)):
            report = audit_session("s", source)
            assert report.verified is True
            assert report.matched_count == 1

    def test_bulk_and_chunked_audit_reports_have_identical_json(self) -> None:
        wire = large_healthy_wire(cycles=200)
        bulk = audit_session("s", wire).to_dict()
        chunked_report = audit_session("s", chunked(wire, 1024)).to_dict()
        assert chunked_report == bulk


class TestPerformanceConstraints:
    def test_bad_input_resolves_within_100_milliseconds(self) -> None:
        bad_inputs = [
            b"\x00" * 5,
            ping_request(PING_A)[:10],
            raw_header(7, 0x06) + b"1234567",
            raw_header(0xFFFFFF, 0x06) + b"x",
            b"\x00\x00\x08\x06\x00\x00\x00\x00\x00\x01\x02\x03",
        ]
        for data in bad_inputs:  # warm up
            audit_session("bad", data)

        for data in bad_inputs:
            started = time.perf_counter()
            report = audit_session("bad", data)
            elapsed = time.perf_counter() - started
            assert elapsed < 0.1, f"bad input took {elapsed * 1000:.1f} ms"
            assert report.issues, data[:12].hex()

    def test_healthy_batch_throughput_is_high(self) -> None:
        wire = large_healthy_wire(cycles=8000)
        frame_count = 4 * 8000

        def parse_walk() -> None:
            offset = 0
            view = memoryview(wire)
            while offset < len(wire):
                frame, length = Frame.parse_frame_header(view[offset:offset + 9])
                frame.parse_body(view[offset + 9:offset + 9 + length])
                offset += 9 + length

        def audit_walk() -> SessionReport:
            return audit_buffer("batch", wire)

        def reference_reader_audit() -> SessionReport:
            # Straightforward reassembly + two-pass report, the reference
            # implementation a reviewer would write with the public primitives.
            reader = FrameStreamReader("batch")
            reader.feed(wire)
            reader.finish()
            return build_session_report("batch", reader.records, reader.issues)

        parse_best = min(_measure(parse_walk) for _ in range(5))
        audit_best = min(_measure(audit_walk) for _ in range(5))
        reference_best = min(_measure(reference_reader_audit) for _ in range(3))
        parse_tps = frame_count / parse_best
        audit_tps = frame_count / audit_best
        reference_tps = frame_count / reference_best
        parse_ratio = audit_tps / parse_tps
        reference_ratio = audit_tps / reference_tps
        print(f"\nhealthy batch: {frame_count} frames; native parse={parse_tps:.0f} f/s, "
              f"fast audit={audit_tps:.0f} f/s (ratio vs parse {parse_ratio:.3f}), "
              f"reference reader audit={reference_tps:.0f} f/s (ratio {reference_ratio:.3f})")

        # Absolute floor: the single-pass audit must stay far above interactive
        # needs even on a loaded machine.
        assert audit_tps > 200_000
        # The optimized single-pass audit retains at least 90% of the
        # straightforward reassembly/matching reference pipeline (the same
        # audit workload, so the comparison is apples-to-apples).
        assert reference_ratio >= 0.9
        # Versus raw frame parsing the audit additionally runs PING matching
        # and builds the report; keep a generous regression guard against
        # pathological overhead rather than asserting a parse-only ratio.
        assert parse_ratio >= 0.5

    def test_many_bad_samples_do_not_accumulate_state(self) -> None:
        bad = raw_header(7, 0x06) + b"1234567"
        started = time.perf_counter()
        for _ in range(500):
            report = audit_session("bad", bad)
            assert report.integrity == "malformed"
        elapsed = time.perf_counter() - started
        assert elapsed < 1.0


class TestCli:
    def test_cli_json_report_on_healthy_file(self, tmp_path, capsys) -> None:
        path = tmp_path / "capture.bin"
        path.write_bytes(ping_request(PING_A) + ping_ack(PING_A))
        exit_code = main(["--json", f"demo={path}"])
        assert exit_code == 0
        output = capsys.readouterr().out
        import json

        report = json.loads(output)
        assert report["verified"] is True
        assert report["sessions"][0]["session_id"] == "demo"

    def test_cli_reports_bad_recording_and_nonzero_exit(self, tmp_path, capsys) -> None:
        path = tmp_path / "bad.bin"
        path.write_bytes(ping_request(PING_A)[:12])
        exit_code = main([str(path)])
        assert exit_code == 1
        output = capsys.readouterr().out
        assert "truncated" in output
        assert "Truncated frame body" in output


def _measure(callback) -> float:
    started = time.perf_counter()
    callback()
    return time.perf_counter() - started


def _reader_records(wire: bytes):
    reader = FrameStreamReader("inspect")
    reader.feed(wire)
    reader.finish()
    return reader.records
