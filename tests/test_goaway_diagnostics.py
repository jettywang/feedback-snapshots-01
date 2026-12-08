"""
Regression tests for trustworthy GOAWAY boundaries.

The gateway closes connections with a short optional debug (diagnostic)
payload appended to the GOAWAY frame. A captured record may be cut in the
middle of that payload, and a complete sample may carry the reserved R bit in
the Last Stream ID field. The client side must only emit
``ConnectionTerminated`` from a fully received, well-formed GOAWAY on stream
0, report the canonical last stream id, attribute the bytes after the frame to
the next frame, and let applications classify finished versus retryable
streams. Malformed input must raise a recognisable ``h2`` error without
returning business events.
"""
from __future__ import annotations

import ctypes
import gc
import struct
import sys

import pytest

import h2.config
import h2.connection
import h2.errors
import h2.events
import h2.exceptions
import h2.settings
from h2.frame_buffer import FrameBuffer
from hyperframe.frame import Frame, GoAwayFrame, PingFrame

GOAWAY_TYPE = 0x07
PING_TYPE = 0x06
SETTINGS_TYPE = 0x04

CLIENT_HEADERS = [
    (":method", "GET"),
    (":path", "/"),
    (":scheme", "https"),
    (":authority", "diagnostic-gateway.example"),
]

# Debug payload lengths exercised by the acceptance verification: empty,
# shorter than the fixed GOAWAY body alignment, exactly at the 8-byte fixed
# prefix, around common boundaries, and a larger diagnostic block.
DEBUG_LENGTHS = [0, 1, 2, 3, 7, 8, 9, 15, 16, 31, 64, 257]


def frame_header(frame_type: int, flags: int, stream_id: int, length: int) -> bytes:
    return (
        length.to_bytes(3, "big")
        + bytes([frame_type, flags])
        + struct.pack("!I", stream_id & 0xFFFFFFFF)
    )


def build_frame(frame_type: int, flags: int, stream_id: int, payload: bytes) -> bytes:
    return frame_header(frame_type, flags, stream_id, len(payload)) + payload


def build_goaway(
    last_stream_id: int,
    error_code: int = 0,
    additional_data: bytes = b"",
    *,
    header_stream_id: int = 0,
    raw_last_stream_id: int | None = None,
) -> bytes:
    """Serialize a GOAWAY with full control over the on-wire Last Stream ID."""
    wire_last = last_stream_id if raw_last_stream_id is None else raw_last_stream_id
    payload = struct.pack("!II", wire_last & 0xFFFFFFFF, error_code) + additional_data
    return build_frame(GOAWAY_TYPE, 0, header_stream_id, payload)


def connection_terminated_events(events: list) -> list[h2.events.ConnectionTerminated]:
    return [event for event in events if isinstance(event, h2.events.ConnectionTerminated)]


def parse_first_frame(data: bytes) -> Frame:
    frame, length = Frame.parse_frame_header(memoryview(data[:9]))
    frame.parse_body(memoryview(data[9 : 9 + length]))
    return frame


def current_rss_bytes() -> int:
    """Return the current resident set size in bytes (Linux / macOS)."""
    if sys.platform.startswith("linux"):
        with open("/proc/self/status", encoding="ascii") as handle:
            for line in handle:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) * 1024
        raise RuntimeError("VmRSS not found in /proc/self/status")

    class TaskBasicInfo64(ctypes.Structure):
        _fields_ = [
            ("virtual_size", ctypes.c_uint64),
            ("resident_size", ctypes.c_uint64),
            ("user_time", ctypes.c_uint64 * 2),
            ("system_time", ctypes.c_uint64 * 2),
            ("policy", ctypes.c_int),
            ("suspend_count", ctypes.c_int),
            ("faults", ctypes.c_uint32),
            ("pageins", ctypes.c_uint32),
        ]

    libc = ctypes.CDLL(None)
    info = TaskBasicInfo64()
    count = ctypes.c_uint32(ctypes.sizeof(TaskBasicInfo64) // 4)
    result = libc.task_info(
        libc.mach_task_self(), 4, ctypes.byref(info), ctypes.byref(count)
    )
    if result != 0:  # KERN_SUCCESS
        raise RuntimeError(f"task_info failed with status {result}")
    return info.resident_size


class TestGoawayDiagnosticBoundaries:
    @pytest.mark.parametrize("debug_length", DEBUG_LENGTHS)
    def test_complete_goaway_returns_debug_data_of_any_length(
        self, debug_length: int
    ) -> None:
        """A complete GOAWAY exposes the exact optional debug bytes."""
        debug_data = bytes((index * 7 + debug_length) & 0xFF for index in range(debug_length))
        connection = h2.connection.H2Connection()

        events = connection.receive_data(
            build_goaway(last_stream_id=13, additional_data=debug_data)
        )

        terminated = connection_terminated_events(events)
        assert len(terminated) == 1
        event = terminated[0]
        assert event.last_stream_id == 13
        assert event.error_code == h2.errors.ErrorCodes.NO_ERROR
        if debug_length:
            assert event.additional_data == debug_data
        else:
            assert event.additional_data is None
        assert connection.state_machine.state == h2.connection.ConnectionState.CLOSED
        assert not connection.data_to_send()

    @pytest.mark.parametrize("debug_length", DEBUG_LENGTHS)
    def test_chunked_delivery_matches_whole_delivery(self, debug_length: int) -> None:
        """Splitting a GOAWAY across arbitrary receive_data calls is transparent."""
        debug_data = b"health-diagnostic-" + f"len={debug_length}".encode() + b"x" * max(
            0, debug_length - 18
        )
        wire = build_goaway(last_stream_id=7, additional_data=debug_data[:debug_length])

        whole = h2.connection.H2Connection().receive_data(wire)
        expected = connection_terminated_events(whole)[0]

        # One byte per call: the frame only becomes trustworthy on the last byte.
        streamed = h2.connection.H2Connection()
        prefix_events: list[h2.events.Event] = []
        for byte in wire:
            events = streamed.receive_data(bytes([byte]))
            prefix_events.extend(events)
            assert not connection_terminated_events(events) or byte == wire[-1]
        streamed_event = connection_terminated_events(prefix_events)
        assert len(streamed_event) == 1
        assert streamed_event[0].last_stream_id == expected.last_stream_id
        assert streamed_event[0].additional_data == expected.additional_data

        # Every possible split point yields the same single event.
        for split in range(1, len(wire)):
            connection = h2.connection.H2Connection()
            first = connection.receive_data(wire[:split])
            second = connection.receive_data(wire[split:])
            terminated = connection_terminated_events(first + second)
            assert len(terminated) == 1, split
            assert terminated[0].last_stream_id == 7, split
            assert terminated[0].additional_data == expected.additional_data, split

    def test_truncated_record_mid_debug_emits_no_close_event(self) -> None:
        """A record cut inside the debug payload must not produce a close event."""
        debug_data = b"gateway diagnostic: connection draining"
        wire = build_goaway(last_stream_id=3, additional_data=debug_data)

        # Cut at several points inside the optional debug segment.
        fixed_prefix = 9 + 8  # frame header + fixed GOAWAY fields
        for cut in range(fixed_prefix + 1, len(wire) - 1):
            connection = h2.connection.H2Connection()
            truncated = wire[:cut]

            events = connection.receive_data(truncated)

            assert events == []
            assert connection_terminated_events(events) == []
            assert connection.state_machine.state == h2.connection.ConnectionState.IDLE
            # The incomplete frame remains buffered by its advertised length.
            assert len(connection.incoming_buffer._data) == cut

            # An empty read (e.g. a non-blocking poll) must not synthesise an event.
            assert connection.receive_data(b"") == []
            assert connection.state_machine.state == h2.connection.ConnectionState.IDLE

            # When the missing tail arrives the frame becomes trustworthy once.
            events = connection.receive_data(wire[cut:])
            terminated = connection_terminated_events(events)
            assert len(terminated) == 1
            assert terminated[0].last_stream_id == 3
            assert terminated[0].additional_data == debug_data
            assert connection.state_machine.state == h2.connection.ConnectionState.CLOSED
            assert len(connection.incoming_buffer._data) == 0

    def test_truncated_record_alone_stays_silent(self) -> None:
        """The exact incident fixture: a finite capture cut in the diagnostic."""
        wire = build_goaway(
            last_stream_id=99,
            error_code=h2.errors.ErrorCodes.INTERNAL_ERROR,
            additional_data=b"diagnostic trace line that is cut",
        )
        record = wire[: 9 + 8 + 6]  # six debug bytes present, rest missing

        connection = h2.connection.H2Connection()
        events = connection.receive_data(record)

        assert events == []
        assert connection_terminated_events(events) == []
        assert connection.state_machine.state == h2.connection.ConnectionState.IDLE

    def test_reserved_bit_in_last_stream_id_is_ignored(self) -> None:
        """A complete sample with the R bit set reports the canonical stream id."""
        for canonical in (0, 1, 3, 2**31 - 1):
            wire = build_goaway(
                last_stream_id=canonical,
                additional_data=b"complete-sample",
                raw_last_stream_id=0x80000000 | canonical,
            )
            connection = h2.connection.H2Connection()
            events = connection.receive_data(wire)
            terminated = connection_terminated_events(events)
            assert len(terminated) == 1
            assert terminated[0].last_stream_id == canonical

    def test_goaway_on_nonzero_stream_is_recognisable_protocol_error(self) -> None:
        """GOAWAY must be on stream 0; otherwise no close event is produced."""
        wire = build_goaway(last_stream_id=3, additional_data=b"x", header_stream_id=7)
        connection = h2.connection.H2Connection()

        with pytest.raises(h2.exceptions.ProtocolError) as exc_info:
            connection.receive_data(wire)

        assert isinstance(exc_info.value, h2.exceptions.H2Error)
        assert "GoAwayFrame" in str(exc_info.value)
        assert "stream" in str(exc_info.value).lower()
        # The standard connection-error path queues a GOAWAY teardown frame.
        queued = connection.data_to_send()
        teardown = parse_first_frame(queued)
        assert isinstance(teardown, GoAwayFrame)
        assert teardown.stream_id == 0
        assert teardown.error_code == h2.errors.ErrorCodes.PROTOCOL_ERROR

    def test_goaway_dispatch_guard_rejects_nonzero_stream(self) -> None:
        """The GOAWAY handler itself enforces the stream-0 invariant."""
        connection = h2.connection.H2Connection()
        frame = GoAwayFrame(0, last_stream_id=3)
        frame.stream_id = 7
        with pytest.raises(h2.exceptions.ProtocolError, match="stream 0"):
            connection._receive_goaway_frame(frame)  # type: ignore[attr-defined]

    @pytest.mark.parametrize("body_length", [0, 1, 3, 7])
    def test_goaway_with_short_body_raises_identifiable_error(self, body_length: int) -> None:
        """A GOAWAY shorter than the fixed 8-byte payload is a frame data error."""
        wire = frame_header(GOAWAY_TYPE, 0, 0, body_length) + b"\x00" * body_length
        connection = h2.connection.H2Connection()

        with pytest.raises(h2.exceptions.FrameDataMissingError) as exc_info:
            connection.receive_data(wire)

        assert isinstance(exc_info.value, h2.exceptions.ProtocolError)
        assert exc_info.value.error_code == h2.errors.ErrorCodes.FRAME_SIZE_ERROR
        queued = connection.data_to_send()
        teardown = parse_first_frame(queued)
        assert isinstance(teardown, GoAwayFrame)
        assert teardown.error_code == h2.errors.ErrorCodes.FRAME_SIZE_ERROR

    def test_bytes_after_goaway_are_attributed_to_next_frame(self) -> None:
        """
        Debug bytes stay inside the GOAWAY frame according to its declared
        length; the bytes after that boundary are the next frame. The framing
        layer owns this attribution, independently of the connection state
        machine which closes on a trusted GOAWAY.
        """
        ping_payload = b"01234567"
        wire = build_goaway(last_stream_id=4) + build_frame(PING_TYPE, 0, 0, ping_payload)

        buffer = FrameBuffer(server=False)
        buffer.max_frame_size = h2.connection.H2Connection.DEFAULT_MAX_INBOUND_FRAME_SIZE
        buffer.add_data(wire)
        frames = list(buffer)

        assert len(frames) == 2
        goaway, ping = frames
        assert isinstance(goaway, GoAwayFrame)
        assert goaway.last_stream_id == 4
        assert goaway.additional_data == b""
        assert isinstance(ping, PingFrame)
        assert ping.stream_id == 0
        assert ping.opaque_data == ping_payload
        assert bytes(buffer._data) == b""

        # Through the connection API the GOAWAY alone produces the close event;
        # the trailing PING is a separate frame in the same physical record.
        connection = h2.connection.H2Connection()
        events = connection.receive_data(build_goaway(last_stream_id=4))
        terminated = connection_terminated_events(events)
        assert len(terminated) == 1
        assert terminated[0].last_stream_id == 4
        assert terminated[0].additional_data is None

    def test_frame_header_like_debug_bytes_are_not_reparsed(self) -> None:
        """Arbitrary debug content, including frame-header-shaped bytes, is data."""
        debug_data = b"\xff\xff\xff" + b"\x00\x00\x00\x00\x00\x00\x00\x01" + b"TAIL"
        wire = build_goaway(last_stream_id=2, additional_data=debug_data)
        connection = h2.connection.H2Connection()

        events = connection.receive_data(wire)

        terminated = connection_terminated_events(events)
        assert len(terminated) == 1
        assert terminated[0].additional_data == debug_data
        assert connection.incoming_buffer._data == b""

    def test_debug_then_settings_boundary(self) -> None:
        """A GOAWAY with debug of exactly N bytes is followed by a real SETTINGS."""
        debug_data = b"D" * 40
        settings_payload = struct.pack("!HI", h2.settings.SettingCodes.MAX_FRAME_SIZE, 16384)
        wire = (
            build_goaway(last_stream_id=3, additional_data=debug_data)
            + build_frame(SETTINGS_TYPE, 0, 0, settings_payload)
        )

        buffer = FrameBuffer(server=False)
        buffer.max_frame_size = h2.connection.H2Connection.DEFAULT_MAX_INBOUND_FRAME_SIZE
        buffer.add_data(wire)
        frames = list(buffer)

        assert len(frames) == 2
        goaway, settings = frames
        assert isinstance(goaway, GoAwayFrame)
        assert goaway.last_stream_id == 3
        assert goaway.additional_data == debug_data
        assert settings.type == SETTINGS_TYPE
        assert settings.settings[h2.settings.SettingCodes.MAX_FRAME_SIZE] == 16384
        assert bytes(buffer._data) == b""

    def test_frames_interleaved_before_goaway_are_processed(self) -> None:
        """PING/SETTINGS interleaved before the closing GOAWAY all produce events."""
        ping_payload = b"interlea"  # PING opaque data is exactly 8 bytes
        wire = (
            build_frame(PING_TYPE, 0, 0, ping_payload)
            + build_goaway(last_stream_id=2, additional_data=b"final diagnostic")
        )
        connection = h2.connection.H2Connection()

        events = connection.receive_data(wire)

        assert any(isinstance(event, h2.events.PingReceived) for event in events)
        terminated = connection_terminated_events(events)
        assert len(terminated) == 1
        assert terminated[0].last_stream_id == 2
        assert terminated[0].additional_data == b"final diagnostic"
        assert connection.state_machine.state == h2.connection.ConnectionState.CLOSED

    def test_multiple_complete_goaways_each_emit_event(self) -> None:
        """Repeated trustworthy GOAWAY frames keep their established behaviour."""
        wire = b"".join(
            build_goaway(last_stream_id=stream_id, additional_data=f"d{stream_id}".encode())
            for stream_id in (1, 3, 5)
        )
        connection = h2.connection.H2Connection()

        events = connection.receive_data(wire)

        terminated = connection_terminated_events(events)
        assert [event.last_stream_id for event in terminated] == [1, 3, 5]
        assert [event.additional_data for event in terminated] == [b"d1", b"d3", b"d5"]

    def test_server_side_accepts_goaway_after_preamble(self) -> None:
        """The same boundary rules apply to a server-side connection."""
        connection = h2.connection.H2Connection(
            config=h2.config.H2Configuration(client_side=False)
        )
        connection.receive_data(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        connection.clear_outbound_data_buffer()

        wire = build_goaway(last_stream_id=8, additional_data=b"server diagnostic")
        events = connection.receive_data(wire)

        terminated = connection_terminated_events(events)
        assert len(terminated) == 1
        assert terminated[0].last_stream_id == 8
        assert terminated[0].additional_data == b"server diagnostic"


class TestRetryClassificationAndHealth:
    def _client_with_ledger(self) -> tuple[h2.connection.H2Connection, dict[int, bool]]:
        client = h2.connection.H2Connection()
        # Stream ids 1/3/5/7 are client-initiated (odd). The boolean records
        # whether the local request side already sent END_STREAM.
        ledger = {1: True, 3: False, 5: True, 7: False}
        for stream_id, end_stream in ledger.items():
            client.send_headers(stream_id, CLIENT_HEADERS, end_stream=end_stream)
        client.data_to_send()
        return client, ledger

    def test_retry_selection_matches_trusted_last_stream_id(self) -> None:
        """
        Reference client policy (RFC 7540 Section 6.8): streams with id at or
        below the GOAWAY last stream id were processed by the gateway; streams
        above it may be retried on a new connection. The truncated capture and
        the complete sample are separate records, so each gets its own client.
        """
        # The broken record (cut inside the diagnostic) must not drive any
        # retry decision: no close event is produced.
        truncated_client, truncated_ledger = self._client_with_ledger()
        truncated_record = build_goaway(
            last_stream_id=3, additional_data=b"gateway diagnostic that is cut"
        )[: 9 + 8 + 2]
        events = truncated_client.receive_data(truncated_record)
        assert connection_terminated_events(events) == []
        assert (
            truncated_client.state_machine.state
            != h2.connection.ConnectionState.CLOSED
        )

        # The complete trusted close frame carries the authoritative boundary.
        client, ledger = self._client_with_ledger()
        events = client.receive_data(
            build_goaway(last_stream_id=3, additional_data=b"gateway healthy shutdown")
        )
        close_signal = connection_terminated_events(events)[0]

        covered = sorted(sid for sid in ledger if sid <= close_signal.last_stream_id)
        retryable = sorted(sid for sid in ledger if sid > close_signal.last_stream_id)
        assert covered == [1, 3]
        assert retryable == [5, 7]

        # The reserved-bit complete sample must resolve to the same boundary.
        # Without R-bit normalisation the id would be 0x80000003 and every
        # stream would wrongly look covered, leaving no retryable streams.
        rbit_client, rbit_ledger = self._client_with_ledger()
        rbit_events = rbit_client.receive_data(
            build_goaway(last_stream_id=3, raw_last_stream_id=0x80000003)
        )
        rbit_close = connection_terminated_events(rbit_events)[0]
        assert rbit_close.last_stream_id == 3
        assert sorted(sid for sid in rbit_ledger if sid > rbit_close.last_stream_id) == [5, 7]

    def test_truncated_tail_completes_same_frame_for_retry_decision(self) -> None:
        """
        When the missing tail of the same captured frame arrives (streaming
        delivery), the single GOAWAY becomes trustworthy and drives the same
        retry classification as the whole record.
        """
        client, ledger = self._client_with_ledger()
        wire = build_goaway(last_stream_id=3, additional_data=b"streaming diagnostic")
        cut = len(wire) - 4

        assert connection_terminated_events(client.receive_data(wire[:cut])) == []
        events = client.receive_data(wire[cut:])
        close_signal = connection_terminated_events(events)[0]

        assert close_signal.last_stream_id == 3
        assert close_signal.additional_data == b"streaming diagnostic"
        assert sorted(sid for sid in ledger if sid > close_signal.last_stream_id) == [5, 7]

    def test_end_to_end_streams_then_goaway_classifies_ended(self) -> None:
        """Real stream events interleave with the closing frame correctly."""
        client = h2.connection.H2Connection()
        server = h2.connection.H2Connection(
            config=h2.config.H2Configuration(client_side=False)
        )
        client.initiate_connection()
        server.initiate_connection()
        server.receive_data(client.data_to_send())
        client.receive_data(server.data_to_send())

        client.send_headers(1, CLIENT_HEADERS, end_stream=True)
        client.send_headers(3, CLIENT_HEADERS, end_stream=False)
        server.receive_data(client.data_to_send())

        # Stream 1 gets a final response; stream 3 stays in flight.
        server.send_headers(
            1,
            [(":status", "200"), ("server", "diagnostic-gateway")],
            end_stream=True,
        )
        response_events = client.receive_data(server.data_to_send())
        ended_stream_ids = {
            event.stream_id
            for event in response_events
            if isinstance(event, h2.events.StreamEnded)
        }
        assert ended_stream_ids == {1}

        events = client.receive_data(
            build_goaway(last_stream_id=1, additional_data=b"drain complete")
        )
        terminated = connection_terminated_events(events)[0]
        assert terminated.last_stream_id == 1
        assert terminated.additional_data == b"drain complete"
        # h2 retains stream records until the application triggers cleanup; the
        # GOAWAY itself is the signal to stop using the connection.
        assert 1 in client.streams

    def test_health_diagnostic_roundtrip_and_handshake(self) -> None:
        """The health/diagnostic payload of a healthy close is returned normally."""
        client = h2.connection.H2Connection()
        server = h2.connection.H2Connection(
            config=h2.config.H2Configuration(client_side=False)
        )
        client.initiate_connection()
        server.initiate_connection()
        server.receive_data(client.data_to_send())
        client.receive_data(server.data_to_send())

        diagnostic = b"health=ok; checked=100; active_streams=0; note=planned-shutdown"
        events = client.receive_data(
            build_goaway(last_stream_id=0, error_code=h2.errors.ErrorCodes.NO_ERROR,
                         additional_data=diagnostic)
        )
        terminated = connection_terminated_events(events)
        assert len(terminated) == 1
        assert terminated[0].error_code == h2.errors.ErrorCodes.NO_ERROR
        assert terminated[0].additional_data == diagnostic


class TestBoundedConnectionMemory:
    def test_100_bounded_connections_repeated_close_rss_delta(self) -> None:
        """
        Repeatedly opening and closing 100 bounded connections with GOAWAY
        diagnostics (including truncated and malformed records) must not leak
        resident memory beyond the 8 MiB acceptance budget.
        """
        diagnostic = b"gateway diagnostic: bounded close cycle" * 2

        def cycle(mode: int) -> None:
            client = h2.connection.H2Connection()
            server = h2.connection.H2Connection(
                config=h2.config.H2Configuration(client_side=False)
            )
            client.initiate_connection()
            server.initiate_connection()
            server.receive_data(client.data_to_send())
            client.receive_data(server.data_to_send())
            for stream_id in (1, 3, 5):
                client.send_headers(stream_id, CLIENT_HEADERS, end_stream=True)
            server.receive_data(client.data_to_send())

            if mode == 0:
                events = client.receive_data(
                    build_goaway(last_stream_id=3, additional_data=diagnostic)
                )
                assert connection_terminated_events(events)
            elif mode == 1:
                wire = build_goaway(last_stream_id=3, additional_data=diagnostic)
                assert not connection_terminated_events(client.receive_data(wire[:-7]))
                assert connection_terminated_events(client.receive_data(wire[-7:]))
            elif mode == 2:
                with pytest.raises(h2.exceptions.ProtocolError):
                    client.receive_data(
                        frame_header(GOAWAY_TYPE, 0, 0, 4) + struct.pack("!I", 5)
                    )
            else:
                events = client.receive_data(
                    build_goaway(last_stream_id=3, additional_data=b"r",
                                 raw_last_stream_id=0x80000003)
                )
                assert connection_terminated_events(events)[0].last_stream_id == 3

            client.close_connection()
            server.close_connection()
            client.data_to_send()
            server.data_to_send()
            del client, server
            gc.collect()

        for warmup in range(4):
            cycle(warmup % 4)
        gc.collect()
        baseline_rss = current_rss_bytes()

        for iteration in range(100):
            cycle(iteration % 4)
            if iteration % 25 == 0:
                gc.collect()
        gc.collect()

        extra_rss = current_rss_bytes() - baseline_rss
        assert extra_rss < 8 * 1024 * 1024, f"RSS grew by {extra_rss / 1024 / 1024:.2f} MiB"
