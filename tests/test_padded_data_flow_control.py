"""
Tests for the boundary between DATA-frame padding and flow control.

The classes of input must be distinguishable on the same connection:

* normal trailing padding is delivered to the application while both
  flow-control windows are charged the frame's full flow-controlled length;
* a frame cut short is buffered until the missing bytes arrive, charging
  nothing in the meantime;
* padding that cannot fit its frame, or a frame that overruns the connection
  window, is a connection error that charges nothing;
* a frame that only overruns one stream's window is a stream error: that
  stream is reset, the connection stays usable, and the connection window is
  returned to the peer so it cannot drift away from the stream windows.
"""
from __future__ import annotations

import struct

import h2.config
import h2.connection
import h2.errors
import h2.events
import h2.exceptions
import h2.settings
import pytest


def _data_frame_bytes(stream_id: int, payload: bytes, flags: int = 0) -> bytes:
    """
    Build a raw DATA frame whose body is exactly ``payload``.

    ``payload`` includes the leading pad-length octet when ``PADDED`` is set.
    This lets tests express padding that the shared frame factory cannot build,
    because it always serializes padding that fits.
    """
    return (
        struct.pack("!I", len(payload))[1:]
        + bytes([0x00, flags])
        + struct.pack("!I", stream_id)
        + payload
    )


class TestPaddedDataFlowControlBoundaries:
    example_request_headers = [
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", b"example.com"),
        (b":path", b"/"),
    ]
    server_config = h2.config.H2Configuration(client_side=False)

    def _server(self, frame_factory, initial_window: int = 65535) -> h2.connection.H2Connection:
        c = h2.connection.H2Connection(config=self.server_config)
        c.initiate_connection()
        c.receive_data(frame_factory.preamble())
        c.update_settings(
            {h2.settings.SettingCodes.INITIAL_WINDOW_SIZE: initial_window},
        )
        c.receive_data(
            frame_factory.build_settings_frame({}, ack=True).serialize(),
        )
        c.receive_data(
            frame_factory.build_headers_frame(
                self.example_request_headers,
            ).serialize(),
        )
        c.clear_outbound_data_buffer()
        return c

    def test_normal_trailing_padding_charges_padding_but_delivers_payload(
        self, frame_factory,
    ) -> None:
        """
        Normal trailing padding is accepted: the application sees only the
        payload while both windows are charged the full flow-controlled
        length.
        """
        c = self._server(frame_factory)
        f = frame_factory.build_data_frame(b"abc", padding_len=5)

        events = c.receive_data(f.serialize())

        assert len(events) == 1
        event = events[0]
        assert isinstance(event, h2.events.DataReceived)
        assert event.data == b"abc"
        assert event.flow_controlled_length == 4 + 5
        assert c.inbound_flow_control_window == 65535 - 9
        assert c.remote_flow_control_window(1) == 65535 - 9

    def test_truncated_frame_is_buffered_without_charging(self, frame_factory) -> None:
        """
        A frame cut short in its tail padding is not rejected yet: it waits for
        the remaining bytes and charges nothing in the meantime.
        """
        c = self._server(frame_factory)
        f = frame_factory.build_data_frame(b"hello", padding_len=3)
        wire = f.serialize()

        events = c.receive_data(wire[:-1])

        assert events == []
        assert c.state_machine.state is not h2.connection.ConnectionState.CLOSED
        assert c.inbound_flow_control_window == 65535
        assert c.remote_flow_control_window(1) == 65535

        events = c.receive_data(wire[-1:])

        assert len(events) == 1
        assert isinstance(events[0], h2.events.DataReceived)
        assert events[0].data == b"hello"
        assert c.inbound_flow_control_window == 65535 - 9

    @pytest.mark.parametrize("pad_length", [1, 5, 255])
    def test_padding_longer_than_the_frame_surfaces_as_protocol_error(
        self, frame_factory, pad_length: int,
    ) -> None:
        """
        A pad-length octet claiming at least as much padding as the frame is
        long is a protocol error. No byte is delivered and neither window is
        charged, so no bad frame counts as upload progress.
        """
        c = self._server(frame_factory)
        # A one-byte body is only the pad-length octet, claiming more padding
        # bytes than the frame actually carries.
        payload = bytes([pad_length])
        before_c = c.inbound_flow_control_window
        before_s = c.remote_flow_control_window(1)

        with pytest.raises(h2.exceptions.ProtocolError):
            c.receive_data(_data_frame_bytes(1, payload, flags=0x08))

        assert c.inbound_flow_control_window == before_c
        assert c.remote_flow_control_window(1) == before_s
        expected = frame_factory.build_goaway_frame(
            last_stream_id=1,
            error_code=h2.errors.ErrorCodes.PROTOCOL_ERROR,
        )
        assert c.data_to_send() == expected.serialize()

    def test_stream_window_overrun_is_a_stream_error(self, frame_factory) -> None:
        """
        A padded DATA frame that fits the connection window but overruns one
        stream is a stream error: the stream is reset, and because the
        application never sees the bytes the connection window is returned to
        the peer so it does not drift away from the stream windows.
        """
        c = self._server(frame_factory, initial_window=10)

        first = frame_factory.build_data_frame(b"abcd", padding_len=4)
        c.receive_data(first.serialize())
        assert c.remote_flow_control_window(1) == 1

        over = frame_factory.build_data_frame(b"abcdef", padding_len=5)
        connection_window_before = c.inbound_flow_control_window

        events = c.receive_data(over.serialize())

        assert c.state_machine.state is not h2.connection.ConnectionState.CLOSED
        assert c.inbound_flow_control_window == connection_window_before
        assert len(events) == 1
        reset = events[0]
        assert isinstance(reset, h2.events.StreamReset)
        assert reset.stream_id == 1
        assert reset.error_code == h2.errors.ErrorCodes.FLOW_CONTROL_ERROR
        assert not reset.remote_reset

        expected = (
            frame_factory.build_window_update_frame(
                stream_id=0, increment=12,
            ).serialize()
            + frame_factory.build_rst_stream_frame(
                stream_id=1,
                error_code=h2.errors.ErrorCodes.FLOW_CONTROL_ERROR,
            ).serialize()
        )
        assert c.data_to_send() == expected

    def test_healthy_upload_proceeds_after_stream_flow_control_error(
        self, frame_factory,
    ) -> None:
        """
        After a padded DATA frame overruns one stream's window, a healthy upload
        on a new stream still flows on the same connection.
        """
        c = self._server(frame_factory, initial_window=10)

        first = frame_factory.build_data_frame(b"abcd", padding_len=4)
        c.receive_data(first.serialize())

        over = frame_factory.build_data_frame(b"abcdef", padding_len=5)
        c.receive_data(over.serialize())
        c.clear_outbound_data_buffer()

        headers = frame_factory.build_headers_frame(
            self.example_request_headers, stream_id=3,
        )
        c.receive_data(headers.serialize())

        healthy = frame_factory.build_data_frame(b"ok", stream_id=3)
        events = c.receive_data(healthy.serialize())

        assert len(events) == 1
        assert isinstance(events[0], h2.events.DataReceived)
        assert events[0].data == b"ok"
        assert c.remote_flow_control_window(3) == 8

    def test_connection_window_overrun_is_a_connection_error(
        self, frame_factory,
    ) -> None:
        """
        A frame that overruns the connection window is a connection error. The
        rejected bytes are not subtracted, so the window is left exactly as the
        application last saw it.
        """
        c = self._server(frame_factory)

        # Drain the connection window with frames the stream window accepts.
        while c.inbound_flow_control_window > 0:
            size = min(c.inbound_flow_control_window, 16384)
            filler = frame_factory.build_data_frame(b"x" * size)
            c.receive_data(filler.serialize())

        connection_window_before = c.inbound_flow_control_window
        stream_window_before = c.remote_flow_control_window(1)

        over = frame_factory.build_data_frame(b"y")
        with pytest.raises(h2.exceptions.FlowControlError):
            c.receive_data(over.serialize())

        assert c.inbound_flow_control_window == connection_window_before
        assert c.remote_flow_control_window(1) == stream_window_before
        expected = frame_factory.build_goaway_frame(
            last_stream_id=1,
            error_code=h2.errors.ErrorCodes.FLOW_CONTROL_ERROR,
        )
        assert c.data_to_send() == expected.serialize()
