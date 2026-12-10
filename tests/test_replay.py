"""Acceptance tests for offline Thrift multiplexed replay classification.

These tests encode the scenario contract:

* a complete call to a decommissioned, look-alike service stays a queryable
  retired historical record with service/method/seqid preserved;
* a call using a live service name but a truncated body becomes its own
  truncated error with an exact message location, never a retired row;
* healthy calls keep service, method, message type and sequence id;
* classification is invariant to read chunking / split points and agrees
  with thriftpy2's real TBinaryProtocol parsing entry;
* adversarial byte streams fail gracefully with dedicated errors.
"""

import json
import random
import struct

import pytest

from thriftpy2.contrib.replay import (
    DEFAULT_MAX_DEPTH,
    MalformedMessageError,
    ReplayStatus,
    TruncatedMessageError,
    classify_chunks,
    classify_message,
    classify_stream,
    parse_message,
    parse_message_with_protocol,
    parse_stream,
    replay_batch,
    split_service_method,
)
from thriftpy2.contrib.replay.__main__ import main as replay_cli_main
from thriftpy2.protocol.binary import TBinaryProtocol
from thriftpy2.thrift import TMessageType, TType
from thriftpy2.transport.memory import TMemoryBuffer

# The two service names are deliberately only one character apart.
RETIRED_SERVICE = "legacy_order"
LIVE_SERVICE = "legacy_order2"
ACTIVE_SERVICES = frozenset({LIVE_SERVICE, "pricing"})


def encode_message(name, seqid, body=b"\x00", *, strict=True, message_type=TMessageType.CALL):
    """Encode one binary message with thriftpy2's own writer."""
    buffer = TMemoryBuffer()
    protocol = TBinaryProtocol(buffer, strict_write=strict)
    protocol.write_message_begin(name, message_type, seqid)
    buffer.write(body)
    return buffer.getvalue()


def frame(data):
    return struct.pack("!i", len(data)) + data


def complex_body():
    """A body exercising fixed, length-prefixed, container and nested fields."""
    return b"".join(
        (
            bytes([TType.I32]),
            struct.pack("!h", 1),
            struct.pack("!i", 42),
            bytes([TType.STRING]),
            struct.pack("!h", 2),
            struct.pack("!i", 5),
            b"hello",
            bytes([TType.LIST]),
            struct.pack("!h", 3),
            bytes([TType.I32]),
            struct.pack("!i", 3),
            struct.pack("!iii", 1, 2, 3),
            bytes([TType.STRUCT]),
            struct.pack("!h", 4),
            bytes([TType.I64]),
            struct.pack("!h", 1),
            struct.pack("!q", 7),
            bytes([TType.STOP]),
            bytes([TType.STOP]),
        )
    )


def build_headline_batch(*, cut_live=4):
    retired = encode_message(f"{RETIRED_SERVICE}:create", 101, complex_body())
    live_full = encode_message(f"{LIVE_SERVICE}:query", 202, complex_body())
    live_truncated = live_full[:-cut_live]
    return retired, live_full, live_truncated


# ---------------------------------------------------------------------------
# Name splitting and exact registry membership
# ---------------------------------------------------------------------------


def test_split_service_method():
    assert split_service_method("legacy_order:create") == ("legacy_order", "create")
    assert split_service_method("plain_call") == (None, "plain_call")
    # Only the first separator splits service from method.
    assert split_service_method("svc:a:b") == ("svc", "a:b")


@pytest.mark.parametrize(
    "retired_name,live_name",
    [
        ("legacy_order", "legacy_order2"),
        ("billing_audit", "billing_audlt"),
        ("TradeReport", "TradeReports"),
    ],
)
def test_look_alike_names_are_distinct(retired_name, live_name):
    retired = encode_message(f"{retired_name}:create", 1)
    healthy = encode_message(f"{live_name}:query", 2)
    report = classify_stream(retired + healthy, {live_name})

    assert report.summary() == {"healthy": 1, "retired": 1, "truncated": 0, "malformed": 0}
    retired_row, healthy_row = report.records
    assert retired_row.status is ReplayStatus.RETIRED
    assert retired_row.service == retired_name
    assert healthy_row.status is ReplayStatus.HEALTHY
    assert healthy_row.service == live_name


# ---------------------------------------------------------------------------
# The headline inversion: complete retired vs truncated live
# ---------------------------------------------------------------------------


def test_headline_batch_separates_retired_history_from_truncated_live():
    retired, live_full, live_truncated = build_headline_batch()
    stream = retired + live_truncated

    report = classify_stream(stream, ACTIVE_SERVICES)

    assert report.summary() == {"healthy": 0, "retired": 1, "truncated": 1, "malformed": 0}
    retired_row = report.retired[0]
    truncated_row = report.truncated[0]

    # The genuinely retired call is complete and stays queryable.
    assert retired_row.status is ReplayStatus.RETIRED
    assert retired_row.service == RETIRED_SERVICE
    assert retired_row.method == "create"
    assert retired_row.seqid == 101
    assert retired_row.message_type == TMessageType.CALL
    assert retired_row.size == len(retired)
    found = report.retired_history.find(service=RETIRED_SERVICE, method="create", seqid=101)
    assert len(found) == 1
    assert found[0] is retired_row
    assert report.retired_history.find(service=RETIRED_SERVICE) == [retired_row]
    assert report.retired_history.find(method="missing") == []

    # The truncated call uses the live name but must NOT be called retired.
    assert truncated_row.status is ReplayStatus.TRUNCATED
    assert isinstance(truncated_row.error, TruncatedMessageError)
    assert truncated_row.location.kind == "truncated"
    assert truncated_row.location.offset == len(stream)
    assert truncated_row.location.message_index == 1
    # Header identity is recovered and preserved on the failure row.
    assert truncated_row.service == LIVE_SERVICE
    assert truncated_row.method == "query"
    assert truncated_row.name == f"{LIVE_SERVICE}:query"
    assert truncated_row.seqid == 202
    assert truncated_row.error.header is not None
    assert truncated_row.error.header.seqid == 202
    # The bad record is not in retired history.
    assert report.retired_history.find(service=LIVE_SERVICE) == []


def test_truncated_live_name_is_never_classified_retired():
    _, _, live_truncated = build_headline_batch(cut_live=1)
    # The service is unambiguously registered.
    report = classify_stream(live_truncated, {LIVE_SERVICE})
    assert report.summary() == {"healthy": 0, "retired": 0, "truncated": 1, "malformed": 0}
    row = report.truncated[0]
    assert row.service == LIVE_SERVICE
    assert row.status.value == "truncated"  # string-enum comparison
    assert isinstance(row.error, TruncatedMessageError)
    assert row.error.offset == len(live_truncated)


def test_partial_header_identity_when_seqid_tail_is_cut():
    full = encode_message(f"{LIVE_SERVICE}:query", 202)
    # The method name is intact but the final seqid bytes are missing.
    cut = full[:-2]
    report = classify_stream(cut, ACTIVE_SERVICES)
    row = report.truncated[0]
    assert isinstance(row.error, TruncatedMessageError)
    assert row.service == LIVE_SERVICE
    assert row.method == "query"
    assert row.seqid is None
    assert row.error.header is not None
    assert row.error.header.seqid is None

    # The chunk-emulating engine preserves the same partial identity.
    chunked = classify_stream(cut, ACTIVE_SERVICES, chunk_size=1)
    chunk_row = chunked.truncated[0]
    assert chunk_row.service == LIVE_SERVICE
    assert chunk_row.method == "query"
    assert chunk_row.seqid is None
    assert chunk_row.location.offset == row.location.offset


def test_complete_retired_call_remains_in_history_after_batch():
    retired = encode_message("billing_legacy:remove", 55, complex_body())
    report = classify_stream(retired, ACTIVE_SERVICES)
    assert len(report.retired_history) == 1
    found = report.retired_history.find(service="billing_legacy", method="remove", seqid=55)
    assert len(found) == 1
    assert found[0].size == len(retired)
    assert list(report.retired_history) == report.retired


# ---------------------------------------------------------------------------
# Healthy identity preservation
# ---------------------------------------------------------------------------


def test_healthy_record_preserves_service_method_type_seqid_span():
    data = encode_message("pricing:quote", 101, complex_body())
    record = classify_message(data, ACTIVE_SERVICES)
    assert record.status is ReplayStatus.HEALTHY
    assert record.service == "pricing"
    assert record.method == "quote"
    assert record.name == "pricing:quote"
    assert record.seqid == 101
    assert record.message_type == TMessageType.CALL
    assert (record.start, record.end) == (0, len(data))
    assert record.size == len(data)
    assert record.location is None


def test_healthy_reply_type_and_plain_call():
    reply = encode_message("pricing:quote", 7, body=b"\x00", message_type=TMessageType.REPLY)
    record = classify_message(reply, ACTIVE_SERVICES)
    assert record.status is ReplayStatus.HEALTHY
    assert record.message_type == TMessageType.REPLY

    plain = encode_message("standalone_method", 9)
    plain_record = classify_message(plain, ACTIVE_SERVICES)
    assert plain_record.status is ReplayStatus.HEALTHY
    assert plain_record.service is None
    assert plain_record.method == "standalone_method"


# ---------------------------------------------------------------------------
# Truncation: dedicated error, exact location, distinct from malformed
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("cut", [1, 2, 4, 8, 13])
def test_truncation_points_at_exact_eof_offset(cut):
    full = encode_message("pricing:quote", 4, complex_body())
    cut_data = full[:-cut]
    report = classify_stream(cut_data, ACTIVE_SERVICES)
    row = report.truncated[0]
    assert isinstance(row.error, TruncatedMessageError)
    assert row.error.offset == len(cut_data) == len(full) - cut
    assert row.error.needed > row.error.available
    assert row.error.what


def test_parse_message_raises_dedicated_error_with_offset():
    full = encode_message("pricing:quote", 4)
    cut = full[:-2]
    with pytest.raises(TruncatedMessageError) as exc_info:
        parse_message(cut)
    assert exc_info.value.offset == len(cut)
    assert exc_info.value.needed >= 1


def test_missing_header_bytes_are_truncation_not_bad_version():
    full = encode_message("pricing:quote", 4)
    for cut in (1, 2, 3, 5):
        with pytest.raises(TruncatedMessageError) as exc_info:
            parse_message(full[:-cut])
        assert exc_info.value.offset == len(full) - cut


def test_invalid_wire_type_is_malformed_with_location():
    buffer = TMemoryBuffer()
    TBinaryProtocol(buffer).write_message_begin("pricing:bad", TMessageType.CALL, 1)
    buffer.write(bytes([99]))  # unknown field wire type, no field id/body
    report = classify_stream(buffer.getvalue(), ACTIVE_SERVICES)
    assert report.summary()["malformed"] == 1
    row = report.malformed[0]
    assert isinstance(row.error, MalformedMessageError)
    assert row.error.type == MalformedMessageError.INVALID_DATA
    assert row.error.offset is not None


def test_bad_version_and_strict_header_are_malformed():
    with pytest.raises(MalformedMessageError) as exc_info:
        parse_message(b"\xff\xff\xff\xff")
    assert exc_info.value.type == MalformedMessageError.BAD_VERSION

    non_strict = encode_message("plain", 1, strict=False)
    with pytest.raises(MalformedMessageError):
        parse_message(non_strict, strict_read=True)
    # The same bytes are accepted when the legacy encoding is allowed.
    message = parse_message(non_strict, strict_read=False)
    assert message.name == "plain"
    assert message.seqid == 1
    assert message.end == len(non_strict)


def test_negative_length_is_malformed():
    # strict header with a method-name length of -1 inside the version block
    data = struct.pack("!i", -2147418111) + struct.pack("!i", -1)
    with pytest.raises(MalformedMessageError) as exc_info:
        parse_message(data)
    assert exc_info.value.type == MalformedMessageError.NEGATIVE_SIZE


# ---------------------------------------------------------------------------
# Chunking / split points must not change classification
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("chunk_size", [1, 2, 3, 5, 7, 13, 16, 64, 128])
def test_classification_is_chunk_invariant_unframed(chunk_size):
    retired = encode_message(f"{RETIRED_SERVICE}:create", 1, complex_body())
    healthy = encode_message("pricing:quote", 2, complex_body())
    truncated = encode_message("pricing:quote", 3)[:-2]
    stream = retired + healthy + truncated

    baseline = classify_stream(stream, ACTIVE_SERVICES)
    fragmented = classify_stream(stream, ACTIVE_SERVICES, chunk_size=chunk_size)

    assert fragmented.summary() == baseline.summary()
    signature = lambda report: [  # noqa: E731
        (
            r.status.value,
            r.service,
            r.method,
            r.seqid,
            r.start,
            r.end,
            r.location.offset if r.location else None,
            r.location.what if r.location else None,
        )
        for r in report.records
    ]
    assert signature(fragmented) == signature(baseline)


@pytest.mark.parametrize("chunk_size", [1, 2, 3, 8, 64])
def test_classification_is_chunk_invariant_framed(chunk_size):
    first = frame(encode_message("pricing:quote", 1, complex_body()))
    second = frame(encode_message(f"{RETIRED_SERVICE}:create", 2))
    stream = first + second

    baseline = classify_stream(stream, ACTIVE_SERVICES, framed=True)
    fragmented = classify_stream(stream, ACTIVE_SERVICES, framed=True, chunk_size=chunk_size)
    assert fragmented.summary() == baseline.summary()
    assert [(r.status, r.seqid, r.start, r.end) for r in fragmented.records] == [
        (r.status, r.seqid, r.start, r.end) for r in baseline.records
    ]


def test_explicit_two_split_points_same_batch_same_result():
    retired, _, live_truncated = build_headline_batch()
    stream = retired + live_truncated
    # Two different physical fragmentation points, modeled by byte-granular
    # and small fixed reads plus a per-blob batch path.
    at_split_a = classify_stream(stream, ACTIVE_SERVICES, chunk_size=1)
    at_split_b = classify_stream(stream, ACTIVE_SERVICES, chunk_size=11)
    per_blob = replay_batch([retired, live_truncated], ACTIVE_SERVICES)

    assert (
        at_split_a.summary()
        == at_split_b.summary()
        == {"healthy": 0, "retired": 1, "truncated": 1, "malformed": 0}
    )
    assert per_blob.summary() == at_split_a.summary()
    assert [r.seqid for r in per_blob.records] == [101, 202]
    assert per_blob.truncated[0].service == LIVE_SERVICE


def test_classify_chunks_at_two_explicit_split_points_matches_contiguous():
    retired, _, live_truncated = build_headline_batch()
    stream = retired + live_truncated

    def split_at(data, cuts):
        pieces, last = [], 0
        for cut in sorted(cuts):
            pieces.append(data[last:cut])
            last = cut
        pieces.append(data[last:])
        return [piece for piece in pieces if piece]

    # Two genuinely different segmentations of the same recording: one cut
    # inside the retired header/body, the other at the message boundary and
    # inside the truncated tail.
    partition_a = split_at(stream, [17, len(retired)])
    partition_b = split_at(stream, [5, len(retired) + 3])

    contiguous = classify_stream(stream, ACTIVE_SERVICES)
    chunked_a = classify_chunks(partition_a, ACTIVE_SERVICES)
    chunked_b = classify_chunks(partition_b, ACTIVE_SERVICES)

    signature = lambda report: [  # noqa: E731
        (
            r.status.value,
            r.service,
            r.method,
            r.seqid,
            r.start,
            r.end,
            r.location.offset if r.location else None,
        )
        for r in report.records
    ]
    assert signature(chunked_a) == signature(contiguous)
    assert signature(chunked_b) == signature(contiguous)
    assert chunked_a.summary() == chunked_b.summary() == contiguous.summary()
    assert chunked_a.truncated[0].location.offset == len(stream)


# ---------------------------------------------------------------------------
# Framed transport behavior
# ---------------------------------------------------------------------------


def test_framed_stream_parses_each_frame_with_absolute_offsets():
    first_payload = encode_message("pricing:quote", 1)
    second_payload = encode_message("pricing:quote", 2)
    stream = frame(first_payload) + frame(second_payload)
    report = classify_stream(stream, ACTIVE_SERVICES, framed=True)
    assert report.summary()["healthy"] == 2
    assert [r.seqid for r in report.records] == [1, 2]
    # Record spans cover the Thrift message itself, i.e. after each frame's
    # four-byte length prefix; the second frame prefix sits between the two.
    assert report.records[0].start == 4
    assert report.records[1].start == 4 + len(first_payload) + 4
    assert report.records[1].end == len(stream)


def test_framed_middle_bad_frame_resyncs_to_later_frames():
    good = frame(encode_message("pricing:quote", 1))
    broken_buffer = TMemoryBuffer()
    TBinaryProtocol(broken_buffer).write_message_begin("pricing:broken", TMessageType.CALL, 2)
    broken_buffer.write(bytes([99]))
    broken = frame(broken_buffer.getvalue())
    tail = frame(encode_message("pricing:quote", 3))

    report = classify_stream(good + broken + tail, ACTIVE_SERVICES, framed=True)
    assert report.summary() == {"healthy": 2, "retired": 0, "truncated": 0, "malformed": 1}
    assert [r.status for r in report.records] == [
        ReplayStatus.HEALTHY,
        ReplayStatus.MALFORMED,
        ReplayStatus.HEALTHY,
    ]
    assert report.records[2].seqid == 3


def test_framed_short_final_frame_is_truncated_with_frame_location():
    good = frame(encode_message("pricing:quote", 1))
    full = encode_message("pricing:quote", 2)
    short_final = struct.pack("!i", len(full)) + full[:-3]
    report = classify_stream(good + short_final, ACTIVE_SERVICES, framed=True)
    assert report.summary()["truncated"] == 1
    error = report.truncated[0].error
    assert error.message_index == 1
    assert error.frame_start is not None
    assert error.message_start is not None
    assert error.offset == len(good) + 4 + len(full) - 3


def test_framed_negative_length_is_malformed():
    report = classify_stream(struct.pack("!i", -7) + b"x" * 10, ACTIVE_SERVICES, framed=True)
    assert report.summary()["malformed"] == 1
    assert report.malformed[0].error.type == MalformedMessageError.NEGATIVE_SIZE


# ---------------------------------------------------------------------------
# Stream generator and per-blob batch isolation
# ---------------------------------------------------------------------------


def test_parse_stream_yields_complete_then_raises():
    stream = encode_message("pricing:quote", 1) + encode_message("pricing:quote", 2)[:-2]
    messages = []
    with pytest.raises(TruncatedMessageError):
        for message in parse_stream(stream):
            messages.append(message)
    assert [m.seqid for m in messages] == [1]

    report = classify_stream(stream, ACTIVE_SERVICES)
    assert report.summary()["healthy"] == 1
    assert report.summary()["truncated"] == 1


def test_replay_batch_isolates_blob_failures():
    blobs = [
        encode_message(f"{RETIRED_SERVICE}:a", 1),
        encode_message("pricing:b", 2, complex_body())[:-5],
        encode_message("pricing:c", 3),
    ]
    report = replay_batch(blobs, ACTIVE_SERVICES)
    assert [r.status for r in report.records] == [
        ReplayStatus.RETIRED,
        ReplayStatus.TRUNCATED,
        ReplayStatus.HEALTHY,
    ]
    assert report.truncated[0].index == 1
    assert report.truncated[0].service == "pricing"
    assert len(report.retired_history) == 1


# ---------------------------------------------------------------------------
# Agreement with the real thriftpy2 parsing entry
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("cut", [0, 1, 3, 10, 30])
def test_wire_engine_matches_real_protocol_engine(cut):
    retired = encode_message(f"{RETIRED_SERVICE}:create", 101, complex_body())
    live = encode_message("pricing:quote", 202, complex_body())
    stream = retired + (live if cut == 0 else live[:-cut])

    wire = classify_stream(stream, ACTIVE_SERVICES)
    real = classify_stream(stream, ACTIVE_SERVICES, engine="protocol")

    assert real.summary() == wire.summary()
    for wire_row, real_row in zip(wire.records, real.records):
        assert real_row.status is wire_row.status
        assert real_row.service == wire_row.service
        assert real_row.method == wire_row.method
        assert real_row.seqid == wire_row.seqid
    if cut:
        assert real.truncated[0].location.offset == wire.truncated[0].location.offset == len(stream)


def test_parse_message_with_real_protocol_matches_scanner():
    data = encode_message("pricing:quote", 77, complex_body())
    scanner = parse_message(data)
    real = parse_message_with_protocol(data)
    assert (
        real.name,
        real.service,
        real.method,
        real.seqid,
        real.message_type,
        real.start,
        real.end,
    ) == (
        scanner.name,
        scanner.service,
        scanner.method,
        scanner.seqid,
        scanner.message_type,
        scanner.start,
        scanner.end,
    )


def test_protocol_engine_reports_truncation_for_cut_header():
    full = encode_message("pricing:quote", 5)
    with pytest.raises(TruncatedMessageError):
        parse_message_with_protocol(full[:-2])


# ---------------------------------------------------------------------------
# Serialisation and CLI
# ---------------------------------------------------------------------------


def test_report_serialises_to_jsonable_dict():
    retired, _, live_truncated = build_headline_batch()
    report = classify_stream(retired + live_truncated, ACTIVE_SERVICES)
    payload = report.to_dict()
    encoded = json.dumps(payload, ensure_ascii=False)
    restored = json.loads(encoded)
    assert restored["counts"] == report.summary()
    assert restored["active_services"] == sorted(ACTIVE_SERVICES)
    error_row = restored["records"][1]
    assert error_row["status"] == "truncated"
    assert error_row["service"] == LIVE_SERVICE
    assert error_row["seqid"] == 202
    assert error_row["error"]["offset"] == len(retired + live_truncated)
    assert "truncated" in report.render_text()


def test_cli_json_and_text_and_exit_code(tmp_path, capsys):
    retired, _, live_truncated = build_headline_batch()
    capture = tmp_path / "batch.bin"
    capture.write_bytes(retired + live_truncated)

    exit_code = replay_cli_main(
        [
            str(capture),
            "--active",
            f"{LIVE_SERVICE},pricing",
        ]
    )
    # The retired name is intentionally NOT active; the truncated live record
    # still yields exit code 2 because the batch contains a failure row.
    assert exit_code == 2
    output = json.loads(capsys.readouterr().out)
    assert output["counts"]["retired"] == 1
    assert output["counts"]["truncated"] == 1

    text_code = replay_cli_main([str(capture), "--active", f"{LIVE_SERVICE},pricing", "--text"])
    assert text_code == 2
    captured = capsys.readouterr().out
    assert "Thrift replay report" in captured
    assert RETIRED_SERVICE in captured


# ---------------------------------------------------------------------------
# Adversarial inputs must fail gracefully, never crash the batch
# ---------------------------------------------------------------------------


def test_deeply_nested_body_is_reported_not_raised():
    depth = DEFAULT_MAX_DEPTH + 5
    body = b"".join(
        bytes([TType.STRUCT]) + struct.pack("!h", field_id) for field_id in range(depth)
    )
    body += bytes([TType.STOP]) * (depth + 1)
    data = encode_message("pricing:nested", 1, body)
    report = classify_stream(data, ACTIVE_SERVICES)
    assert len(report.records) == 1
    assert report.records[0].status in (ReplayStatus.MALFORMED, ReplayStatus.TRUNCATED)


@pytest.mark.parametrize("seed", [1, 2, 3, 4, 5])
def test_random_byte_streams_never_escape(seed):
    rng = random.Random(seed)
    for length in range(1, 240, 7):
        blob = bytes(rng.randrange(256) for _ in range(length))
        report = classify_stream(blob, ACTIVE_SERVICES)
        assert len(report.records) >= 1
        for record in report.records:
            assert record.status in set(ReplayStatus)
            if record.error is not None:
                assert record.location is not None


def test_empty_capture_is_an_empty_report():
    report = classify_stream(b"", ACTIVE_SERVICES)
    assert report.records == []
    assert report.summary() == {"healthy": 0, "retired": 0, "truncated": 0, "malformed": 0}


def test_fixtures_encoded_with_default_protocol_stack():
    # The package-level defaults use the Cython accelerated binary protocol
    # and memory transport on CPython; the scanner must read their wire bytes
    # exactly like the pure-Python encoder used above.
    import thriftpy2.protocol as protocol_package
    import thriftpy2.transport as transport_package

    buffer = transport_package.TMemoryBuffer()
    protocol = protocol_package.TBinaryProtocol(buffer)
    protocol.write_message_begin("pricing:quote", TMessageType.CALL, 31337)
    buffer.write(complex_body())
    healthy = buffer.getvalue()

    retired_buffer = transport_package.TMemoryBuffer()
    retired_proto = protocol_package.TBinaryProtocol(retired_buffer)
    retired_proto.write_message_begin(f"{RETIRED_SERVICE}:create", TMessageType.CALL, 4242)
    retired_buffer.write(b"\x00")
    retired = retired_buffer.getvalue()

    report = classify_stream(retired + healthy, ACTIVE_SERVICES)
    assert report.summary() == {"healthy": 1, "retired": 1, "truncated": 0, "malformed": 0}
    healthy_row = report.healthy[0]
    assert (healthy_row.service, healthy_row.method, healthy_row.seqid) == (
        "pricing",
        "quote",
        31337,
    )
    assert healthy_row.size == len(healthy)
    assert report.retired[0].seqid == 4242
