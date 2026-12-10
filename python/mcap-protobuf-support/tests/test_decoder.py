import struct
from concurrent.futures import ThreadPoolExecutor
from io import BytesIO

import pytest
from google.protobuf.descriptor_pb2 import FieldDescriptorProto, FileDescriptorSet
from mcap_protobuf.decoder import DecoderFactory

from mcap.reader import make_reader
from mcap.records import Schema
from mcap.writer import CompressionType, Writer

from .generate import (
    generate_sample_data,
    generate_sample_data_with_disordered_proto_fds,
)


def test_protobuf_decoder():
    output = BytesIO()
    generate_sample_data(output)

    decoder = DecoderFactory()
    reader = make_reader(output)
    count = 0
    for schema, channel, message in reader.iter_messages():
        proto_msg = decoder.decoder_for("protobuf", schema)(message.data)
        count += 1
        if channel.topic == "/complex_message":
            assert proto_msg.intermediate1.simple.data.startswith("Field A")
            assert proto_msg.intermediate2.simple.data.startswith("Field B")
        elif channel.topic == "/nested_type_message":
            assert proto_msg.nested_type_message_1.doubly_nested_type_message.data.startswith(
                "Field C"
            )
            assert proto_msg.nested_type_message_2.data.startswith("Field D")
        elif channel.topic == "/simple_message":
            assert proto_msg.data.startswith("Hello MCAP protobuf world")
        else:
            raise AssertionError(f"unrecognized topic {channel.topic}")

    assert count == 30


def test_with_disordered_file_descriptors():
    output = BytesIO()
    generate_sample_data_with_disordered_proto_fds(output)
    decoder = DecoderFactory()
    reader = make_reader(output, decoder_factories=[decoder])
    for schema, channel, msg, decoded_msg in reader.iter_decoded_messages():
        assert schema is not None and schema.name == "test_proto.ComplexMessage"
        assert channel.topic == "/complex_msgs"
        assert msg.log_time == 0
        assert decoded_msg.intermediate1.simple.data == "a"
        assert decoded_msg.intermediate2.simple.data == "b"


def test_decode_twice():
    output = BytesIO()
    generate_sample_data(output)
    # ensure that two decoders can exist and decode the same set of schemas
    # without failing with "A file with this name is already in the pool.".
    decoder_1 = DecoderFactory()
    decoder_2 = DecoderFactory()
    reader = make_reader(output)
    for schema, _, message in reader.iter_messages():
        decoder_1.decoder_for("protobuf", schema)(message.data)
        decoder_2.decoder_for("protobuf", schema)(message.data)


@pytest.mark.parametrize("second_name", ["test_msgs.Reading", "test_msgs.OtherReading"])
@pytest.mark.parametrize(
    "second_fields", [("measured", "reference"), ("reference", "measured")]
)
def test_shared_decoder_factory_across_files(second_name, second_fields):
    original = ("test_msgs.Reading", ("measured", "reference"))
    values = {"measured": 48.0, "reference": 17.0}
    factory = DecoderFactory()

    for name, fields in (original, (second_name, second_fields), original):
        descriptor_set = FileDescriptorSet()
        file_descriptor = descriptor_set.file.add(
            name="reading.proto", package="test_msgs", syntax="proto3"
        )
        # Keep both types in each schema so changing only the selected name leaves
        # the descriptor bytes unchanged.
        for type_name in ("Reading", "OtherReading"):
            message_descriptor = file_descriptor.message_type.add(name=type_name)
            for number, field in enumerate(fields, 1):
                message_descriptor.field.add(
                    name=field,
                    number=number,
                    type=FieldDescriptorProto.TYPE_DOUBLE,
                    label=FieldDescriptorProto.LABEL_OPTIONAL,
                )

        stream = BytesIO()
        writer = Writer(stream, compression=CompressionType.NONE)
        writer.start()
        schema_id = writer.register_schema(
            name=name,
            encoding="protobuf",
            data=descriptor_set.SerializeToString(),
        )
        channel_id = writer.register_channel("/reading", "protobuf", schema_id)
        # Protobuf fields 1 and 2 use the fixed64 wire type (tags 9 and 17).
        writer.add_message(
            channel_id=channel_id,
            log_time=0,
            publish_time=0,
            data=struct.pack("<BdBd", 9, values[fields[0]], 17, values[fields[1]]),
        )
        writer.finish()

        stream.seek(0)
        reader = make_reader(stream, decoder_factories=[factory])
        (message,) = reader.iter_decoded_messages()
        assert message.schema.id == 1
        assert message.decoded_message.DESCRIPTOR.full_name == name
        assert message.decoded_message.measured == 48.0
        assert message.decoded_message.reference == 17.0


def _reading_descriptor(fields=("value", "label"), *, name="Reading", package="device"):
    descriptor_set = FileDescriptorSet()
    file_descriptor = descriptor_set.file.add(
        name="device.proto", package=package, syntax="proto3"
    )
    message_descriptor = file_descriptor.message_type.add(name=name)
    for number, field in enumerate(fields, 1):
        if field == "label":
            message_descriptor.field.add(
                name=field,
                number=number,
                type=FieldDescriptorProto.TYPE_STRING,
                label=FieldDescriptorProto.LABEL_OPTIONAL,
            )
        else:
            message_descriptor.field.add(
                name=field,
                number=number,
                type=FieldDescriptorProto.TYPE_DOUBLE,
                label=FieldDescriptorProto.LABEL_OPTIONAL,
            )
    return descriptor_set.SerializeToString()


def _encode_reading(value, label):
    label_bytes = label.encode()
    return (
        struct.pack("<Bd", 9, value)
        + struct.pack("<BB", 18, len(label_bytes))
        + label_bytes
    )


def _write_schema_file(schema_name, schema_data, payloads, *, topic="/device/reading"):
    stream = BytesIO()
    writer = Writer(stream, compression=CompressionType.NONE)
    writer.start()
    schema_id = writer.register_schema(
        name=schema_name, encoding="protobuf", data=schema_data
    )
    channel_id = writer.register_channel(topic, "protobuf", schema_id)
    for index, payload in enumerate(payloads):
        writer.add_message(
            channel_id=channel_id,
            log_time=index,
            publish_time=index,
            data=payload,
        )
    writer.finish()
    return stream.getvalue()


GOOD_SCHEMA_NAME = "device.Reading"
GOOD_SCHEMA_DATA = _reading_descriptor()
GOOD_MCAP = _write_schema_file(
    GOOD_SCHEMA_NAME,
    GOOD_SCHEMA_DATA,
    [_encode_reading(1.5, "alpha"), _encode_reading(2.5, "beta")],
)
GOOD_EXPECTED = (
    ("device.Reading", 1.5, "alpha"),
    ("device.Reading", 2.5, "beta"),
)

BROKEN_SCHEMA_DATA = {
    "truncated": GOOD_SCHEMA_DATA[: len(GOOD_SCHEMA_DATA) // 3],
    "truncated_tail": GOOD_SCHEMA_DATA[:-1],
    "garbage": b"\x0a\x05not-a-descriptor-set" + b"\xff" * 32,
    "missing_type": _reading_descriptor(fields=("other",), name="SomethingElse"),
}
BROKEN_SCHEMA_KINDS = tuple(BROKEN_SCHEMA_DATA) + ("missing_dependency",)


def _broken_mcap(kind):
    if kind == "missing_dependency":
        descriptor_set = FileDescriptorSet()
        file_descriptor = descriptor_set.file.add(
            name="device.proto", package="device", syntax="proto3"
        )
        file_descriptor.dependency.append("common/types.proto")
        message_descriptor = file_descriptor.message_type.add(name="Reading")
        message_descriptor.field.add(
            name="value",
            number=1,
            type=FieldDescriptorProto.TYPE_DOUBLE,
            label=FieldDescriptorProto.LABEL_OPTIONAL,
        )
        data = descriptor_set.SerializeToString()
    else:
        data = BROKEN_SCHEMA_DATA[kind]
    return _write_schema_file(GOOD_SCHEMA_NAME, data, [_encode_reading(9.9, "broken")])


def _read_summary(mcap_bytes, factory):
    reader = make_reader(BytesIO(mcap_bytes), decoder_factories=[factory])
    rows = []
    for decoded in reader.iter_decoded_messages():
        message = decoded.decoded_message
        rows.append(
            (
                message.DESCRIPTOR.full_name,
                getattr(message, "value", None),
                getattr(message, "label", None),
            )
        )
    return tuple(rows)


@pytest.mark.parametrize("broken_kind", BROKEN_SCHEMA_KINDS)
def test_broken_schema_first_does_not_poison_shared_factory(broken_kind):
    broken_mcap = _broken_mcap(broken_kind)
    factory = DecoderFactory()

    # The incomplete archive cannot export its messages on its own.
    with pytest.raises(Exception):
        _read_summary(broken_mcap, factory)

    # The healthy archive shares the same local schema id (1) but a different,
    # complete definition and must decode exactly as it does in isolation.
    assert _read_summary(GOOD_MCAP, factory) == GOOD_EXPECTED
    assert _read_summary(GOOD_MCAP, DecoderFactory()) == GOOD_EXPECTED

    # Opening the healthy archive first, then the broken one, then healthy again
    # keeps every summary scoped to the schema definition that produced it.
    assert _read_summary(GOOD_MCAP, factory) == GOOD_EXPECTED
    with pytest.raises(Exception):
        _read_summary(broken_mcap, factory)
    assert _read_summary(GOOD_MCAP, factory) == GOOD_EXPECTED


@pytest.mark.parametrize("broken_kind", BROKEN_SCHEMA_KINDS)
def test_shared_factory_parallel_broken_and_healthy(broken_kind):
    broken_mcap = _broken_mcap(broken_kind)
    factory = DecoderFactory()

    def worker(_index):
        with pytest.raises(Exception):
            _read_summary(broken_mcap, factory)
        return _read_summary(GOOD_MCAP, factory)

    with ThreadPoolExecutor(max_workers=8) as pool:
        summaries = list(pool.map(worker, range(24)))

    assert all(summary == GOOD_EXPECTED for summary in summaries)


def test_repeated_broken_schema_never_caches_half_result():
    factory = DecoderFactory()
    broken_schema = Schema(
        id=1,
        name=GOOD_SCHEMA_NAME,
        encoding="protobuf",
        data=BROKEN_SCHEMA_DATA["truncated"],
    )

    for _ in range(100):
        with pytest.raises(Exception):
            factory.decoder_for("protobuf", broken_schema)

    # Failed resolutions leave no cached entry or half-built type behind.
    assert len(factory._types) == 0

    # The same factory still serves the complete definition under the same local id.
    assert _read_summary(GOOD_MCAP, factory) == GOOD_EXPECTED
    cached = factory._types.get(
        Schema(
            id=1,
            name=GOOD_SCHEMA_NAME,
            encoding="protobuf",
            data=GOOD_SCHEMA_DATA,
        )
    )
    assert cached is not None
