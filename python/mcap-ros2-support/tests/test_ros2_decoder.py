import struct
from io import BytesIO

import pytest
from mcap_ros2.decoder import DecoderFactory
from mcap_ros2.writer import Writer

from mcap.reader import make_reader
from mcap.records import Schema
from mcap.writer import CompressionType
from mcap.writer import Writer as McapWriter

from .generate import generate_sample_data


def test_ros2_decoder():
    with generate_sample_data() as m:
        reader = make_reader(m, decoder_factories=[DecoderFactory()])
        count = 0
        for index, (_, _, _, ros_msg) in enumerate(
            reader.iter_decoded_messages("/chatter")
        ):
            assert ros_msg.data == f"string message {index}"
            assert ros_msg._type == "std_msgs/String"
            assert ros_msg._full_text == "# std_msgs/String\nstring data"
            count += 1
        assert count == 10

        count = 0
        for _, _, _, ros_msg in reader.iter_decoded_messages("/empty"):
            assert ros_msg._type == "std_msgs/Empty"
            assert ros_msg._full_text == "# std_msgs/Empty"
            count += 1
        assert count == 10


def test_ros2_decoder_msg_eq():
    with generate_sample_data() as m:
        reader = make_reader(m, decoder_factories=[DecoderFactory()])

        decoded_messages = reader.iter_decoded_messages("/chatter")
        _, _, _, msg0 = next(decoded_messages)
        _, _, _, msg1 = next(decoded_messages)
        assert msg0.data == "string message 0"
        assert msg1.data == "string message 1"
        assert msg0 == msg0 and msg1 == msg1
        assert msg0 != msg1 and msg1 != msg0


def test_ros2_decoder_rejects_sequence_longer_than_payload():
    schema = Schema(
        id=1,
        name="test_msgs/msg/Items",
        encoding="ros2msg",
        data=b"Item[] items\n" + b"=" * 80 + b"\nMSG: test_msgs/Item\nuint8[2] b",
    )
    decoder = DecoderFactory().decoder_for("cdr", schema)
    # Claims 2**32 - 1 items with no item data; this used to loop instead of raising
    with pytest.raises(struct.error):
        decoder(b"\x00\x01\x00\x00\xff\xff\xff\xff")


def test_ros2_decoder_char_is_unsigned():
    # std_msgs/msg/Char with data=200, as ROS 2 serializes it
    schema = Schema(
        id=1, name="std_msgs/msg/Char", encoding="ros2msg", data=b"char data"
    )
    decoder = DecoderFactory().decoder_for("cdr", schema)
    assert decoder(b"\x00\x01\x00\x00\xc8").data == 200


def test_ros2_decoder_recursive_type():
    schema = Schema(
        id=1,
        name="test_msgs/msg/Node",
        encoding="ros2msg",
        data=b"Node[] children\nint32 value",
    )
    decoder = DecoderFactory().decoder_for("cdr", schema)
    # value=1 with one child (value=2, no children)
    msg = decoder(bytes.fromhex("00010000" "01000000" "00000000" "02000000" "01000000"))
    assert msg.value == 1
    assert [child.value for child in msg.children] == [2]
    assert msg.children[0].children == []


@pytest.mark.parametrize("second_name", ["test_msgs/Reading", "test_msgs/OtherReading"])
@pytest.mark.parametrize(
    "second_definition",
    ["float64 measured\nfloat64 reference", "float64 reference\nfloat64 measured"],
)
def test_shared_decoder_factory_across_files(second_name, second_definition):
    original = ("test_msgs/Reading", "float64 measured\nfloat64 reference")
    factory = DecoderFactory()

    for name, definition in (original, (second_name, second_definition), original):
        stream = BytesIO()
        with Writer(stream, compression=CompressionType.NONE) as writer:
            schema = writer.register_msgdef(name, definition)
            writer.write_message(
                "/reading", schema, {"measured": 48.0, "reference": 17.0}
            )

        stream.seek(0)
        reader = make_reader(stream, decoder_factories=[factory])
        (message,) = reader.iter_decoded_messages()
        assert message.schema.id == 1
        assert message.decoded_message._type == name
        assert message.decoded_message.measured == 48.0
        assert message.decoded_message.reference == 17.0


def _ros2_reading_mcap():
    stream = BytesIO()
    with Writer(stream, compression=CompressionType.NONE) as writer:
        schema = writer.register_msgdef(
            "test_msgs/Reading", "float64 measured\nfloat64 reference"
        )
        writer.write_message("/reading", schema, {"measured": 48.0, "reference": 17.0})
    return stream.getvalue()


def _ros2_broken_mcap():
    stream = BytesIO()
    writer = McapWriter(stream, compression=CompressionType.NONE)
    writer.start()
    # A field line without a name: the dynamic schema parser rejects it.
    schema_id = writer.register_schema(
        name="test_msgs/Reading", encoding="ros2msg", data=b"float64\n"
    )
    channel_id = writer.register_channel("/reading", "cdr", schema_id)
    writer.add_message(
        channel_id=channel_id, log_time=0, publish_time=0, data=b"\0" * 8
    )
    writer.finish()
    return stream.getvalue()


def test_broken_ros2_schema_first_does_not_poison_shared_factory():
    good_mcap = _ros2_reading_mcap()
    broken_mcap = _ros2_broken_mcap()
    factory = DecoderFactory()

    with pytest.raises(Exception):
        list(
            make_reader(
                BytesIO(broken_mcap), decoder_factories=[factory]
            ).iter_decoded_messages()
        )

    reader = make_reader(BytesIO(good_mcap), decoder_factories=[factory])
    (message,) = reader.iter_decoded_messages()
    assert message.schema.id == 1
    assert message.decoded_message._type == "test_msgs/Reading"
    assert message.decoded_message.measured == 48.0
    assert message.decoded_message.reference == 17.0

    broken_schema = Schema(
        id=1, name="test_msgs/Reading", encoding="ros2msg", data=b"float64\n"
    )
    for _ in range(100):
        with pytest.raises(Exception):
            factory.decoder_for("cdr", broken_schema)
    assert len(factory._decoders) == 1

    reader = make_reader(BytesIO(good_mcap), decoder_factories=[factory])
    (message,) = reader.iter_decoded_messages()
    assert message.decoded_message.measured == 48.0
