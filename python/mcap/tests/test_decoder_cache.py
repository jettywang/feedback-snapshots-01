import struct
import threading
from concurrent.futures import ThreadPoolExecutor
from io import BytesIO
from typing import Optional

import pytest

from mcap.decoder import DecoderFactory, SchemaDecoderCache
from mcap.reader import make_reader
from mcap.records import Schema
from mcap.writer import CompressionType, Writer


def _schema(schema_id=1, name="device.Reading", data=b"definition-v1"):
    return Schema(id=schema_id, data=data, encoding="protobuf", name=name)


def test_decoder_factory_default_does_not_decode():
    assert DecoderFactory().decoder_for("protobuf", _schema()) is None
    assert DecoderFactory().decoder_for("protobuf", None) is None


def test_cache_reuses_artifact_only_for_matching_identity():
    cache = SchemaDecoderCache()
    schema = _schema()
    builds = 0

    def build():
        nonlocal builds
        builds += 1
        return object()

    first = cache.resolve(schema, build)
    second = cache.resolve(schema, build)

    assert first is second
    assert builds == 1
    assert cache.get(schema) is first
    assert len(cache) == 1


def test_cache_replaces_entry_when_definition_changes_under_same_local_id():
    cache = SchemaDecoderCache()
    first_schema = _schema(name="device.Reading", data=b"fields: value")
    second_schema = _schema(name="device.OtherReading", data=b"fields: other")

    first_value = cache.resolve(first_schema, lambda: "first")
    second_value = cache.resolve(second_schema, lambda: "second")

    assert first_value == "first"
    assert second_value == "second"
    assert cache.get(first_schema) is None
    assert cache.get(second_schema) == "second"
    # One slot per local id; the changed definition replaces the old entry.
    assert len(cache) == 1

    # Returning to the original definition is a miss and rebuilds rather than
    # serving the other archive's definition under the shared local id.
    rebuilt = cache.resolve(first_schema, lambda: "first-again")
    assert rebuilt == "first-again"
    assert cache.get(first_schema) == "first-again"
    assert len(cache) == 1


def test_failed_build_is_not_cached_and_can_be_retried():
    cache = SchemaDecoderCache()
    schema = _schema(data=b"truncated-definition")
    attempts = 0

    def build():
        nonlocal attempts
        attempts += 1
        raise ValueError("incomplete schema")

    for _ in range(3):
        with pytest.raises(ValueError, match="incomplete schema"):
            cache.resolve(schema, build)

    assert attempts == 3
    assert len(cache) == 0
    assert cache.get(schema) is None

    assert cache.resolve(schema, lambda: "complete") == "complete"
    assert len(cache) == 1


def test_cache_keeps_one_entry_per_local_id():
    cache = SchemaDecoderCache()
    for schema_id in range(5):
        cache.resolve(
            _schema(schema_id=schema_id, data=f"d{schema_id}".encode()),
            lambda: schema_id,
        )
    assert len(cache) == 5

    for schema_id in range(5):
        cache.resolve(
            _schema(schema_id=schema_id, data=f"d{schema_id}-changed".encode()),
            lambda: f"new-{schema_id}",
        )
    assert len(cache) == 5


def test_concurrent_identical_resolution_builds_once():
    cache = SchemaDecoderCache()
    schema = _schema()
    builds = 0
    build_lock = threading.Lock()
    sentinel = object()

    def build():
        nonlocal builds
        with build_lock:
            builds += 1
        return sentinel

    with ThreadPoolExecutor(max_workers=16) as pool:
        results = list(pool.map(lambda _: cache.resolve(schema, build), range(64)))

    assert builds == 1
    assert all(result is sentinel for result in results)


def test_concurrent_different_definitions_same_local_id_stay_scoped():
    cache = SchemaDecoderCache()
    good = _schema(name="device.Reading", data=b"complete")
    bad = _schema(name="device.Reading", data=b"incomplete")
    good_value = "good-decoder"

    def build_good():
        return good_value

    def build_bad():
        raise ValueError("schema not preserved")

    def good_worker():
        return cache.resolve(good, build_good)

    def bad_worker():
        try:
            cache.resolve(bad, build_bad)
        except ValueError:
            return "bad-error"
        raise AssertionError("bad schema must fail")

    with ThreadPoolExecutor(max_workers=8) as pool:
        good_results = list(pool.map(lambda _: good_worker(), range(32)))
        bad_results = list(pool.map(lambda _: bad_worker(), range(32)))

    assert all(result == good_value for result in good_results)
    assert all(result == "bad-error" for result in bad_results)
    # The failed definition never publishes; the complete definition is the slot.
    assert cache.get(bad) is None
    assert cache.get(good) == good_value


class _DynamicProfileFactory(DecoderFactory):
    """Dependency-free double of a dynamic-schema factory backed by the cache."""

    MESSAGE_ENCODING = "x-dynamic-profile"

    def __init__(self):
        self._decoders = SchemaDecoderCache()

    def decoder_for(self, message_encoding: str, schema: Optional[Schema]):
        if message_encoding != self.MESSAGE_ENCODING or schema is None:
            return None

        def build():
            if schema.data == b"broken-definition":
                raise ValueError("dynamic schema is incomplete")
            if schema.data != b"complete-definition":
                raise ValueError("unknown dynamic definition")

            def decode(data: bytes) -> float:
                (value,) = struct.unpack("<d", data)
                return value

            return decode

        return self._decoders.resolve(schema, build)


def _profile_mcap(schema_data: bytes, payload: bytes) -> bytes:
    stream = BytesIO()
    writer = Writer(stream, compression=CompressionType.NONE)
    writer.start()
    schema_id = writer.register_schema(
        name="device.Profile", encoding="x-dynamic", data=schema_data
    )
    channel_id = writer.register_channel(
        "/device/profile", "x-dynamic-profile", schema_id
    )
    writer.add_message(channel_id=channel_id, log_time=1, publish_time=1, data=payload)
    writer.finish()
    return stream.getvalue()


def test_reader_two_archives_same_local_id_bad_first_isolation():
    good_mcap = _profile_mcap(b"complete-definition", struct.pack("<d", 42.0))
    bad_mcap = _profile_mcap(b"broken-definition", struct.pack("<d", 1.0))
    factory = _DynamicProfileFactory()

    # The broken archive opens first and fails while resolving its schema.
    with pytest.raises(ValueError, match="incomplete"):
        list(
            make_reader(
                BytesIO(bad_mcap), decoder_factories=[factory]
            ).iter_decoded_messages()
        )

    # The healthy archive shares local schema id 1 but a complete definition and
    # decodes exactly as it would in a standalone import.
    rows = list(
        make_reader(
            BytesIO(good_mcap), decoder_factories=[factory]
        ).iter_decoded_messages()
    )
    assert len(rows) == 1
    assert rows[0].schema.id == 1
    assert rows[0].decoded_message == 42.0

    # One hundred repeats of the broken definition never cache a half result;
    # the single slot still holds the healthy decoder.
    for _ in range(100):
        with pytest.raises(ValueError, match="incomplete"):
            list(
                make_reader(
                    BytesIO(bad_mcap), decoder_factories=[factory]
                ).iter_decoded_messages()
            )
    assert len(factory._decoders) == 1

    # Parallel imports through the shared factory match a sequential reopen.
    def read_good(_index):
        return [
            row.decoded_message
            for row in make_reader(
                BytesIO(good_mcap), decoder_factories=[factory]
            ).iter_decoded_messages()
        ]

    with ThreadPoolExecutor(max_workers=8) as pool:
        parallel_summaries = list(pool.map(read_good, range(24)))
    assert all(summary == [42.0] for summary in parallel_summaries)
    assert read_good(0) == [42.0]
