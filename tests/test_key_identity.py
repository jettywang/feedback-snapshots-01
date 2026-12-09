"""Tests for wire-aware map key identity.

The decoder must distinguish three situations that look alike on the wire and
in a collapsed Python ``dict``:

1. a genuine repeated CBOR wire key (strict mode rejects it);
2. a legal wire map whose keys are distinct CBOR data items but compare equal
   in Python (e.g. ``1`` vs ``1.0`` vs ``true`` vs ``simple(5)``) -- strict
   mode raises a dedicated, stable collision error, while ``key_mode="wire"``
   preserves every pair;
3. heterogeneous keys that Python already keeps apart (``1`` vs ``"1"`` vs
   ``b"1"``) -- ordinary dict decoding retains all of them.

Loose/default decoding keeps the historical last-value-wins behaviour.
"""

from __future__ import annotations

from collections.abc import Mapping
from io import BytesIO

import pytest

from cbor2 import (
    CBORDecodeError,
    CBORDecoder,
    CBORDuplicateKeyError,
    CBORKeyCollisionError,
    CBORMap,
    CBORMapKeyError,
    CBORSimpleValue,
    dumps,
    load,
    loads,
)


def head(major: int, length: int) -> bytes:
    if length < 24:
        return bytes([(major << 5) | length])
    if length < 256:
        return bytes([(major << 5) | 24, length])
    if length < 65536:
        return bytes([(major << 5) | 25, length >> 8, length & 0xFF])
    return bytes(
        [
            (major << 5) | 26,
            (length >> 24) & 0xFF,
            (length >> 16) & 0xFF,
            (length >> 8) & 0xFF,
            length & 0xFF,
        ]
    )


def uint(value: int) -> bytes:
    return head(0, value)


def text(value: str) -> bytes:
    raw = value.encode("utf-8")
    return head(3, len(raw)) + raw


def byte_string(value: bytes) -> bytes:
    return head(2, len(value)) + value


def float16_one() -> bytes:
    return b"\xf9\x3c\x00"


def boolean(value: bool) -> bytes:
    return b"\xf5" if value else b"\xf4"


def simple(value: int) -> bytes:
    if value < 24:
        return bytes([0xE0 | value])
    return b"\xf8" + bytes([value])


def array(items: list[bytes]) -> bytes:
    return head(4, len(items)) + b"".join(items)


def map_payload(pairs: list[tuple[bytes, bytes]], *, indefinite: bool = False) -> bytes:
    if indefinite:
        return b"\xbf" + b"".join(key + value for key, value in pairs) + b"\xff"
    return head(5, len(pairs)) + b"".join(key + value for key, value in pairs)


# Payloads for the headline cross-language scenarios.
DUP_STRING = map_payload([(text("a"), uint(1)), (text("a"), uint(2))])
DUP_STRING_INDEFINITE = map_payload([(text("a"), uint(1)), (text("a"), uint(2))], indefinite=True)
DUP_UINT = map_payload([(uint(1), uint(1)), (uint(1), uint(2))])

INT_FLOAT = map_payload([(uint(1), uint(1)), (float16_one(), uint(2))])
FLOAT_INT = map_payload([(float16_one(), uint(1)), (uint(1), uint(2))])
INT_BOOL = map_payload([(uint(1), uint(1)), (boolean(True), uint(2))])
INT_SIMPLE = map_payload([(uint(5), uint(1)), (simple(5), uint(2))])

TUPLE_INT_VS_FLOAT = map_payload(
    [
        (array([uint(1)]), uint(1)),
        (array([float16_one()]), uint(2)),
    ]
)
MAP_KEY_INT_VS_FLOAT = map_payload(
    [
        (map_payload([(text("a"), uint(1))]), uint(1)),
        (map_payload([(text("a"), float16_one())]), uint(2)),
    ]
)

HETEROGENEOUS = map_payload(
    [
        (uint(1), uint(1)),
        (text("1"), uint(2)),
        (byte_string(b"1"), uint(3)),
        (text("a"), uint(4)),
        (byte_string(b"a"), uint(5)),
    ]
)


class TestThreeCategories:
    @pytest.mark.parametrize("immutable", [False, True])
    @pytest.mark.parametrize(
        "payload",
        [DUP_STRING, DUP_STRING_INDEFINITE, DUP_UINT],
        ids=["dup_string_definite", "dup_string_indefinite", "dup_uint"],
    )
    def test_true_duplicate_rejected_strict(self, payload: bytes, immutable: bool) -> None:
        with pytest.raises(CBORDuplicateKeyError) as exc_info:
            loads(payload, allow_duplicate_keys=False, immutable=immutable)

        error = exc_info.value
        assert isinstance(error, CBORMapKeyError)
        assert isinstance(error, CBORDecodeError)
        assert error.reason == "duplicate_wire_key"
        assert "Duplicate map key" in str(error)
        assert error.key is not None

    @pytest.mark.parametrize("immutable", [False, True])
    @pytest.mark.parametrize(
        "payload,new_type,previous_type",
        [
            (INT_FLOAT, float, int),
            (FLOAT_INT, int, float),
            (INT_BOOL, bool, int),
            (INT_SIMPLE, CBORSimpleValue, int),
            (TUPLE_INT_VS_FLOAT, tuple, tuple),
            (MAP_KEY_INT_VS_FLOAT, None, None),
        ],
        ids=[
            "int_float",
            "float_int",
            "int_bool",
            "int_simple",
            "tuple_keys",
            "nested_map_keys",
        ],
    )
    def test_wire_distinct_collision_rejected_with_stable_reason(
        self,
        payload: bytes,
        new_type: type | None,
        previous_type: type | None,
        immutable: bool,
    ) -> None:
        with pytest.raises(CBORKeyCollisionError) as exc_info:
            loads(payload, allow_duplicate_keys=False, immutable=immutable)

        error = exc_info.value
        assert isinstance(error, CBORMapKeyError)
        assert isinstance(error, CBORDecodeError)
        assert error.reason == "python_key_collision"
        assert "distinct on the wire" in str(error)
        assert "key_mode" in str(error)

        if payload is MAP_KEY_INT_VS_FLOAT:
            # The colliding keys are immutable nested maps (frozendict on 3.13).
            assert error.key is not None and error.previous_key is not None
        else:
            assert isinstance(error.key, new_type)
            assert isinstance(error.previous_key, previous_type)

    @pytest.mark.parametrize("immutable", [False, True])
    def test_heterogeneous_keys_all_retained(self, immutable: bool) -> None:
        result = loads(HETEROGENEOUS, allow_duplicate_keys=False, immutable=immutable)
        assert result == {1: 1, "1": 2, b"1": 3, "a": 4, b"a": 5}
        assert len(result) == 5


class TestLooseCompatibility:
    @pytest.mark.parametrize(
        "payload,expected_key_type,expected",
        [
            (DUP_STRING, str, {"a": 2}),
            (DUP_STRING_INDEFINITE, str, {"a": 2}),
            (DUP_UINT, int, {1: 2}),
            (INT_FLOAT, int, {1: 2}),
            (FLOAT_INT, float, {1.0: 2}),
            (INT_BOOL, int, {1: 2}),
            (INT_SIMPLE, int, {5: 2}),
            (HETEROGENEOUS, None, {1: 1, "1": 2, b"1": 3, "a": 4, b"a": 5}),
        ],
    )
    def test_default_loose_keeps_historical_last_wins(
        self, payload: bytes, expected_key_type: type | None, expected: object
    ) -> None:
        result = loads(payload)
        assert result == expected
        if expected_key_type is not None and isinstance(expected, dict):
            assert any(type(key) is expected_key_type for key in result)

    def test_decoder_defaults_to_loose_dict_mode(self) -> None:
        decoder = CBORDecoder(BytesIO())
        assert decoder.allow_duplicate_keys is True
        assert decoder.strict_hashable_types is False
        assert decoder.key_mode == "dict"

    def test_invalid_key_mode_rejected(self) -> None:
        with pytest.raises(ValueError, match="invalid key_mode"):
            CBORDecoder(BytesIO(), key_mode="bogus")
        with pytest.raises(ValueError, match="invalid key_mode"):
            loads(b"\xa0", key_mode="bogus")


class TestWireMode:
    def test_preserves_int_float_and_duplicates_in_one_map(self) -> None:
        payload = map_payload(
            [
                (text("dup"), uint(1)),
                (text("dup"), uint(2)),
                (uint(1), uint(10)),
                (float16_one(), uint(20)),
                (text("plain"), uint(30)),
            ]
        )
        result = loads(payload, key_mode="wire")
        assert isinstance(result, CBORMap)
        assert isinstance(result, Mapping)
        assert len(result) == 5
        assert result.pairs == [
            ("dup", 1),
            ("dup", 2),
            (1, 10),
            (1.0, 20),
            ("plain", 30),
        ]

        report = result.classify()
        assert report["pair_count"] == 5
        duplicate_groups = report["duplicate_groups"]
        assert len(duplicate_groups) == 1
        assert duplicate_groups[0]["positions"] == [0, 1]
        assert duplicate_groups[0]["wire_type"] == "text string"

        collision_groups = report["collision_groups"]
        assert len(collision_groups) == 1
        assert collision_groups[0]["positions"] == [2, 3]
        assert collision_groups[0]["wire_types"] == ["integer", "float"]

    def test_wire_mode_keeps_collision_even_with_strict_flag(self) -> None:
        result = loads(INT_FLOAT, key_mode="wire", allow_duplicate_keys=False)
        assert isinstance(result, CBORMap)
        assert result.pairs == [(1, 1), (1.0, 2)]

    def test_cbormap_mapping_interface(self) -> None:
        mapped = CBORMap([("a", 1), ("a", 2), (1, "x")])
        assert len(mapped) == 3
        assert list(mapped.keys()) == ["a", "a", 1]
        assert mapped["a"] == 2  # last-wins lookup
        assert mapped.get("missing", 42) == 42
        assert "a" in mapped
        assert isinstance(mapped.items(), list)
        assert isinstance(mapped.values(), list)
        # dict() consumes the Mapping view with last-wins semantics.
        assert dict(mapped) == {"a": 2, 1: "x"}
        assert repr(mapped).startswith("CBORMap(")

    def test_cbormap_constructor_validates_pairs(self) -> None:
        with pytest.raises(Exception):  # TypeError/ValueError from bad pair shape
            CBORMap([("only-one",)])

    def test_cbormap_round_trips_through_encoder(self) -> None:
        original = loads(INT_FLOAT, key_mode="wire")
        encoded = dumps(original)
        decoded = loads(encoded, key_mode="wire")
        assert isinstance(decoded, CBORMap)
        assert [(type(k).__name__, k, v) for k, v in decoded.pairs] == [
            ("int", 1, 1),
            ("float", 1.0, 2),
        ]

    @pytest.mark.parametrize("immutable", [False, True])
    def test_nested_multilayer_batch(self, immutable: bool) -> None:
        # Outer map:
        #   "ok"   -> {1: 1, "1": 2}            (retainable hetero keys)
        #   "bad"  -> {"dup": 1, "dup": 2}      (true duplicate in a nested value)
        #   "coll" -> {1: 1, 1.0: 2}             (wire collision in a nested value)
        inner_ok = map_payload([(uint(1), uint(1)), (text("1"), uint(2))])
        inner_dup = map_payload([(text("dup"), uint(1)), (text("dup"), uint(2))])
        inner_coll = map_payload([(uint(1), uint(1)), (float16_one(), uint(2))])
        batch = map_payload(
            [
                (text("ok"), inner_ok),
                (text("bad"), inner_dup),
                (text("coll"), inner_coll),
            ]
        )

        # Loose reading of the whole batch stays historical at every layer.
        loose = loads(batch, immutable=immutable)
        assert loose["ok"] == {1: 1, "1": 2}
        assert loose["bad"] == {"dup": 2}
        assert loose["coll"] == {1: 2}

        # Strict reading fails on the first conflicting nested map ("bad").
        with pytest.raises(CBORDuplicateKeyError):
            loads(batch, allow_duplicate_keys=False, immutable=immutable)

        # Wire mode preserves every layer as CBORMap and classifies recursively
        # via each map's own classify() call.
        wire = loads(batch, key_mode="wire", immutable=immutable)
        assert isinstance(wire, CBORMap)
        by_key = dict(wire.pairs)
        assert isinstance(by_key["ok"], CBORMap)
        assert isinstance(by_key["bad"], CBORMap)
        assert isinstance(by_key["coll"], CBORMap)
        assert by_key["bad"].classify()["duplicate_groups"]
        assert by_key["coll"].classify()["collision_groups"]
        assert by_key["ok"].classify()["duplicate_groups"] == []
        assert by_key["ok"].classify()["collision_groups"] == []


class TestHooksAndStreams:
    def test_object_hook_still_runs_for_valid_strict_map(self) -> None:
        seen: list[object] = []

        def hook(mapping: Mapping[object, object], immutable: bool) -> dict:
            seen.append((mapping, immutable))
            return {"hooked": dict(mapping)}

        result = loads(
            HETEROGENEOUS,
            allow_duplicate_keys=False,
            object_hook=hook,
        )
        assert result == {"hooked": {1: 1, "1": 2, b"1": 3, "a": 4, b"a": 5}}
        assert len(seen) == 1

    def test_object_hook_not_called_for_rejected_map(self) -> None:
        calls = 0

        def hook(mapping: Mapping[object, object], immutable: bool) -> object:
            nonlocal calls
            calls += 1
            return mapping

        with pytest.raises(CBORDuplicateKeyError):
            loads(DUP_STRING, allow_duplicate_keys=False, object_hook=hook)
        assert calls == 0

    def test_object_hook_receives_cbor_map_in_wire_mode(self) -> None:
        received: list[object] = []

        def hook(mapping: Mapping[object, object], immutable: bool) -> object:
            received.append(mapping)
            return mapping

        result = loads(INT_FLOAT, key_mode="wire", object_hook=hook)
        assert result is received[0]
        assert isinstance(received[0], CBORMap)

    def test_load_from_file_strict(self) -> None:
        with BytesIO(DUP_STRING) as stream:
            with pytest.raises(CBORDuplicateKeyError):
                load(stream, allow_duplicate_keys=False)

        with BytesIO(INT_FLOAT) as stream:
            decoder = CBORDecoder(stream, key_mode="wire")
            result = decoder.decode()
            assert isinstance(result, CBORMap)
            assert result.pairs == [(1, 1), (1.0, 2)]

    def test_exception_hierarchy(self) -> None:
        assert issubclass(CBORDuplicateKeyError, CBORMapKeyError)
        assert issubclass(CBORKeyCollisionError, CBORMapKeyError)
        assert issubclass(CBORMapKeyError, CBORDecodeError)
