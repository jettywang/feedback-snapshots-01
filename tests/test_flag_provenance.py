from __future__ import annotations

import json
import operator
from typing import TYPE_CHECKING, Any

import pytest

from dissect.cstruct import cstruct
from dissect.cstruct.types.enum import PY_311
from dissect.cstruct.types.flag import Flag
from tests.util import absolute_path

if TYPE_CHECKING:
    from collections.abc import Callable

ARCHIVE = absolute_path("_data/flag_archive")
ARCHIVE_FILE = ARCHIVE / "archive.json"

OPERATORS: dict[str, Callable[[int, int], int]] = {
    "and": operator.and_,
    "or": operator.or_,
    "xor": operator.xor,
}
FLAG_METHODS = {"and": "__and__", "or": "__or__", "xor": "__xor__"}
SYMBOLS = {"and": "&", "or": "|", "xor": "^"}

DeviceMap = dict[str, tuple[cstruct, type[Flag]]]


@pytest.fixture(scope="module")
def archive() -> dict[str, Any]:
    return json.loads(ARCHIVE_FILE.read_text())


@pytest.fixture(scope="module")
def devices() -> DeviceMap:
    result = {}
    for device, definition in (("A", "device_a.h"), ("B", "device_b.h")):
        cs = cstruct()
        cs.loadfile(ARCHIVE / definition)
        result[device] = (cs, cs.DeviceFlags)
    return result


def archive_entry(archive: dict[str, Any], archive_id: str) -> dict[str, Any]:
    return next(record for record in archive["records"] if record["archive_id"] == archive_id)


def raw_record(entry: dict[str, Any]) -> bytes:
    return bytes.fromhex(entry["raw"].removeprefix("0x"))


def raw_flag_value(entry: dict[str, Any]) -> int:
    """Read the flags field from raw record bytes without using cstruct."""
    return int.from_bytes(raw_record(entry)[2:4], "little")


def read_record(devices: DeviceMap, entry: dict[str, Any]) -> Any:  # noqa: ANN401
    cs, _ = devices[entry["device"]]
    return cs.DeviceRecord(raw_record(entry))


def read_flag(devices: DeviceMap, entry: dict[str, Any]) -> Flag:
    return read_record(devices, entry).flags


def flag_declaration(flag: Flag) -> dict[str, Any]:
    """Describe the actual declaration of a flag operand, not only its name or value."""
    cls = type(flag)
    return {
        "class_name": cls.__name__,
        "class_id": id(cls),
        "cstruct_id": id(cls.__cs__),
        "underlying_type": cls.__type__.__name__,
        "declaration": cls.cdef(),
        "display": repr(flag),
        "value": int(flag),
    }


def mask_declaration(devices: DeviceMap, name: str) -> dict[str, Any]:
    values = {}
    declarations = []
    for device, (cs, _) in devices.items():
        definition = ARCHIVE / f"device_{device.lower()}.h"
        line = next(
            line.strip() for line in definition.read_text().splitlines() if line.strip().startswith(f"#define {name}")
        )
        value = int(line.split()[-1], 0)
        assert value == int(getattr(cs, name))
        values[device] = value
        declarations.append({"device": device, "definition": definition.name, "declaration": line, "value": value})

    assert len(set(values.values())) == 1, "The approved mask must mean the same thing for both devices"
    return {
        "kind": "integer_mask",
        "name": name,
        "value": next(iter(values.values())),
        "declarations": declarations,
    }


def operand_declaration(
    devices: DeviceMap, archive: dict[str, Any], reference: dict[str, Any]
) -> tuple[int, dict[str, Any]]:
    if "archive_id" in reference:
        entry = archive_entry(archive, reference["archive_id"])
        flag = read_flag(devices, entry)
        value = raw_flag_value(entry)
        # Read the raw bytes separately, so the evidence does not depend on cstruct's parsing.
        assert int(flag) == value
        return value, {
            "kind": "flag",
            "source": {
                "archive_id": entry["archive_id"],
                "device": entry["device"],
                "definition": entry["definition"],
                "raw": entry["raw"],
            },
            "field": reference["field"],
            **flag_declaration(flag),
        }

    if "mask" in reference:
        declaration = mask_declaration(devices, reference["mask"])
        return declaration["value"], declaration

    raise AssertionError(f"Unknown operand: {reference!r}")


def classify(operands: list[dict[str, Any]]) -> str:
    flags = [operand for operand in operands if operand["kind"] == "flag"]
    masks = [operand for operand in operands if operand["kind"] == "integer_mask"]

    if len(flags) == 2 and flags[0]["class_id"] == flags[1]["class_id"]:
        return "approved_same_declaration"
    if len(flags) == 1 and masks and masks[0]["name"] == "APPROVED_SHARED_MASK":
        return "approved_integer_mask"
    return "review_mixed_definitions"


def build_evidence(operation: dict[str, Any], devices: DeviceMap, archive: dict[str, Any]) -> dict[str, Any]:
    """Recheck one archived operation with its operand declarations and an independent value calculation."""
    left_value, left_declaration = operand_declaration(devices, archive, operation["left"])
    right_value, right_declaration = operand_declaration(devices, archive, operation["right"])

    left = read_flag(devices, archive_entry(archive, operation["left"]["archive_id"]))
    if "archive_id" in operation["right"]:
        right: int | Flag = read_flag(devices, archive_entry(archive, operation["right"]["archive_id"]))
    else:
        right = right_value

    assert int(left) == left_value
    assert int(right) == right_value

    result = getattr(left, FLAG_METHODS[operation["op"]])(right)
    recomputed = OPERATORS[operation["op"]](left_value, right_value)
    assert int(result) == recomputed

    result_class = type(result)
    assert issubclass(result_class, Flag)
    classification = classify([left_declaration, right_declaration])
    if classification.startswith("approved_"):
        note = (
            "The result type and display follow the flag operand's declaration, and the other operand "
            "is an approved integer mask or the same declaration."
            if right_declaration["kind"] == "integer_mask"
            else "The result type and display follow the common flag declaration."
        )
    else:
        note = (
            "The result type and display follow the left operand's declaration only; "
            "the right operand came from another declaration and needs review."
        )

    return {
        "operation_id": operation["operation_id"],
        "operator": operation["op"],
        "symbol": SYMBOLS[operation["op"]],
        "operands": [left_declaration, right_declaration],
        "result": {
            # The mixed case keeps the left class, but that is not a usable summary: the right operand's
            # declaration was still part of the calculation and must be reviewed separately.
            "class_name": result_class.__name__,
            "class_id": id(result_class),
            "cstruct_id": id(result_class.__cs__),
            "underlying_type": result_class.__type__.__name__,
            "declaration": result_class.cdef(),
            "display": repr(result),
            "value": int(result),
            "provenance_usable": classification.startswith("approved_"),
            "provenance_note": note,
        },
        "recomputed": {
            "operand_values": [left_value, right_value],
            "expression": f"{left_value} {SYMBOLS[operation['op']]} {right_value}",
            "value": recomputed,
        },
        "classification": classification,
        "approved": classification.startswith("approved_"),
    }


def display_parts(display: str) -> tuple[str, frozenset[str], int]:
    """Canonical parts of a flag display, independent of the bit-name order used by the Python version."""
    body = display[1:-1]
    name, separator, value = body.rpartition(": ")
    assert separator
    class_name, dot, members = name.partition(".")
    return class_name, frozenset(members.split("|")) if dot else frozenset(), int(value)


def test_records_have_identical_display_and_value(devices: DeviceMap, archive: dict[str, Any]) -> None:
    """Normal records from both devices look identical by display and value, but not by declaration."""
    a = read_flag(devices, archive_entry(archive, "A-0003"))
    b = read_flag(devices, archive_entry(archive, "B-0003"))

    assert repr(a) == repr(b)
    assert str(a) == str(b)
    assert "ACTIVE" in repr(a) and "READY" in repr(a)
    if PY_311:
        assert repr(a) == "<DeviceFlags.ACTIVE|READY: 3>"
    assert a.value == b.value == 3
    assert int(a) == int(b) == raw_flag_value(archive_entry(archive, "A-0003")) == 3

    # Yet they are not the same declaration, and cstruct keeps them distinct.
    assert type(a) is not type(b)
    assert type(a).__name__ == type(b).__name__ == "DeviceFlags"
    assert type(a).cdef() != type(b).cdef()
    assert "FAULT" in type(a).cdef() and "CALIBR" in type(b).cdef()
    assert a != b
    assert a == 3 and b == 3


def test_several_normal_records_from_both_definitions(devices: DeviceMap, archive: dict[str, Any]) -> None:
    """Read several normal records with each local definition; displays and values match across devices."""
    entries = {entry["archive_id"]: entry for entry in archive["records"]}

    for number, expected in (("0001", 1), ("0002", 2), ("0003", 3)):
        a_entry = entries[f"A-{number}"]
        b_entry = entries[f"B-{number}"]
        a = read_flag(devices, a_entry)
        b = read_flag(devices, b_entry)

        assert raw_flag_value(a_entry) == raw_flag_value(b_entry) == expected
        assert repr(a) == repr(b)
        assert str(a) == str(b)
        assert int(a) == int(b) == expected
        assert type(a).__name__ == type(b).__name__ == "DeviceFlags"
        assert type(a) is not type(b)
        assert type(a).cdef() != type(b).cdef()


def test_same_class_flag_operations(devices: DeviceMap, archive: dict[str, Any]) -> None:
    """The existing same-class fast path returns the same class and the independently recomputed value."""
    a = read_flag(devices, archive_entry(archive, "A-0003"))
    cls = type(a)

    for operator_name, method_name in (
        ("and", "__and__"),
        ("or", "__or__"),
        ("xor", "__xor__"),
    ):
        result = getattr(a, method_name)(a)
        expected = OPERATORS[operator_name](int(a), int(a))
        assert type(result) is cls
        assert int(result) == expected
        assert int(result) == (0 if operator_name == "xor" else 3)
        assert type(result).cdef() == cls.cdef()


def test_same_name_other_class_flag_operations(devices: DeviceMap, archive: dict[str, Any]) -> None:
    """A same-name flag from another device takes the typed fallback; the result keeps the left declaration."""
    a = read_flag(devices, archive_entry(archive, "A-0003"))
    b = read_flag(devices, archive_entry(archive, "B-0003"))

    assert type(a).__name__ == type(b).__name__
    assert type(a) is not type(b)

    for operator_name, method_name in (("and", "__and__"), ("or", "__or__"), ("xor", "__xor__")):
        for left, right in ((a, b), (b, a)):
            result = getattr(left, method_name)(right)
            assert type(result) is type(left)
            assert type(result).cdef() == type(left).cdef()
            assert type(result).cdef() != type(right).cdef()
            assert int(result) == OPERATORS[operator_name](int(left), int(right))

    # The operand order does not change the numeric result of &, | and ^, but it does change provenance.
    assert int(a & b) == int(b & a)
    assert int(a | b) == int(b | a)
    assert int(a ^ b) == int(b ^ a)
    assert type(a & b).cdef() != type(b & a).cdef()


def test_approved_integer_mask_operation(devices: DeviceMap, archive: dict[str, Any]) -> None:
    """An approved integer mask uses the integer fast path and keeps the flag operand's declaration."""
    a = read_flag(devices, archive_entry(archive, "A-0001"))
    mask = mask_declaration(devices, "APPROVED_SHARED_MASK")

    assert mask["value"] == int(devices["A"][0].APPROVED_SHARED_MASK)
    assert mask["value"] == int(devices["B"][0].APPROVED_SHARED_MASK)
    assert [declaration["device"] for declaration in mask["declarations"]] == ["A", "B"]

    for operator_name, method_name in (("and", "__and__"), ("or", "__or__"), ("xor", "__xor__")):
        result = getattr(a, method_name)(mask["value"])
        assert type(result) is type(a)
        assert int(result) == OPERATORS[operator_name](int(a), mask["value"])
        assert type(result).cdef() == type(a).cdef()


def test_archive_mask_operation_keeps_mask_declarations(devices: DeviceMap, archive: dict[str, Any]) -> None:
    """The integer-mask operation archives both header declarations for the mask, plus the flag declaration."""
    operation = next(operation for operation in archive["operations"] if operation["operation_id"] == "OPS-03")
    evidence = build_evidence(operation, devices, archive)

    assert evidence["classification"] == "approved_integer_mask"
    assert evidence["result"]["provenance_usable"] is True
    assert evidence["operands"][0]["kind"] == "flag"
    assert evidence["operands"][1]["kind"] == "integer_mask"
    assert evidence["operands"][1]["name"] == "APPROVED_SHARED_MASK"
    assert evidence["operands"][1]["value"] == 3
    assert [declaration["definition"] for declaration in evidence["operands"][1]["declarations"]] == [
        "device_a.h",
        "device_b.h",
    ]
    assert evidence["recomputed"]["expression"] == "1 ^ 3"
    assert evidence["result"]["value"] == 2


def test_archive_recheck_matches_recorded_expectations(devices: DeviceMap, archive: dict[str, Any]) -> None:
    """Every archived operation rechecks to its recorded display and value with the recorded classification."""
    for operation in archive["operations"]:
        evidence = build_evidence(operation, devices, archive)

        if PY_311:
            assert evidence["result"]["display"] == operation["expected_display"]
        else:
            assert display_parts(evidence["result"]["display"]) == display_parts(operation["expected_display"])
        assert evidence["result"]["value"] == operation["expected_value"] == evidence["recomputed"]["value"]
        assert evidence["classification"] == operation["classification"]
        assert evidence["approved"] is operation["approved"]


def test_archive_recheck_identical_values_but_different_provenance(devices: DeviceMap, archive: dict[str, Any]) -> None:
    """Recheck the archived pair with the same result and classify one as explainable and one as mixed."""
    evidence = {
        operation["operation_id"]: build_evidence(operation, devices, archive)
        for operation in archive["operations"]
        if operation["operation_id"] in ("OPS-01", "OPS-02")
    }

    approved = evidence["OPS-01"]
    mixed = evidence["OPS-02"]

    assert approved["result"]["value"] == mixed["result"]["value"] == 3
    assert approved["result"]["display"] == mixed["result"]["display"]
    assert approved["result"]["class_name"] == mixed["result"]["class_name"] == "DeviceFlags"
    assert approved["result"]["declaration"] == mixed["result"]["declaration"]
    assert approved["recomputed"] == mixed["recomputed"]

    assert approved["classification"] == "approved_same_declaration"
    assert approved["approved"] is True
    assert approved["result"]["provenance_usable"] is True
    assert approved["operands"][0]["class_id"] == approved["operands"][1]["class_id"]

    assert mixed["classification"] == "review_mixed_definitions"
    assert mixed["approved"] is False
    assert mixed["result"]["provenance_usable"] is False
    assert mixed["result"]["provenance_note"].startswith("The result type and display follow the left")
    assert mixed["operands"][0]["class_id"] != mixed["operands"][1]["class_id"]
    assert mixed["operands"][0]["declaration"] != mixed["operands"][1]["declaration"]


def test_display_or_result_type_alone_is_insufficient(devices: DeviceMap, archive: dict[str, Any]) -> None:
    """Show why archiving only the display value or the final result type makes the wrong call."""
    operations = {operation["operation_id"]: operation for operation in archive["operations"]}
    approved = build_evidence(operations["OPS-01"], devices, archive)
    mixed = build_evidence(operations["OPS-02"], devices, archive)

    # Every simple summary projection of these two operations is identical ...
    assert approved["result"]["display"] == mixed["result"]["display"]
    assert approved["result"]["value"] == mixed["result"]["value"]
    assert approved["result"]["class_name"] == mixed["result"]["class_name"]
    assert approved["result"]["underlying_type"] == mixed["result"]["underlying_type"]
    assert approved["result"]["declaration"] == mixed["result"]["declaration"]

    # ... but the operand declarations are not. That is the only evidence that separates them.
    assert approved["operands"][1]["source"]["definition"] == "device_a.h"
    assert mixed["operands"][1]["source"]["definition"] == "device_b.h"
    assert approved["operands"][1]["declaration"] != mixed["operands"][1]["declaration"]
    assert approved["classification"] != mixed["classification"]

    # A summary that keeps only the result display or only the final result type would see the same
    # projection for both operations, so it cannot decide which one is safe to use.
    def display_only(evidence: dict[str, Any]) -> str:
        return evidence["result"]["display"]

    def result_type_only(evidence: dict[str, Any]) -> str:
        return evidence["result"]["class_name"]

    assert display_only(approved) == display_only(mixed)
    assert result_type_only(approved) == result_type_only(mixed)
    assert approved["result"]["provenance_usable"] != mixed["result"]["provenance_usable"]


def test_original_flag_comparison_and_operators_stay_intact(cs: cstruct) -> None:
    """The new evidence does not change the existing same-class and integer behaviour of flags."""
    cs.load("flag Test : uint8 { A = 1, B = 2, C = 4 }; flag Other : uint8 { X = 1 };")

    assert cs.Test.A == 1
    assert cs.Test.A != cs.Other.X
    assert cs.Test.A | cs.Test.B == 3
    assert isinstance(cs.Test.A | cs.Test.B, cs.Test)
    assert cs.Test.C & 12 == cs.Test.C
    assert cs.Test.B & 12 == 0
    assert cs.Test.B ^ cs.Test.A == cs.Test.A | cs.Test.B
    assert cs.Test.A & cs.Other.X == 1
