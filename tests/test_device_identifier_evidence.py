#!/usr/bin/python
# -*- coding: utf-8 -*-
"""Generative regression tests for offline device-identifier evidence.

Old hives surface the same device identifier through three different
sources: a fixed-length binary value, a bracketed display string, and a
value nested under a device-table index. These tests generate small legal
hives from an independent model (see device_evidence.py and hivegen.py) and
check that the library preserves the declared type and the byte provenance
of each source, so an asset ledger can tell which items are the same class
of confirmable identifier and which merely look alike on screen.
"""
import io
import struct

import pytest

from Registry import Registry, RegistryParse

import hivegen
import device_evidence as de
from hivegen import HiveBuilder, abs_record_offset


def build_hive_a():
    """ledger-a: all three identifier sources plus a same-named decoy."""
    builder = HiveBuilder("ledger-a")
    refs = {}
    refs[("Devices", "DeviceId")] = builder.vk(
        "DeviceId", de.RegBin, de.MODEL.fixed_binary)
    refs[("Devices", "DeviceLabel")] = builder.vk(
        "DeviceLabel", de.RegSZ, (de.MODEL.bracketed_display + "\x00").encode("utf-16le"))
    values_devices = builder.values_list(
        [refs[("Devices", "DeviceId")], refs[("Devices", "DeviceLabel")]])
    refs[("DeviceTable\\7", "Serial")] = builder.vk(
        "Serial", de.RegDWord, struct.pack("<I", de.MODEL.serial))
    values_seven = builder.values_list([refs[("DeviceTable\\7", "Serial")]])
    refs[("Peripheral", "DeviceId")] = builder.vk(
        "DeviceId", de.RegSZ, "USB-MOUSE-04\x00".encode("utf-16le"))
    values_periph = builder.values_list([refs[("Peripheral", "DeviceId")]])

    root = builder.nk("ROOT", is_root=True)
    devices = builder.nk("Devices", parent=root,
                         values_list=values_devices, values_count=2)
    devtable = builder.nk("DeviceTable", parent=root)
    periph = builder.nk("Peripheral", parent=root,
                        values_list=values_periph, values_count=1)
    seven = builder.nk(de.MODEL.table_key_name, parent=devtable,
                       values_list=values_seven, values_count=1)
    builder.set_nk_subkeys(devtable, builder.li_list([seven]), 1)
    builder.set_nk_subkeys(root, builder.li_list([devices, devtable, periph]), 3)
    return builder.build(root), refs


def build_hive_b():
    """ledger-b: reuses the DeviceId name from ledger-a but as plain text."""
    builder = HiveBuilder("ledger-b")
    refs = {}
    refs[("Devices", "DeviceId")] = builder.vk(
        "DeviceId", de.RegSZ, (de.MODEL.display + "\x00").encode("utf-16le"))
    values_devices = builder.values_list([refs[("Devices", "DeviceId")]])
    root = builder.nk("ROOT", is_root=True)
    devices = builder.nk("Devices", parent=root,
                         values_list=values_devices, values_count=1)
    builder.set_nk_subkeys(root, builder.li_list([devices]), 1)
    return builder.build(root), refs


# Independent expectation: declared type, byte provenance, display rendering
# and the ledger decision for every evidence item. Written down once here,
# never derived from the library under test.
EXPECTED_EVIDENCE = [
    # (hive, key path, value, type str, byte source, display, ledger decision)
    ("ledger-a", "Devices", "DeviceId", "RegBin", de.SOURCE_CELL, "3015",
     de.CONFIRMABLE_BINARY),
    ("ledger-a", "Devices", "DeviceLabel", "RegSZ", de.SOURCE_CELL, "3015",
     de.DISPLAY_TEXT_ONLY),
    ("ledger-a", "DeviceTable\\7", "Serial", "RegDWord", de.SOURCE_INLINE, "3015",
     de.CONFIRMABLE_BINARY),
    ("ledger-a", "Peripheral", "DeviceId", "RegSZ", de.SOURCE_CELL, "USB-MOUSE-04",
     de.UNRELATED_TEXT),
    ("ledger-b", "Devices", "DeviceId", "RegSZ", de.SOURCE_CELL, "3015",
     de.DISPLAY_TEXT_ONLY),
]

# Independent expectation: the original ranges, i.e. absolute file offsets of
# each vk record and of its raw payload, frozen from the deterministic
# generator layout.
EXPECTED_RANGES = {
    # (hive, key path, value): (vk record offset, payload offset, payload length)
    ("ledger-a", "Devices", "DeviceId"): (0x1034, 0x1024, 8),
    ("ledger-a", "Devices", "DeviceLabel"): (0x106C, 0x1054, 14),
    ("ledger-a", "DeviceTable\\7", "Serial"): (0x10A4, 0x10AC, 4),
    ("ledger-a", "Peripheral", "DeviceId"): (0x10EC, 0x10CC, 26),
    ("ledger-b", "Devices", "DeviceId"): (0x1034, 0x1024, 10),
}


@pytest.fixture(scope="module")
def generated():
    store = de.EvidenceStore()
    hive_a, refs_a = build_hive_a()
    hive_b, refs_b = build_hive_b()
    store.add_hive("ledger-a", hive_a)
    store.add_hive("ledger-b", hive_b)
    return store, {"ledger-a": refs_a, "ledger-b": refs_b}


@pytest.fixture(scope="module")
def store(generated):
    return generated[0]


def test_generated_hives_are_legal(store):
    for name in ("ledger-a", "ledger-b"):
        reg = Registry.Registry(io.BytesIO(store.hive_bytes(name)))
        assert reg._regf.validate_checksum()
        assert reg._regf.recovery_required() == RegistryParse.RecoveryStatus(False, False)
        assert reg._regf.file_type() == RegistryParse.FileType.FILE_TYPE_PRIMARY
        assert reg.hive_name() == name
        assert reg.root().name() == "ROOT"


def test_generator_layout_matches_frozen_ranges(generated):
    """The generator must keep producing the frozen original ranges."""
    _, refs_by_hive = generated
    for (hive, key_path, value_name), (vk_abs, data_abs, length) in EXPECTED_RANGES.items():
        ref = refs_by_hive[hive][(key_path, value_name)]
        assert abs_record_offset(ref.vk_rel) == vk_abs
        if ref.inline:
            assert abs_record_offset(ref.vk_rel) + 0x8 == data_abs
        else:
            assert abs_record_offset(ref.data_rel) == data_abs
        assert ref.data_length == length


def test_typed_read_preserves_types_sources_and_display(store):
    """Path 1: read by key path and value name, honouring declared types."""
    for hive, key_path, value_name, type_str, source, display, decision in EXPECTED_EVIDENCE:
        item = store.read_typed(hive, key_path, value_name)
        assert item.declared_type_str == type_str, (hive, key_path, value_name)
        assert item.byte_source == source, (hive, key_path, value_name)
        assert item.display == display, (hive, key_path, value_name)
        assert de.ledger_decision(item) == decision, (hive, key_path, value_name)


def test_positional_read_recovers_same_bytes_at_frozen_ranges(store):
    """Path 2: open each vk record at its frozen absolute offset and compare
    both the record view and the raw payload slice against path 1."""
    for (hive, key_path, value_name), (vk_abs, data_abs, length) in EXPECTED_RANGES.items():
        typed = store.read_typed(hive, key_path, value_name)
        positional = store.read_positional(hive, vk_abs)
        assert positional.declared_type == typed.declared_type
        assert positional.byte_source == typed.byte_source
        assert positional.raw == typed.raw
        payload = store.hive_bytes(hive)[data_abs:data_abs + length]
        if positional.byte_source == de.SOURCE_CELL:
            assert payload == positional.raw
        else:
            assert payload == positional.raw[:length]


def test_display_agrees_but_binary_and_text_are_not_same_class(store):
    binary_item = store.read_typed("ledger-a", "Devices", "DeviceId")
    bracket_item = store.read_typed("ledger-a", "Devices", "DeviceLabel")
    table_item = store.read_typed("ledger-a", "DeviceTable\\7", "Serial")
    text_item = store.read_typed("ledger-b", "Devices", "DeviceId")

    # All four render as the same number on screen...
    assert binary_item.display == bracket_item.display == table_item.display \
        == text_item.display == de.MODEL.display

    # ...but only the little-endian binary sources are confirmable, and the
    # plain text stays a different ledger class even though it displays alike.
    assert de.same_confirmable_class(binary_item, table_item)
    assert not de.same_confirmable_class(binary_item, bracket_item)
    assert not de.same_confirmable_class(binary_item, text_item)


def test_same_named_non_target_value_stays_unconfirmed(store):
    target = store.read_typed("ledger-a", "Devices", "DeviceId")
    decoy = store.read_typed("ledger-a", "Peripheral", "DeviceId")

    # Same value name, same hive, different key path: not the target.
    assert decoy.value_name == target.value_name
    assert de.ledger_decision(decoy) == de.UNRELATED_TEXT
    assert not de.same_confirmable_class(target, decoy)

    report = de.confirm_binary_identifier(decoy._replace(declared_type=de.RegBin), store)
    assert not report.ok
    assert report.aspect == "declared_type"
    assert report.expected == "RegBin"
    assert report.actual == "RegSZ"
    assert report.source_hive == "ledger-a"
    assert report.subject == "Peripheral\\DeviceId"


def test_name_reused_with_changed_type_in_new_hive(store):
    original = store.read_typed("ledger-a", "Devices", "DeviceId")
    reused = store.read_typed("ledger-b", "Devices", "DeviceId")

    assert original.value_name == reused.value_name
    assert original.declared_type_str == "RegBin"
    assert reused.declared_type_str == "RegSZ"
    assert de.ledger_decision(reused) == de.DISPLAY_TEXT_ONLY

    # The genuine item confirms; the reused name in the new hive does not.
    assert de.confirm_binary_identifier(original, store) is True
    report = de.confirm_binary_identifier(reused._replace(declared_type=de.RegBin), store)
    assert not report.ok
    assert report.aspect == "declared_type"
    assert report.actual == "RegSZ"
    assert report.source_hive == "ledger-b"


def test_double_sneaking_text_as_binary_is_called_out(store):
    """A double that reports plain display text as fixed binary evidence must
    be called out with the wrong type, the source hive and the comparison
    object named explicitly."""
    double = de.TextAsBinaryDouble(store, "ledger-b", "Devices", "DeviceId")
    claimed = double.fetch()
    assert claimed.declared_type_str == "RegBin"  # the lie is in place

    report = de.confirm_binary_identifier(claimed, store)
    assert not report.ok
    assert report.aspect == "declared_type"
    assert report.expected == "RegBin"
    assert report.actual == "RegSZ"
    assert report.source_hive == "ledger-b"
    assert report.subject == "Devices\\DeviceId"


if __name__ == "__main__":
    import sys
    sys.exit(pytest.main([__file__, "-v"]))
