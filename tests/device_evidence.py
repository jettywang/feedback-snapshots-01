#!/usr/bin/python
# -*- coding: utf-8 -*-
"""Device-identifier evidence model and ledger helpers for regression tests.

The model here is independent of the Registry package: it describes one
asset's device identifier and how it may appear in an old hive as three
different sources:

  - FIXED_BINARY: a fixed-length RegBin value (serial + device-table index,
    little-endian) stored in its own data cell.
  - BRACKET_TEXT: a RegSZ display string carrying the serial in brackets.
  - TABLE_ENTRY:  a RegDWord serial nested under a key named by the
    device-table index.

The ledger helpers classify evidence read back from generated hives so the
asset ledger can tell whether two items are the same class of confirmable
identifier, or merely look alike on screen.
"""
import struct
from collections import namedtuple

from Registry import Registry, RegistryParse

import hivegen

RegBin = RegistryParse.RegBin
RegSZ = RegistryParse.RegSZ
RegDWord = RegistryParse.RegDWord

# Ledger decisions.
CONFIRMABLE_BINARY = "CONFIRMABLE_BINARY"
DISPLAY_TEXT_ONLY = "DISPLAY_TEXT_ONLY"
UNRELATED_TEXT = "UNRELATED_TEXT"

# Byte provenance: where the payload bytes physically live.
SOURCE_INLINE = "inline"  # inside the vk record's data-offset field
SOURCE_CELL = "cell"      # in a dedicated data cell


class DeviceIdentifier(object):
    """Independent model of one asset's device identifier."""

    FIXED_BINARY_LENGTH = 8

    def __init__(self, serial, table_index):
        self.serial = serial
        self.table_index = table_index

    @property
    def display(self):
        return str(self.serial)

    @property
    def bracketed_display(self):
        return "{%d}" % self.serial

    @property
    def fixed_binary(self):
        return struct.pack("<II", self.serial, self.table_index)

    @property
    def table_key_name(self):
        return str(self.table_index)


# The single model instance every generated hive is derived from.
MODEL = DeviceIdentifier(serial=3015, table_index=7)


class EvidenceItem(namedtuple("EvidenceItem",
                              ["hive_name", "key_path", "value_name",
                               "declared_type", "byte_source", "raw"])):
    """One identifier candidate read from a hive, with its provenance."""

    @property
    def declared_type_str(self):
        return _type_name(self.declared_type)

    @property
    def display(self):
        if self.declared_type == RegDWord:
            return str(struct.unpack_from("<I", self.raw, 0)[0])
        if self.declared_type == RegBin and len(self.raw) == DeviceIdentifier.FIXED_BINARY_LENGTH:
            return str(struct.unpack_from("<I", self.raw, 0)[0])
        if self.declared_type in (RegSZ, RegistryParse.RegExpandSZ):
            text = self.raw.decode("utf-16le").rstrip("\x00")
            return text.strip("{}")
        return None


class _TypeNameView(object):
    def __init__(self, data_type):
        self._type = data_type

    def data_type(self):
        return self._type

    data_type_str = RegistryParse.VKRecord.data_type_str


def ledger_decision(item, model=MODEL):
    """Classify one evidence item for the asset ledger."""
    if item.declared_type == RegBin and item.byte_source == SOURCE_CELL \
            and len(item.raw) == DeviceIdentifier.FIXED_BINARY_LENGTH \
            and item.raw == model.fixed_binary:
        return CONFIRMABLE_BINARY
    if item.declared_type == RegDWord and item.byte_source == SOURCE_INLINE \
            and item.raw == struct.pack("<I", model.serial):
        return CONFIRMABLE_BINARY
    if item.declared_type in (RegSZ, RegistryParse.RegExpandSZ):
        if item.display == model.display:
            return DISPLAY_TEXT_ONLY
        return UNRELATED_TEXT
    return UNRELATED_TEXT


def same_confirmable_class(first, second, model=MODEL):
    """Whether the ledger may treat two items as the same confirmable id."""
    return ledger_decision(first, model) == CONFIRMABLE_BINARY \
        and ledger_decision(first, model) == ledger_decision(second, model) \
        and first.display == second.display


class MismatchReport(namedtuple("MismatchReport",
                                ["aspect", "expected", "actual",
                                 "source_hive", "subject"])):
    """Structured failure the ledger hands back when confirmation fails."""

    @property
    def ok(self):
        return False


class EvidenceStore(object):
    """Holds generated hives and reads evidence through two distinct paths."""

    def __init__(self):
        self._hives = {}

    def add_hive(self, name, hive_bytes):
        self._hives[name] = hive_bytes

    def hive_bytes(self, name):
        return self._hives[name]

    def read_typed(self, hive_name, key_path, value_name):
        """Path 1: navigate by key path and value name, honour declared type."""
        import io
        reg = Registry.Registry(io.BytesIO(self._hives[hive_name]))
        value = reg.open(key_path).value(value_name)
        vk = value._vkrecord
        byte_source = SOURCE_INLINE if vk.raw_data_length() >= 0x80000000 else SOURCE_CELL
        return EvidenceItem(hive_name, key_path, value_name,
                            value.value_type(), byte_source, value.raw_data())

    def read_positional(self, hive_name, vk_abs_offset):
        """Path 2: open the vk record at a known absolute file offset."""
        buf = self._hives[hive_name]
        regf = RegistryParse.REGFBlock(buf, 0, False)
        hbin = RegistryParse.HBINBlock(buf, regf.first_hbin_offset(), regf)
        vk = RegistryParse.VKRecord(buf, vk_abs_offset, hbin)
        byte_source = SOURCE_INLINE if vk.raw_data_length() >= 0x80000000 else SOURCE_CELL
        return EvidenceItem(hive_name, None, vk.name(),
                            vk.data_type(), byte_source, vk.raw_data())


def confirm_binary_identifier(claimed, store, model=MODEL):
    """Cross-check a claimed fixed-binary identifier against its source hive.

    Returns True when the claim holds up; otherwise a MismatchReport naming
    the wrong aspect, the source hive and the comparison object.
    """
    subject = "%s\\%s" % (claimed.key_path, claimed.value_name)
    actual = store.read_typed(claimed.hive_name, claimed.key_path, claimed.value_name)
    if actual.declared_type != claimed.declared_type:
        return MismatchReport("declared_type",
                              _type_name(claimed.declared_type),
                              _type_name(actual.declared_type),
                              claimed.hive_name, subject)
    if actual.byte_source != SOURCE_CELL or len(actual.raw) != DeviceIdentifier.FIXED_BINARY_LENGTH:
        return MismatchReport("byte_source",
                              "%d-byte cell" % DeviceIdentifier.FIXED_BINARY_LENGTH,
                              "%s (%d bytes)" % (actual.byte_source, len(actual.raw)),
                              claimed.hive_name, subject)
    if actual.raw != model.fixed_binary:
        return MismatchReport("raw_bytes",
                              model.fixed_binary.hex(),
                              actual.raw.hex(),
                              claimed.hive_name, subject)
    return True


def _type_name(data_type):
    return _TypeNameView(data_type).data_type_str()


class TextAsBinaryDouble(object):
    """A stand-in evidence source that dresses plain display text up as
    fixed binary evidence: it re-reads a RegSZ value from its source hive
    but reports the declared type as RegBin."""

    def __init__(self, store, hive_name, key_path, value_name):
        self._store = store
        self._hive_name = hive_name
        self._key_path = key_path
        self._value_name = value_name

    def fetch(self):
        item = self._store.read_typed(self._hive_name, self._key_path, self._value_name)
        return item._replace(declared_type=RegBin)
