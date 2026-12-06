#!/usr/bin/python
# -*- coding: utf-8 -*-
"""Minimal in-memory Registry hive generator for regression tests.

This builder is intentionally independent of the Registry package: it only
uses struct, so the tests can cross-check the parser against bytes produced
by a separate implementation. It supports just enough of the format to emit
small, legal primary hives: one REGF header, one HBIN, nk/vk/li records and
plain data cells, with value data stored inline (<= 4 bytes) or in a cell.
"""
import struct
from collections import namedtuple

REGF_SIZE = 0x1000
HBIN_HEADER_SIZE = 0x20
NO_OFFSET = 0xFFFFFFFF

# A VkRef records where a value and its payload landed in the generated hive.
# Absolute file offsets are derived as REGF_SIZE + rel (cell) plus 4 (cell
# size header) where applicable.
VkRef = namedtuple("VkRef", ["vk_rel", "data_rel", "data_length", "inline"])


def abs_record_offset(cell_rel):
    """Absolute file offset of the record inside a cell."""
    return REGF_SIZE + cell_rel + 4


class HiveBuilder(object):
    def __init__(self, hive_name):
        encoded = hive_name.encode("utf-16le")
        if len(encoded) > 64:
            raise ValueError("hive_name too long for the REGF name field")
        self.hive_name = hive_name
        self._cells = []  # list of [rel_offset, total_size, payload bytearray]
        self._by_rel = {}
        self._next = HBIN_HEADER_SIZE

    def _cell(self, payload):
        payload = bytearray(payload)
        total = 4 + len(payload)
        total += (-total) % 8
        rel = self._next
        entry = [rel, total, payload]
        self._cells.append(entry)
        self._by_rel[rel] = entry
        self._next += total
        return rel

    def _patch(self, rel, offset, data):
        entry = self._by_rel[rel]
        entry[2][offset:offset + len(data)] = data

    def data_cell(self, data):
        """Store raw bytes in their own cell; return the cell rel offset."""
        return self._cell(bytes(data))

    def vk(self, name, data_type, data):
        """Add a vk record; data <= 4 bytes is stored inline in the record."""
        data = bytes(data)
        name_bytes = name.encode("windows-1252")
        if len(data) <= 4:
            size_field = 0x80000000 | len(data)
            stored = data.ljust(4, b"\x00")
            data_rel = None
            inline = True
        else:
            data_rel = self.data_cell(data)
            size_field = len(data)
            stored = struct.pack("<I", data_rel)
            inline = False
        payload = (b"vk"
                   + struct.pack("<H", len(name_bytes))
                   + struct.pack("<I", size_field)
                   + stored
                   + struct.pack("<I", data_type)
                   + struct.pack("<HH", 0x1, 0)  # ascii-name flag, spare
                   + name_bytes)
        return VkRef(self._cell(payload), data_rel, len(data), inline)

    def values_list(self, vk_refs):
        return self._cell(b"".join(struct.pack("<I", ref.vk_rel) for ref in vk_refs))

    def li_list(self, child_rels):
        payload = b"li" + struct.pack("<H", len(child_rels))
        payload += b"".join(struct.pack("<I", rel) for rel in child_rels)
        return self._cell(payload)

    def nk(self, name, is_root=False, parent=NO_OFFSET, values_list=NO_OFFSET,
           values_count=0):
        name_bytes = name.encode("windows-1252")
        flags = 0x20 | (0x04 if is_root else 0)  # ascii name; root flag
        payload = bytearray()
        payload += b"nk" + struct.pack("<H", flags)
        payload += struct.pack("<Q", 0)              # 0x04 timestamp
        payload += struct.pack("<I", 0)              # 0x0C access bits
        payload += struct.pack("<I", parent)         # 0x10 parent key
        payload += struct.pack("<I", 0)              # 0x14 subkey count (patched later)
        payload += struct.pack("<I", 0)              # 0x18 volatile subkey count
        payload += struct.pack("<I", NO_OFFSET)      # 0x1C subkey list (patched later)
        payload += struct.pack("<I", NO_OFFSET)      # 0x20 volatile subkey list
        payload += struct.pack("<I", values_count)   # 0x24
        payload += struct.pack("<I", values_list)    # 0x28
        payload += struct.pack("<I", NO_OFFSET)      # 0x2C security descriptor
        payload += struct.pack("<I", NO_OFFSET)      # 0x30 class name
        payload += b"\x00" * 0x14                    # 0x34..0x47 largest-size fields
        payload += struct.pack("<H", len(name_bytes))  # 0x48
        payload += struct.pack("<H", 0)              # 0x4A class name length
        payload += name_bytes                        # 0x4C
        return self._cell(payload)

    def set_nk_subkeys(self, nk_rel, subkey_list_rel, count):
        self._patch(nk_rel, 0x14, struct.pack("<I", count))
        self._patch(nk_rel, 0x1C, struct.pack("<I", subkey_list_rel))

    def build(self, root_rel):
        hbin_size = (self._next + 0xFFF) & ~0xFFF
        hbin = bytearray(hbin_size)
        hbin[0:4] = b"hbin"
        struct.pack_into("<I", hbin, 0x4, 0)          # offset from first hbin
        struct.pack_into("<I", hbin, 0x8, hbin_size)  # size of this hbin
        for rel, total, payload in self._cells:
            struct.pack_into("<i", hbin, rel, -total)  # negative = allocated
            hbin[rel + 4:rel + 4 + len(payload)] = payload
        free_size = hbin_size - self._next
        if free_size >= 8:
            struct.pack_into("<i", hbin, self._next, free_size)  # positive = free

        regf = bytearray(REGF_SIZE)
        regf[0:4] = b"regf"
        struct.pack_into("<I", regf, 0x4, 1)          # sequence 1
        struct.pack_into("<I", regf, 0x8, 1)          # sequence 2
        struct.pack_into("<I", regf, 0x14, 1)         # major version
        struct.pack_into("<I", regf, 0x18, 3)         # minor version
        struct.pack_into("<I", regf, 0x1C, 0)         # primary file
        struct.pack_into("<I", regf, 0x20, 1)         # format
        struct.pack_into("<I", regf, 0x24, root_rel)  # root key cell
        struct.pack_into("<I", regf, 0x28, hbin_size)
        struct.pack_into("<I", regf, 0x2C, 1)         # clustering factor
        name = self.hive_name.encode("utf-16le")
        regf[0x30:0x30 + len(name)] = name
        xsum = 0
        for i in range(0, 0x1FC, 4):
            xsum ^= struct.unpack_from("<I", regf, i)[0]
        if xsum == 0:
            xsum = 1
        elif xsum == 0xFFFFFFFF:
            xsum = 0xFFFFFFFE
        struct.pack_into("<I", regf, 0x1FC, xsum)
        return bytes(regf) + bytes(hbin)
