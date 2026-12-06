#!/usr/bin/python
# -*- coding: utf-8 -*-
"""Generate the synthetic RegLink review fixtures in this directory.

Run once from the repository root:

    PYTHONPATH=. python testing/reg_samples/registry_link/generate_fixtures.py

The script rewrites source.hive, target-a.hive and target-b.hive and prints
their SHA-256 digests for README.md and tests/test_registry_link.py. The
tests never run this script; they verify the committed bytes by hash.

The hives are minimal and synthetic: a REGF header, one HBIN, NK/VK/LF cells
and zero padding. None of the bytes come from a Windows installation.

Layout (all cell pointers are relative to the HBIN base at 0x1000):

- source.hive, hive name "\\??\\C:\\Cases\\source.hive". Root key SOURCE with
  subkeys Link and TARGET.
  - Link\\Next is a RegLink value whose data is the UTF-16LE string
    "TARGET\\Link": a link into a material the investigator must register.
  - TARGET\\Link\\Next is a RegSZ decoy ("wrong-value-from-current-host").
    A resolver that wrongly falls back to the current host hive would read
    this value instead of reporting the target as unknown.
- target-a.hive and target-b.hive both carry the hive name
  "\\??\\C:\\Windows\\config\\TARGET": two target materials placed
  at the same local path. Only the one the investigator registers may be
  used.
  - target-a.hive: Link\\Next is RegSZ "final-value-from-target-a", so a
    review resolves cleanly.
  - target-b.hive: Link\\Next is a RegLink back to "SOURCE\\Link", so the
    same review detects a loop.
"""
import hashlib
import os
import struct

HERE = os.path.dirname(os.path.abspath(__file__))

REGF_SIZE = 0x1000
HBIN_SIZE = 0x1000
FIRST_CELL_REL = 0x20

NK_ROOT_FLAGS = 0x2C  # root key, ASCII name
NK_FLAGS = 0x20       # ASCII name

REG_SZ = 0x1
REG_LINK = 0x6


class Layout(object):
    """Assigns cell offsets and patches cross-references between cells."""

    def __init__(self):
        self._items = []
        self._patches = []
        self.offsets = {}

    def add(self, label, payload):
        self._items.append((label, bytearray(payload)))
        return len(self._items) - 1

    def patch(self, index, position, target_label):
        self._patches.append((index, position, target_label))

    @staticmethod
    def _cell_size(payload):
        return ((len(payload) + 4 + 7) // 8) * 8

    def render(self):
        rel = FIRST_CELL_REL
        for label, payload in self._items:
            self.offsets[label] = rel
            rel += self._cell_size(payload)
        for index, position, target in self._patches:
            struct.pack_into(str("<i"), self._items[index][1], position,
                             self.offsets[target])
        out = b""
        for label, payload in self._items:
            size = self._cell_size(payload)
            out += struct.pack(str("<i"), -size) + bytes(payload)
            out += b"\x00" * (size - 4 - len(payload))
        return out, rel


def nk(name, flags):
    body = b"nk"
    body += struct.pack(str("<H"), flags)
    body += struct.pack(str("<Q"), 0)   # timestamp
    body += struct.pack(str("<I"), 0)   # access bits
    body += struct.pack(str("<i"), -1)  # 0x10 parent, patched later
    body += struct.pack(str("<I"), 0)   # 0x14 subkey count, patched later
    body += struct.pack(str("<I"), 0)   # 0x18 volatile subkey count
    body += struct.pack(str("<i"), -1)  # 0x1C subkey list, patched later
    body += struct.pack(str("<i"), -1)  # 0x20 volatile subkey list
    body += struct.pack(str("<I"), 0)   # 0x24 values count, patched later
    body += struct.pack(str("<i"), -1)  # 0x28 values list, patched later
    body += struct.pack(str("<i"), -1)  # 0x2C sk record
    body += struct.pack(str("<i"), -1)  # 0x30 class name
    body += b"\x00" * 20                # 0x34..0x47 largest sizes, workvar
    encoded = name.encode("ascii")
    body += struct.pack(str("<H"), len(encoded))  # 0x48 name length
    body += struct.pack(str("<H"), 0)             # 0x4A class name length
    body += encoded                               # 0x4C name
    return body


def lf(count):
    return b"lf" + struct.pack(str("<H"), count) + b"\x00" * (8 * count)


def vk(name, data_type, data_length):
    encoded = name.encode("ascii")
    body = b"vk"
    body += struct.pack(str("<H"), len(encoded))
    body += struct.pack(str("<I"), data_length)
    body += struct.pack(str("<i"), -1)  # 0x08 data offset, patched later
    body += struct.pack(str("<I"), data_type)
    body += struct.pack(str("<H"), 1)   # ASCII name flag
    body += struct.pack(str("<H"), 0)
    body += encoded
    return body


def sz_data(text):
    return text.encode("utf-16le") + b"\x00\x00"


def link_data(target):
    return target.encode("utf-16le") + b"\x00\x00"


def nk_label(path):
    return "nk:" + path


def add_key(layout, parent_path, name, flags, values, subkey_paths):
    """Add an NK cell plus its LF subkey list and value cells.

    `values` is a list of (value name, data type, raw data) tuples.
    `subkey_paths` are key paths of other NK cells added to the same layout.
    Returns the label of the new NK cell.
    """
    path = (parent_path + "\\" if parent_path else "") + name
    label = nk_label(path)
    nk_index = layout.add(label, nk(name, flags))

    if parent_path is not None:
        layout.patch(nk_index, 0x10, nk_label(parent_path))

    if subkey_paths:
        lf_index = layout.add(label + ":lf", lf(len(subkey_paths)))
        for position, subkey in enumerate(subkey_paths):
            layout.patch(lf_index, 0x4 + 8 * position, nk_label(subkey))
        struct.pack_into(str("<I"), layout._items[nk_index][1], 0x14,
                         len(subkey_paths))
        layout.patch(nk_index, 0x1C, layout._items[lf_index][0])

    if values:
        vk_labels = []
        for value_name, data_type, raw in values:
            vk_label = label + ":vk:" + value_name
            data_label = label + ":data:" + value_name
            vk_index = layout.add(vk_label, vk(value_name, data_type, len(raw)))
            layout.add(data_label, raw)
            layout.patch(vk_index, 0x08, data_label)
            vk_labels.append(vk_label)
        list_payload = b"\x00" * (4 * len(vk_labels))
        list_index = layout.add(label + ":values", list_payload)
        for position, vk_label in enumerate(vk_labels):
            layout.patch(list_index, 4 * position, vk_label)
        struct.pack_into(str("<I"), layout._items[nk_index][1], 0x24,
                         len(vk_labels))
        layout.patch(nk_index, 0x28, layout._items[list_index][0])

    return label


def regf(hive_name, root_rel, hbins_size):
    header = bytearray(REGF_SIZE)
    struct.pack_into(str("<I"), header, 0x00, 0x66676572)  # "regf"
    struct.pack_into(str("<I"), header, 0x04, 1)           # sequence 1
    struct.pack_into(str("<I"), header, 0x08, 1)           # sequence 2
    struct.pack_into(str("<I"), header, 0x14, 1)           # major version
    struct.pack_into(str("<I"), header, 0x18, 3)           # minor version
    struct.pack_into(str("<I"), header, 0x1C, 0)           # primary file
    struct.pack_into(str("<I"), header, 0x20, 1)           # file format
    struct.pack_into(str("<I"), header, 0x24, root_rel)    # root cell
    struct.pack_into(str("<I"), header, 0x28, hbins_size)  # hbins size
    struct.pack_into(str("<I"), header, 0x2C, 1)           # clustering
    encoded = hive_name.encode("utf-16le")[:64]
    header[0x30:0x30 + len(encoded)] = encoded
    xsum = 0
    for i in range(0, 0x1FC, 4):
        xsum ^= struct.unpack_from(str("<I"), header, i)[0]
    if xsum == 0:
        xsum = 1
    if xsum == 0xFFFFFFFF:
        xsum = 0xFFFFFFFE
    struct.pack_into(str("<I"), header, 0x1FC, xsum)
    return bytes(header)


def hive(hive_name, root_label, layout):
    cells, end_rel = layout.render()
    if end_rel > HBIN_SIZE:
        raise ValueError("cells do not fit in one HBIN")
    hbin = bytearray(HBIN_SIZE)
    struct.pack_into(str("<I"), hbin, 0x00, 0x6E696268)  # "hbin"
    struct.pack_into(str("<I"), hbin, 0x04, 0)           # first hbin
    struct.pack_into(str("<I"), hbin, 0x08, HBIN_SIZE)
    hbin[FIRST_CELL_REL:FIRST_CELL_REL + len(cells)] = cells
    free_rel = FIRST_CELL_REL + len(cells)
    struct.pack_into(str("<i"), hbin, free_rel, HBIN_SIZE - free_rel)
    return regf(hive_name, layout.offsets[root_label], HBIN_SIZE) + bytes(hbin)


def build_source():
    layout = Layout()
    add_key(layout, None, "SOURCE", NK_ROOT_FLAGS, [],
            ["SOURCE\\Link", "SOURCE\\TARGET"])
    add_key(layout, "SOURCE", "Link", NK_FLAGS,
            [("Next", REG_LINK, link_data("TARGET\\Link"))], [])
    add_key(layout, "SOURCE", "TARGET", NK_FLAGS, [],
            ["SOURCE\\TARGET\\Link"])
    add_key(layout, "SOURCE\\TARGET", "Link", NK_FLAGS,
            [("Next", REG_SZ, sz_data("wrong-value-from-current-host"))], [])
    return hive("\\??\\C:\\Cases\\source.hive", nk_label("SOURCE"), layout)


def build_target_a():
    layout = Layout()
    add_key(layout, None, "TARGET", NK_ROOT_FLAGS, [], ["TARGET\\Link"])
    add_key(layout, "TARGET", "Link", NK_FLAGS,
            [("Next", REG_SZ, sz_data("final-value-from-target-a"))], [])
    return hive("\\??\\C:\\Windows\\config\\TARGET",
                nk_label("TARGET"), layout)


def build_target_b():
    layout = Layout()
    add_key(layout, None, "TARGET", NK_ROOT_FLAGS, [], ["TARGET\\Link"])
    add_key(layout, "TARGET", "Link", NK_FLAGS,
            [("Next", REG_LINK, link_data("SOURCE\\Link"))], [])
    return hive("\\??\\C:\\Windows\\config\\TARGET",
                nk_label("TARGET"), layout)


def main():
    for filename, builder in (("source.hive", build_source),
                              ("target-a.hive", build_target_a),
                              ("target-b.hive", build_target_b)):
        blob = builder()
        path = os.path.join(HERE, filename)
        with open(path, "wb") as f:
            f.write(blob)
        print("%s  %d bytes  sha256:%s" % (
            filename, len(blob), hashlib.sha256(blob).hexdigest()))


if __name__ == "__main__":
    main()
