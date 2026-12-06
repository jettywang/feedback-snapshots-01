#!/usr/bin/python
# -*- coding: utf-8 -*-
"""In-memory builder for minimal but valid Windows registry hives.

The hives produced here contain only synthetic headers and generated cells;
none contains data collected from a Windows installation.  They exercise batch
key lookup against deterministic trees, including a multi-level RI -> LH
subkey list, without depending on any external hive-writing tool.

Self contained (struct only) so the tests run anywhere the pure-python
Registry package runs.
"""
import io
import struct

HBIN_BASE = 0x1000          # first HBIN always starts one page into the file
HBIN_SIZE = 0x1000          # hbins are whole pages
CELL_ALIGN = 8


def _pad8(length):
    return (length + CELL_ALIGN - 1) & ~(CELL_ALIGN - 1)


class CellStore(object):
    """Lays out HBIN cells, spilling into additional 0x1000-byte HBINs.

    Offsets handed back to callers are relative to the start of the first HBIN
    (the same convention used by every cell pointer in a hive).
    """

    def __init__(self):
        self._chunks = [bytearray(b"\x00" * 0x20)]  # first HBIN's header
        self._hbin_count = 1

    def alloc(self, data):
        cell_size = _pad8(len(data) + 4)
        chunk = self._chunks[-1]
        if len(chunk) + cell_size > HBIN_SIZE:
            self._chunks.append(bytearray(b"\x00" * 0x20))
            self._hbin_count += 1
            chunk = self._chunks[-1]

        hbin_index = self._hbin_count - 1
        offset_in_hbin = len(chunk)
        cell = struct.pack("<i", -cell_size) + data
        cell += b"\x00" * (cell_size - len(cell))
        chunk.extend(cell)
        return hbin_index * HBIN_SIZE + offset_in_hbin

    def patch_dword(self, cell_relative, field_offset, value):
        """Write a DWORD into an NK record field after allocation.

        `cell_relative` points at the cell size field; the record begins four
        bytes later.
        """
        hbin_index, offset_in_hbin = divmod(cell_relative, HBIN_SIZE)
        struct.pack_into("<I", self._chunks[hbin_index],
                         offset_in_hbin + 4 + field_offset, value)

    def total_hbin_size(self):
        return self._hbin_count * HBIN_SIZE

    def render(self, root_cell_relative):
        header = bytearray(HBIN_BASE)
        header[0x0:0x4] = b"regf"
        struct.pack_into("<I", header, 0x24, root_cell_relative)
        struct.pack_into("<I", header, 0x28, self.total_hbin_size())
        struct.pack_into("<I", header, 0x2C, 1)  # clustering factor

        out = bytearray()
        out.extend(header)
        for index, chunk in enumerate(self._chunks):
            hbin = bytearray(HBIN_SIZE)
            # chunk already holds the 0x20-byte HBIN header plus its cells, so
            # copy it first; any field written below then patches the header.
            hbin[0:len(chunk)] = chunk
            hbin[0x0:0x4] = b"hbin"
            struct.pack_into("<I", hbin, 0x4, index * HBIN_SIZE)
            struct.pack_into("<I", hbin, 0x8, HBIN_SIZE)
            if len(chunk) < HBIN_SIZE:
                struct.pack_into("<i", hbin, len(chunk), HBIN_SIZE - len(chunk))
            out.extend(hbin)
        return bytes(out)


def _subkey_list(store, child_cells):
    """Build an LH list, or an RI list pointing at two LH lists for big sets.

    Splitting past four children deliberately produces the multi-level
    RI -> LH arrangement found in real hives.
    """

    def lh(offsets):
        body = b"lh" + struct.pack("<H", len(offsets))
        for off in offsets:
            body += struct.pack("<II", off, 0)  # pointer + name hash (unused)
        return store.alloc(body)

    if len(child_cells) <= 4:
        return lh(child_cells)

    list_offsets = [lh(child_cells[0::2]), lh(child_cells[1::2])]
    body = b"ri" + struct.pack("<H", len(list_offsets))
    for off in list_offsets:
        body += struct.pack("<I", off)
    return store.alloc(body)


def _build_node(store, node, parent_cell, is_root):
    """Allocate one key and its subtree; return the key's cell offset.

    Children are allocated first (post-order) so this key's subkey list can
    reference them and each child can be patched to point back at this parent.

    `node`: {"name": str, "values": [(name, type, raw_bytes)],
             "children": [node, ...]}
    """
    child_cells = [
        _build_node(store, child, None, False)
        for child in node.get("children", [])
    ]

    vk_cells = []
    for value_name, value_type, raw in node.get("values", []):
        data_cell = store.alloc(raw)
        name_encoded = value_name.encode("utf-16le")
        vk = bytearray(0x14 + len(name_encoded))
        vk[0x0:0x2] = b"vk"
        struct.pack_into("<H", vk, 0x2, len(name_encoded))   # name length
        struct.pack_into("<I", vk, 0x4, len(raw))            # data length
        struct.pack_into("<I", vk, 0x8, data_cell)
        struct.pack_into("<I", vk, 0xC, value_type)
        struct.pack_into("<H", vk, 0x10, 0)                  # flags (UTF-16)
        vk[0x14:] = name_encoded
        vk_cells.append(store.alloc(bytes(vk)))

    value_list_cell = 0xFFFFFFFF
    if vk_cells:
        value_list_cell = store.alloc(
            b"".join(struct.pack("<I", off) for off in vk_cells))

    subkey_list_cell = 0xFFFFFFFF
    if child_cells:
        subkey_list_cell = _subkey_list(store, child_cells)

    name_utf16 = node["name"].encode("utf-16le")
    nk = bytearray(0x4C + len(name_utf16))
    nk[0x0:0x2] = b"nk"
    # Root flag (0x4) marks the hive root; do NOT set 0x20, which would tell
    # the parser the name is ASCII rather than UTF-16.
    struct.pack_into("<H", nk, 0x2, 0x4 if is_root else 0x0)
    struct.pack_into("<I", nk, 0x10, parent_cell or 0)     # parent cell
    struct.pack_into("<I", nk, 0x14, len(child_cells))     # subkey count
    struct.pack_into("<I", nk, 0x18, 0)                    # volatile count
    struct.pack_into("<I", nk, 0x1C, subkey_list_cell)
    struct.pack_into("<I", nk, 0x24, len(vk_cells))        # value count
    struct.pack_into("<I", nk, 0x28, value_list_cell)
    struct.pack_into("<H", nk, 0x48, len(name_utf16))
    nk[0x4C:] = name_utf16
    nk_cell = store.alloc(bytes(nk))

    for child_cell in child_cells:
        store.patch_dword(child_cell, 0x10, nk_cell)

    return nk_cell


def build_hive(root_node):
    """Render a key tree into a seekable BytesIO hive."""
    store = CellStore()
    root_cell = _build_node(store, root_node, 0, True)
    return io.BytesIO(store.render(root_cell))
