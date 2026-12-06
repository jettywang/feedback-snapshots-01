#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""Minimal, deterministic Windows Registry hive builder for baseline checks.

The shipped ``Registry`` package is a read-only parser, so the offline
baseline tests need small but *real* hive files to exercise
``Registry.open`` / ``RegistryKey.value`` / ``RegistryValue.value`` end to
end.  This helper writes a single-``hbin`` hive (8 KiB) using the subset of
the on-disk format that python-registry traverses:

* ``regf`` header at offset 0 (4 KiB), root cell pointer at 0x24;
* one ``hbin`` block at 0x1000 (4 KiB) with 8-byte aligned cells;
* ``nk`` key records with ASCII names, ``li`` subkey lists and value lists
  containing ``vk`` records;
* ``RegDWord`` values encoded inline (data length ``0x80000004``);
* ``RegSZ`` values stored in data cells, plus the inline high-bit encoding
  for an empty string (the parser decodes that to ``""``).

The builder is intentionally small: it supports the value kinds used by the
baseline scenario and is not a general registry writer.
"""

from __future__ import annotations

import struct
from typing import Any, Mapping, Optional, Tuple

REGF_SIZE = 0x1000
HBIN_SIZE = 0x1000
HBIN_OFFSET = REGF_SIZE
FIRST_CELL_REL = 0x20

REG_SZ = 0x0001
REG_DWORD = 0x0004


class HiveBuilder(object):
    """Lays out one hbin image and serializes a small key tree."""

    def __init__(self, root_name: str = "BASECHECK") -> None:
        self.root_name = root_name
        self._hbin = bytearray(HBIN_SIZE)
        self._cursor = FIRST_CELL_REL
        self._write_hbin_header()

    def _write_hbin_header(self) -> None:
        image = self._hbin
        image[0:4] = b"hbin"
        struct.pack_into("<I", image, 0x04, 0)  # this hbin is the first one
        struct.pack_into("<I", image, 0x08, HBIN_SIZE)  # also next-hbin rel

    def _alloc_cell(self, payload: bytes) -> int:
        """Allocate an 8-byte aligned cell; return its hbin-relative offset.

        The stored size is negative and counts the size dword plus the
        payload, padded to an 8-byte boundary (matching real hives).
        """
        rel = self._cursor
        total = (4 + len(payload) + 7) & ~7
        if rel + total > HBIN_SIZE:
            raise OverflowError("baseline hive builder ran out of hbin space")
        struct.pack_into("<i", self._hbin, rel, -total)
        self._hbin[rel + 4:rel + 4 + len(payload)] = payload
        self._cursor = rel + total
        return rel

    # -- value records -------------------------------------------------

    def _build_value(self, name: str, kind: str, data: Any) -> int:
        """Build a VK cell (and, when needed, its data cell).

        Returns the hbin-relative offset of the VK *cell* (size field).
        """
        name_bytes = name.encode("ascii")
        name_len = len(name_bytes)
        vk_fixed = bytearray(0x14)
        vk_fixed[0:2] = b"vk"
        struct.pack_into("<H", vk_fixed, 0x02, name_len)

        if kind == "dword":
            value = int(data) & 0xFFFFFFFF
            # Inline DWORD: the length carries the high-bit inline marker and
            # the four value bytes live in the data-offset field at 0x08.
            struct.pack_into("<I", vk_fixed, 0x04, 0x80000004)
            struct.pack_into("<I", vk_fixed, 0x08, value)
            struct.pack_into("<I", vk_fixed, 0x0C, REG_DWORD)
            struct.pack_into("<H", vk_fixed, 0x10, 0x0001)  # ASCII name
            payload = bytes(vk_fixed) + name_bytes
            return self._alloc_cell(payload)

        if kind == "sz":
            text = "" if data is None else str(data)
            struct.pack_into("<I", vk_fixed, 0x0C, REG_SZ)
            struct.pack_into("<H", vk_fixed, 0x10, 0x0001)  # ASCII name
            if len(text) == 0:
                # Empty RegSZ: use the inline convention the parser's
                # RegSZ branch understands (high-bit length + 4 zero bytes).
                struct.pack_into("<I", vk_fixed, 0x04, 0x80000000 | 2)
                struct.pack_into("<I", vk_fixed, 0x08, 0)
            else:
                # Include the UTF-16 NUL terminator like a real RegSZ record;
                # its byte length stays >= 5 so the parser resolves the data
                # cell offset instead of the short-data inline heuristic.
                raw = (text + "\x00").encode("utf-16-le")
                data_rel = self._alloc_cell(raw)
                struct.pack_into("<I", vk_fixed, 0x04, len(raw))
                struct.pack_into("<I", vk_fixed, 0x08, data_rel)
            payload = bytes(vk_fixed) + name_bytes
            return self._alloc_cell(payload)

        raise ValueError("unsupported baseline hive value kind: %r" % (kind,))

    def _build_value_list(self, values: Mapping[str, Tuple[str, Any]]) -> Optional[int]:
        if not values:
            return None
        offsets = bytearray()
        for name, (kind, data) in values.items():
            vk_rel = self._build_value(name, kind, data)
            offsets += struct.pack("<I", vk_rel)
        return self._alloc_cell(bytes(offsets))

    def _build_subkey_list(self, children: Mapping[str, "KeySpec"], parent_rel: int) -> Optional[int]:
        if not children:
            return None
        nk_rels = []
        for child_name, child_spec in children.items():
            nk_rels.append(self._build_nk(child_name, child_spec, parent_rel))
        list_payload = bytearray(b"li\x00\x00")
        struct.pack_into("<H", list_payload, 0x02, len(nk_rels))
        for nk_rel in nk_rels:
            list_payload += struct.pack("<I", nk_rel)
        return self._alloc_cell(bytes(list_payload))

    # -- key records ---------------------------------------------------

    def _build_nk(self, name: str, spec: "KeySpec", parent_rel: int,
                  is_root: bool = False) -> int:
        name_bytes = name.encode("ascii")
        # Reserve the NK cell first so descendant records can point at it as
        # their parent; the record body is serialized after the children.
        record_len = 0x4C + len(name_bytes)
        cell_total = (4 + record_len + 7) & ~7
        nk_rel = self._cursor
        self._cursor += cell_total
        struct.pack_into("<i", self._hbin, nk_rel, -cell_total)

        values = spec.get("values", {})
        children = spec.get("subkeys", {})

        value_list_rel = self._build_value_list(values)
        subkey_list_rel = self._build_subkey_list(children, nk_rel)

        nk = bytearray(record_len)
        nk[0:2] = b"nk"
        flags = 0x0020  # ASCII key name
        if is_root:
            flags |= 0x0004  # NK root flag
        struct.pack_into("<H", nk, 0x02, flags)
        struct.pack_into("<Q", nk, 0x04, 0)  # timestamp
        struct.pack_into("<I", nk, 0x0C, 0)  # access bits
        if is_root:
            struct.pack_into("<I", nk, 0x10, 0xFFFFFFFF)
        else:
            struct.pack_into("<I", nk, 0x10, parent_rel)
        struct.pack_into("<I", nk, 0x14, len(children))
        struct.pack_into("<I", nk, 0x18, 0)  # volatile subkeys
        struct.pack_into("<I", nk, 0x1C, subkey_list_rel if subkey_list_rel is not None else 0xFFFFFFFF)
        struct.pack_into("<I", nk, 0x20, 0xFFFFFFFF)  # volatile subkey list
        struct.pack_into("<I", nk, 0x24, len(values))
        struct.pack_into("<I", nk, 0x28, value_list_rel if value_list_rel is not None else 0xFFFFFFFF)
        struct.pack_into("<I", nk, 0x2C, 0xFFFFFFFF)  # security record
        struct.pack_into("<I", nk, 0x30, 0xFFFFFFFF)  # class name offset
        struct.pack_into("<H", nk, 0x48, len(name_bytes))
        struct.pack_into("<H", nk, 0x4A, 0)  # class name length
        nk[0x4C:0x4C + len(name_bytes)] = name_bytes

        self._hbin[nk_rel + 4:nk_rel + 4 + record_len] = nk
        return nk_rel

    # -- top level -----------------------------------------------------

    def build(self, tree: Mapping[str, Any]) -> bytes:
        """Serialize ``tree`` whose single top-level key is the root NK.

        The mapping is ``{root_name: KeySpec}``; the root name defaults to
        the builder's ``root_name`` when the tree uses the sentinel key
        ``"__root__"``.
        """
        if len(tree) != 1:
            raise ValueError("tree must contain exactly one root entry")
        root_name, root_spec = next(iter(tree.items()))
        if root_name == "__root__":
            root_name = self.root_name
        root_rel = self._build_nk(root_name, root_spec, 0, is_root=True)
        if root_rel != FIRST_CELL_REL:
            raise RuntimeError("root cell must be the first cell at 0x20")

        regf = bytearray(REGF_SIZE)
        regf[0:4] = b"regf"
        struct.pack_into("<I", regf, 0x04, 1)  # sequence 1
        struct.pack_into("<I", regf, 0x08, 1)  # sequence 2
        struct.pack_into("<I", regf, 0x14, 1)  # major version
        struct.pack_into("<I", regf, 0x18, 3)  # minor version
        struct.pack_into("<I", regf, 0x1C, 0)  # primary file
        struct.pack_into("<I", regf, 0x20, 1)  # file format
        struct.pack_into("<I", regf, 0x24, root_rel)  # root cell (hbin-rel)
        struct.pack_into("<I", regf, 0x28, HBIN_SIZE)  # hbin area size
        struct.pack_into("<I", regf, 0x2C, 1)  # clustering factor
        hive_name = self.root_name.encode("utf-16-le")[:64]
        regf[0x30:0x30 + len(hive_name)] = hive_name
        checksum = self._regf_checksum(regf)
        struct.pack_into("<I", regf, 0x1FC, checksum)
        return bytes(regf) + bytes(self._hbin)

    @staticmethod
    def _regf_checksum(regf: bytearray) -> int:
        xsum = 0
        for idx in range(0x00, 0x1FC, 0x4):
            xsum ^= struct.unpack_from("<I", regf, idx)[0]
        xsum &= 0xFFFFFFFF
        if xsum == 0:
            return 1
        if xsum == 0xFFFFFFFF:
            return 0xFFFFFFFE
        return xsum


KeySpec = Mapping[str, Any]


def build_hive_bytes(tree: Mapping[str, Any], root_name: str = "BASECHECK") -> bytes:
    return HiveBuilder(root_name=root_name).build(tree)


def write_hive_file(path: str, tree: Mapping[str, Any], root_name: str = "BASECHECK") -> str:
    data = build_hive_bytes(tree, root_name=root_name)
    with open(path, "wb") as handle:
        handle.write(data)
    return path
