#!/usr/bin/python
# -*- coding: utf-8 -*-
"""Deterministic two-layer AppData composite sample for source-reference tests.

The canonical sample is a *normal* two-layer ApplicationDataCompositeValue
stream (the kind stored in AppContainer ``settings.dat`` registry values of
type ``RegCompositeValue`` / ``0x10D``):

* the outer layer lists, in order, ``AppName`` (string), ``LaunchCount``
  (uint32), ``Name`` (string), the nested composite ``Profile`` and
  ``SchemaVersion`` (uint16);
* the inner ``Profile`` layer lists ``Name`` (string, the same field name as
  the outer item), ``Enabled`` (boolean), ``Threshold`` (int32) and
  ``Tags`` (string array).

Record lengths are chosen so the ordinary 8-byte alignment inserts visible
padding gaps between adjacent records at both layers.  Every layout entry
records the exact root-relative value/record/padding spans produced by the
writer; alignment padding is never part of a value span.

The module also builds a minimal but valid hive
(``acceptance-settings.hive``) whose root key holds one ASCII-named value
``Settings`` of type ``0x10D`` containing the composite stream followed by the
8-byte AppContainer timestamp trailer, so the ``Registry.Value`` integration
can be exercised end to end.

Run this module to (re)write the committed fixtures under
``testing/reg_samples/appdata_composite/``.
"""
from __future__ import print_function

import os
import struct
from datetime import datetime, timezone

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURE_DIR = os.path.join(REPO_ROOT, "testing", "reg_samples",
                           "appdata_composite")
STREAM_FIXTURE = os.path.join(FIXTURE_DIR, "two_layer_composite.bin")
HIVE_FIXTURE = os.path.join(FIXTURE_DIR, "acceptance-settings.hive")

ALIGNMENT = 8

# In-stream composite type codes (see Registry/SettingsParse.py).
T_UINT32 = 0x005
T_INT32 = 0x004
T_UINT16 = 0x003
T_BOOLEAN = 0x00B
T_UNICODE_STRING = 0x00C
T_COMPOSITE = 0x00D
T_UNICODE_STRING_ARRAY = 0x01F

REG_COMPOSITE_VALUE = 0x10D

SETTINGS_VALUE_NAME = "Settings"

OUTER_NAME_SAME = "Name"
INNER_CONTAINER_NAME = "Profile"
INNER_NAME_SAME = "Name"

OUTER_STRING = "OuterSetting"
INNER_STRING = "InnerProfile"
APP_NAME = "DemoApp"

# Fixed AppContainer timestamp trailer (FILETIME ticks for 2026-01-01 UTC).
TIMESTAMP_FILETIME = int(
    (datetime(2026, 1, 1, tzinfo=timezone.utc)
     - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds() * 10000000)


def utf16(text):
    return text.encode("utf-16-le")


def string_array(strings):
    parts = []
    for item in strings:
        encoded = utf16(item)
        parts.append(struct.pack("<I", len(encoded)) + encoded)
    return b"".join(parts)


def _encode_name_field(name):
    # Item names are UTF-16LE chars followed by one UTF-16 NUL terminator.
    return utf16(name) + b"\x00\x00"


def build_layer(items, pad_byte=b"\x00"):
    """
    Build one composite layer.

    ``items`` is an ordered sequence of ``(name, type_code, value_bytes)``.
    Returns ``(stream_bytes, layouts)`` where each layout is a dict with
    offsets local to this layer (the writer's own accounting, independent of
    the parser under test).
    """
    out = bytearray()
    layouts = []
    for order, (name, type_code, data) in enumerate(items):
        name_field = _encode_name_field(name)
        record_start = len(out)
        record_header = struct.pack(
            "<III", 12 + len(name_field) + len(data), type_code, len(name))
        out += record_header + name_field + data
        record_end = len(out)

        name_chars_start = record_start + 12
        name_chars_end = name_chars_start + len(name) * 2
        data_start = record_start + 12 + len(name_field)

        pad_length = (-record_end) % ALIGNMENT
        padding_start = record_end
        padding_end = record_end + pad_length

        layouts.append({
            "name": name,
            "type": type_code,
            "order": order,
            "record_start": record_start,
            "record_end": record_end,
            "next_start": padding_end,
            "header_start": record_start,
            "header_end": record_start + 12,
            "name_chars_start": name_chars_start,
            "name_chars_end": name_chars_end,
            "name_field_end": data_start,
            "value_start": data_start,
            "value_end": record_end,
            "value_length": len(data),
            "padding_start": padding_start,
            "padding_end": padding_end,
            "padding_length": pad_length,
        })

        if order < len(items) - 1 and pad_length:
            out += pad_byte * pad_length

    return bytes(out), layouts


def build_two_layer_sample(pad_byte=b"\x00"):
    """
    Build the canonical two-layer sample.

    Returns a dict with the root ``stream``, the ``inner_stream``, the
    8-byte ``timestamp`` trailer, the full registry ``raw_value`` and a
    ``layout`` mapping full path tuples to root-absolute span dicts.
    """
    inner_items = [
        (INNER_NAME_SAME, T_UNICODE_STRING, utf16(INNER_STRING)),
        ("Enabled", T_BOOLEAN, b"\x01"),
        ("Threshold", T_INT32, struct.pack("<i", -7)),
        ("Tags", T_UNICODE_STRING_ARRAY, string_array(["a", "bb"])),
    ]
    inner_stream, inner_layouts = build_layer(inner_items, pad_byte=pad_byte)

    outer_items = [
        ("AppName", T_UNICODE_STRING, utf16(APP_NAME)),
        ("LaunchCount", T_UINT32, struct.pack("<I", 3)),
        (OUTER_NAME_SAME, T_UNICODE_STRING, utf16(OUTER_STRING)),
        (INNER_CONTAINER_NAME, T_COMPOSITE, inner_stream),
        ("SchemaVersion", T_UINT16, struct.pack("<H", 12)),
    ]
    outer_stream, outer_layouts = build_layer(outer_items, pad_byte=pad_byte)

    layout = {}
    padding_ranges = []
    for item in outer_layouts:
        path = (item["name"],)
        root_item = dict(item)
        root_item["path"] = path
        layout[path] = root_item
        # Padding bytes are only emitted between adjacent records; the
        # alignment jump after the final record is not part of the stream.
        if item["padding_length"] and item["order"] < len(outer_items) - 1:
            padding_ranges.append((item["padding_start"], item["padding_end"]))

    profile = layout[(INNER_CONTAINER_NAME,)]
    inner_base = profile["value_start"]
    for item in inner_layouts:
        path = (INNER_CONTAINER_NAME, item["name"])
        root_item = dict(item)
        for key in ("record_start", "record_end", "next_start",
                    "header_start", "header_end", "name_chars_start",
                    "name_chars_end", "name_field_end", "value_start",
                    "value_end", "padding_start", "padding_end"):
            root_item[key] = item[key] + inner_base
        root_item["path"] = path
        layout[path] = root_item
        if item["padding_length"] and item["order"] < len(inner_items) - 1:
            padding_ranges.append((root_item["padding_start"],
                                   root_item["padding_end"]))

    timestamp = struct.pack("<Q", TIMESTAMP_FILETIME)
    raw_value = outer_stream + timestamp

    return {
        "stream": outer_stream,
        "inner_stream": inner_stream,
        "timestamp": timestamp,
        "raw_value": raw_value,
        "layout": layout,
        "padding_ranges": padding_ranges,
        "expected_dict": {
            "AppName": APP_NAME,
            "LaunchCount": 3,
            "Name": OUTER_STRING,
            INNER_CONTAINER_NAME: {
                INNER_NAME_SAME: INNER_STRING,
                "Enabled": True,
                "Threshold": -7,
                "Tags": ["a", "bb"],
            },
            "SchemaVersion": 12,
        },
    }


# ---------------------------------------------------------------------------
# Minimal valid hive builder (single root value of type 0x10D)
# ---------------------------------------------------------------------------

HBIN_BASE = 0x1000
HBIN_SIZE = 0x2000
REGF_SIZE = 0x1000
FILE_SIZE = REGF_SIZE + HBIN_SIZE

ROOT_NK_CELL = 0x1020
ROOT_NK_TOTAL = 0x50
VALUE_LIST_CELL = 0x1070
VALUE_LIST_TOTAL = 0x10
VK_CELL = 0x1080
VK_TOTAL = 0x28
DATA_CELL = 0x1100


def _dword(buf, offset, value):
    struct.pack_into("<I", buf, offset, value & 0xFFFFFFFF)


def _word(buf, offset, value):
    struct.pack_into("<H", buf, offset, value & 0xFFFF)


def _cell_size(buf, cell_offset, total):
    # Negative allocated size whose magnitude includes the four-byte header.
    struct.pack_into("<i", buf, cell_offset, -total)


def _vk_record(buf, cell_offset, total, name, data_length, data_pointer,
               data_type=REG_COMPOSITE_VALUE, inline_data=None):
    record = cell_offset + 4
    name_bytes = name.encode("ascii")
    _cell_size(buf, cell_offset, total)
    buf[record:record + 2] = b"vk"
    _word(buf, record + 0x02, len(name_bytes))
    _dword(buf, record + 0x04, data_length)
    _dword(buf, record + 0x08, data_pointer)
    _dword(buf, record + 0x0C, data_type)
    _word(buf, record + 0x10, 0x0001)  # ASCII name
    name_offset = record + 0x14
    buf[name_offset:name_offset + len(name_bytes)] = name_bytes
    if inline_data is not None:
        field = record + 0x08
        buf[field:field + len(inline_data)] = inline_data
    return record


def build_acceptance_hive(raw_value, value_name=SETTINGS_VALUE_NAME):
    """Return deterministic minimal hive bytes carrying one composite value."""
    data_total = (4 + len(raw_value) + 7) & ~7
    if DATA_CELL + data_total > FILE_SIZE:
        raise ValueError("sample data does not fit the minimal hive layout")

    buf = bytearray(FILE_SIZE)

    # REGF block: signature, root NK pointer (HBIN-relative) and HBIN size.
    _dword(buf, 0x00, 0x66676572)                 # "regf"
    _dword(buf, 0x24, ROOT_NK_CELL - HBIN_BASE)
    _dword(buf, 0x28, HBIN_SIZE)

    # First and only HBIN.
    _dword(buf, HBIN_BASE + 0x00, 0x6E696268)     # "hbin"
    _dword(buf, HBIN_BASE + 0x04, 0)              # first HBIN relative offset
    _dword(buf, HBIN_BASE + 0x08, HBIN_SIZE)       # next-HBIN relative size

    # Root NK record with one value.
    _cell_size(buf, ROOT_NK_CELL, ROOT_NK_TOTAL)
    nk = ROOT_NK_CELL + 4
    buf[nk:nk + 2] = b"nk"
    _word(buf, nk + 0x02, 0x0004)                 # root key flag
    _dword(buf, nk + 0x24, 1)                     # values number
    _dword(buf, nk + 0x28, VALUE_LIST_CELL - HBIN_BASE)

    # Values list with one VK pointer.
    _cell_size(buf, VALUE_LIST_CELL, VALUE_LIST_TOTAL)
    values_list = VALUE_LIST_CELL + 4
    _dword(buf, values_list + 0x00, VK_CELL - HBIN_BASE)

    # The composite VK record points at the data cell.
    _vk_record(buf, VK_CELL, VK_TOTAL, value_name, len(raw_value),
               DATA_CELL - HBIN_BASE, data_type=REG_COMPOSITE_VALUE)

    # Data cell holding stream + timestamp trailer.
    _cell_size(buf, DATA_CELL, data_total)
    buf[DATA_CELL + 4:DATA_CELL + 4 + len(raw_value)] = raw_value

    return bytes(buf)


def committed_stream_path():
    return STREAM_FIXTURE


def committed_hive_path():
    return HIVE_FIXTURE


def main():
    sample = build_two_layer_sample()
    os.makedirs(FIXTURE_DIR, exist_ok=True)
    with open(STREAM_FIXTURE, "wb") as handle:
        handle.write(sample["stream"])
    hive = build_acceptance_hive(sample["raw_value"])
    with open(HIVE_FIXTURE, "wb") as handle:
        handle.write(hive)
    print("wrote %s (%d bytes)" % (STREAM_FIXTURE, len(sample["stream"])))
    print("wrote %s (%d bytes)" % (HIVE_FIXTURE, len(hive)))
    for path, item in sorted(sample["layout"].items(),
                             key=lambda kv: "/".join(kv[0])):
        print("%-28s value=[0x%04X,0x%04X) record=[0x%04X,0x%04X) pad=%d" % (
            "/".join(path), item["value_start"], item["value_end"],
            item["record_start"], item["record_end"], item["padding_length"]))


if __name__ == "__main__":
    main()
