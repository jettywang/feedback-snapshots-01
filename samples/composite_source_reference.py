#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""Field-level source references for AppData composite settings.

Demonstrates the optional structured reference API added to
``Registry.SettingsParse`` on the normal two-layer local sample shipped under
``testing/reg_samples/appdata_composite/``:

* the outer and inner layers both contain an item named ``Name``;
* adjacent record lengths produce ordinary 8-byte alignment padding, which is
  reported separately and never included in a value byte range;
* the two same-named items are addressed by their full hierarchy path and
  yield two independent byte intervals in the original value;
* when a layer is treated as unauthorized and not expanded, a fresh walk of
  the original input still confirms whether the cited range is located;
* allowed sub-items are re-acquired from the original bytes, and missing
  identities are distinguished from unparseable parts.

The historical ``Registry.Value.value()`` dictionary representation is used
unchanged for the default view.

Examples
--------
::

    python samples/composite_source_reference.py
    python samples/composite_source_reference.py --json
    python samples/composite_source_reference.py \\
        testing/reg_samples/appdata_composite/two_layer_composite.bin --stream
    python samples/composite_source_reference.py <settings.hive> --value Settings
"""
from __future__ import print_function

import argparse
import io
import json
import os
import struct
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_ROOT)

from Registry import Registry
from Registry import SettingsParse

DEFAULT_HIVE = os.path.join(
    REPO_ROOT, "testing", "reg_samples", "appdata_composite",
    "acceptance-settings.hive")
DEFAULT_BIN = os.path.join(
    REPO_ROOT, "testing", "reg_samples", "appdata_composite",
    "two_layer_composite.bin")

OUTER_NAME_PATH = ("Name",)
INNER_NAME_PATH = ("Profile", "Name")
ALLOWED_PATHS = [OUTER_NAME_PATH, INNER_NAME_PATH]


def load_composite_bytes(args):
    """Return ``(stream_bytes, registry_value_or_none, raw_value_bytes)``."""
    if args.stream:
        with open(args.path, "rb") as handle:
            return handle.read(), None, None

    hive_path = args.path or DEFAULT_HIVE
    with open(hive_path, "rb") as handle:
        registry = Registry.Registry(io.BytesIO(handle.read()))
    value_name = args.value or "Settings"
    value = registry.root().value(value_name)
    # The registry value is the composite stream plus the 8-byte settings
    # timestamp trailer; the report frame is the composite stream itself.
    raw = value.raw_data()
    stream = raw[:-8] if value._vkrecord.has_timestamp() else raw
    return stream, value, raw


def print_section(title):
    print("")
    print("== %s ==" % title)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", nargs="?", help="hive file or composite .bin")
    parser.add_argument("--stream", action="store_true",
                        help="treat path as a raw composite stream (.bin)")
    parser.add_argument("--value", default=None,
                        help="registry value name holding the composite")
    parser.add_argument("--json", action="store_true",
                        help="print the evidence report as JSON")
    args = parser.parse_args(argv)

    stream, value, raw = load_composite_bytes(args)

    # 1) The legacy dictionary call keeps its existing representation.
    legacy = SettingsParse.ParseAppDataCompositeStream(stream)
    if args.json:
        report = SettingsParse.ParseAppDataCompositeStreamWithReferences(
            stream, registry_type=value.value_type() if value else None)
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2,
                         default=str))
        return 0

    print_section("legacy dictionary view (unchanged API)")
    print(json.dumps(legacy, ensure_ascii=False, indent=2, default=str))
    if value is not None:
        print("Registry.Value.value() == stream dictionary: %s" %
              (value.value() == legacy))

    # 2) Structured references preserve hierarchy, type, order and ranges.
    report = SettingsParse.ParseAppDataCompositeStreamWithReferences(
        stream, registry_type=value.value_type() if value else None)
    print_section("structured source report")
    print(report.render())

    print_section("same-name items at two independent locations")
    for path in (OUTER_NAME_PATH, INNER_NAME_PATH):
        ref = report.locate(path)
        print("path %s -> %s #%d type=%s range=[%d,%d) bytes=%r" % (
            "/".join(path), ref.type_name, ref.index, ref.type_name,
            ref.value_range.start, ref.value_range.end,
            ref.value_range.read(stream)))
    outer_ref = report.locate(OUTER_NAME_PATH)
    inner_ref = report.locate(INNER_NAME_PATH)
    print("two distinct ranges: %s" %
          (outer_ref.value_range != inner_ref.value_range))
    print("padding ranges excluded from values: %s" %
          ([(r.start, r.end) for r in report.padding_ranges],))

    # 3) Restricted policy: the inner container is not authorized as a whole,
    #    yet its named child range is still located in the original bytes.
    print_section("restricted view (only the two Name identities allowed)")
    restricted = SettingsParse.ParseAppDataCompositeStreamWithReferences(
        stream, allowed_paths=ALLOWED_PATHS)
    profile = restricted.locate(("Profile",))
    inner_allowed = restricted.locate(INNER_NAME_PATH)
    print("Profile container: status=%s authorized=%s value=%s "
          "container-range=[%d,%d)" % (
              profile.status, profile.authorized,
              "<withheld>" if profile.value is None else profile.value,
              profile.value_range.start, profile.value_range.end))
    print("Profile/Name: status=%s authorized=%s value=%r range=[%d,%d)" % (
        inner_allowed.status, inner_allowed.authorized, inner_allowed.value,
        inner_allowed.value_range.start, inner_allowed.value_range.end))

    # Location-only re-walk from the original input without an allowance.
    location = SettingsParse.locate_composite_path(
        stream, INNER_NAME_PATH, allowed_paths=[OUTER_NAME_PATH])
    print("location-only re-check of Profile/Name under another policy: "
          "status=%s located=%s value=%s range bytes match original=%s" % (
              location.status, location.found,
              "<withheld>" if location.reference.value is None
              else location.reference.value,
              location.range.read(stream) ==
              report.locate(INNER_NAME_PATH).value_range.read(stream)))

    # 4) Re-acquire allowed sub-items from the original input; missing and
    #    unparseable outcomes stay separate.
    print_section("re-acquire allowed sub-items from original input")
    extraction = SettingsParse.extract_allowed_composite_items(
        stream, ALLOWED_PATHS + [("Profile", "DoesNotExist")])
    print("obtained paths: %s" % extraction.to_dict()["obtained"])
    print("missing paths: %s" % extraction.missing_paths)

    # Corrupt the Tags record's declared length field (first header dword)
    # so the layer framing is impossible; this must be reported as
    # unparseable, not as a missing item.
    tags_record_start = report.locate(("Profile", "Tags")).record_range.start
    corrupted = bytearray(stream)
    struct.pack_into("<I", corrupted, tags_record_start, 1)
    bad_location = SettingsParse.locate_composite_path(
        bytes(corrupted), ("Profile", "Tags"))
    missing_location = SettingsParse.locate_composite_path(
        stream, ("Profile", "DoesNotExist"))
    print("corrupted Tags -> status=%s (unparseable=%s); absent name -> "
          "status=%s (missing=%s)" % (
              bad_location.status, bad_location.is_unparseable,
              missing_location.status, missing_location.is_missing))

    return 0


if __name__ == "__main__":
    sys.exit(main())
