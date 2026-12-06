#!/usr/bin/python
# -*- coding: utf-8 -*-
"""Before/after comparison for cached batch exact key lookup.

Run from the repository root:

    python testing/compare_batch_lookup.py

It builds two synthetic hives that share key names but hold different
material, reuses a local multi-level (RI -> LH) sample where present, and
interleaves successful paths, missing paths, and one recoverable read failure.
For every scenario it prints the resolved result, the number of times subkey
lists were actually enumerated, and the errors observed.
"""
from __future__ import print_function

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tests"))

from Registry import Registry
from Registry.RegistryParse import NKRecord, ParseException, RIRecord

import synthetic_hive


def sz(text):
    return (text + "\x00").encode("utf-16le")


def tree(marker):
    # Identical names/shape in both hives; only the values differ.
    return {
        "name": "CMI",
        "values": [("Marker", Registry.RegSZ, sz(marker))],
        "children": [
            {
                "name": "SOFTWARE",
                "children": [
                    {
                        "name": "Microsoft",
                        "children": [
                            {"name": "Windows",
                             "values": [("Build", Registry.RegSZ,
                                         sz(marker + "-build"))]},
                            {"name": "Office", "values": []},
                        ],
                    },
                    {"name": "Policies",
                     "children": [{"name": "System", "values": []}]},
                ] + [{"name": "Vendor%d" % i, "values": []} for i in range(5)],
            }
        ],
    }


def header(title):
    print("\n" + "=" * 72)
    print(title)
    print("=" * 72)


def describe(value):
    if isinstance(value, Registry.RegistryKey):
        return "OK   " + value.path()
    return "ERR  " + type(value).__name__ + ": " + str(value)


def naive_layer_by_layer(reg, paths):
    """The pre-optimization behaviour: find_key walks subkey() per component,
    re-expanding each parent list every time it is visited."""
    enumerations = 0
    results = {}
    for path in paths:
        key = reg.root()
        try:
            for component in path.split("\\"):
                if not component:
                    continue
                enumerations += 1
                list(key._nkrecord.subkey_list().keys())  # what subkey() does
                key = key.subkey(component)
            results[path] = key
        except Registry.RegistryKeyNotFoundException as error:
            results[path] = error
    return results, enumerations


def main():
    paths = [
        r"SOFTWARE\Microsoft\Windows",
        r"SOFTWARE\Microsoft\Office",
        r"SOFTWARE\Policies\System",
        r"SOFTWARE\Vendor2",
        r"SOFTWARE\Does\Not\Exist",       # missing
        r"SOFTWARE\Missing\Deeper",        # missing at first component
    ]

    reg_a = Registry.Registry(synthetic_hive.build_hive(tree("alpha")))
    reg_b = Registry.Registry(synthetic_hive.build_hive(tree("beta")))

    header("1. Before vs after: identical results, fewer enumerations")
    before, naive_count = naive_layer_by_layer(reg_a, paths)
    after = reg_a.open_many(paths)
    for path in paths:
        same = describe(before[path]) == describe(after[path])
        print("[%s] %-42s %s" %
              ("match" if same else "DIFF", path, describe(after[path])))
    print("\nlayer-by-layer enumerations : %d" % naive_count)
    print("cached batch enumerations    : %d" % reg_a._subkey_enumerations)

    header("2. Repeat batch does not re-enumerate any list")
    reg_a.open_many(paths)
    print("enumerations after 2nd batch : %d (unchanged)" %
          reg_a._subkey_enumerations)

    header("3. Same-named path across two different hives")
    target = r"SOFTWARE\Microsoft\Windows"
    key_a = reg_a.open_many([target])[target]
    key_b = reg_b.open_many([target])[target]
    print("hive A %s Build=%r" % (key_a.path(), key_a.value("Build").value()))
    print("hive B %s Build=%r" % (key_b.path(), key_b.value("Build").value()))
    print("hive A enumerations=%d  hive B enumerations=%d (separate caches)" %
          (reg_a._subkey_enumerations, reg_b._subkey_enumerations))
    assert key_a.value("Build").value() != key_b.value("Build").value()

    header("4. Interleaved success / missing / recoverable failure")
    reg = Registry.Registry(synthetic_hive.build_hive(tree("alpha")))
    original = NKRecord.subkey_list
    state = {"fail_once_for": "Microsoft"}

    def flaky(nkrecord):
        if nkrecord.name() == state["fail_once_for"]:
            state["fail_once_for"] = None
            raise ParseException("simulated transient unreadable subkey list")
        return original(nkrecord)

    NKRecord.subkey_list = flaky
    try:
        first = reg.open_many([
            r"SOFTWARE\Microsoft\Windows",   # hits the one-time failure
            r"SOFTWARE\Policies\System",      # succeeds in same batch
            r"SOFTWARE\NoSuchKey",            # genuinely missing
        ])
        for path, value in first.items():
            print(describe(value).ljust(50) + "<- " + path)
        cached_microsoft = reg.open("SOFTWARE").subkey(
            "Microsoft")._nkrecord.offset()
        print("\nfailed parent cached? %s (should be False)" %
              ((id(reg._buf), cached_microsoft) in reg._subkey_index_cache))

        retry = reg.open_many([
            r"SOFTWARE\Microsoft\Windows",
            r"SOFTWARE\Policies\System",
        ])
        print("\nafter the transient error clears:")
        for path, value in retry.items():
            print(describe(value).ljust(50) + "<- retry " + path)
    finally:
        NKRecord.subkey_list = original

    header("5. Local multi-level (RI -> LH) sample")
    sample = os.path.join(os.path.dirname(__file__), "reg_samples",
                          "new_log_1", "SYSTEM")
    if not os.path.exists(sample):
        print("sample not present, skipping: " + sample)
        return 0
    local = Registry.Registry(sample)

    # Discover open()-relative paths that sit beneath an RI-backed parent,
    # rather than hard-coding this particular fixture's layout.
    root_key = local.root()
    root_name = root_key.name()
    ri_paths = []
    stack = [root_key]
    while stack and len(ri_paths) < 2:
        key = stack.pop()
        try:
            if (key.subkeys_number() > 0 and
                    isinstance(key._nkrecord.subkey_list(), RIRecord)):
                child = key.subkeys()[0]
                ri_paths.append(
                    child.path().split(root_name, 1)[1].lstrip("\\"))
            stack.extend(key.subkeys())
        except Registry.RegistryParse.RegistryException:
            continue

    for path in ri_paths:
        parent = path.rsplit("\\", 1)[0]
        kind = type(local.open(parent)._nkrecord.subkey_list()).__name__
        print("parent list type for %s: %s" % (parent, kind))
    baseline = {p: local.open(p).path() for p in ri_paths}
    local.open_many(ri_paths)
    after_first = local._subkey_enumerations
    local.open_many(ri_paths)
    for path in ri_paths:
        got = local.open_many([path])[path]
        print("[%s] %s" %
              ("match" if got.path() == baseline[path] else "DIFF", got.path()))
    print("enumerations after first batch=%d, after repeat=%d" %
          (after_first, local._subkey_enumerations))
    return 0


if __name__ == "__main__":
    sys.exit(main())
