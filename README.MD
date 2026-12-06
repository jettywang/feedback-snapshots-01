
python-registry
===============

Introduction
------------
python-registry is a pure Python library that provides read-only
access to Windows NT Registry files.
These include NTUSER.DAT, userdiff, and SAM. The interface is two-fold:
a high-level interface suitable for most tasks, and a low level
set of parsing objects and methods which may be used for advanced
study of the Windows NT Registry. This library is compatible with
Windows,Linux, and MacOS, making it accessible and functional
across all major operating systems.

Usage
-----

Most users will find the `Registry.Registry` module most appropriate.
The module exposes three classes: the `Registry`, the `RegistryKey`,
and the `RegistryValue`. The `Registry` organizes parsing and access
to the Windows Registry file. The `RegistryKey` is a convenient
interface into the tree-like structure of the Windows NT Registry.
A `RegistryKey` may have children `RegistryKeys`, and may also have
values associated with it. A `RegistryValue` can be thought of as
the tuple (name, datatype, value) associated with a `RegistryKey`.
python-registry supports all major datatypes, such as `RegSZ`,
`RegDWord`, and `RegBin`.

To open a Windows Registry file, its this easy:


    import sys
    from Registry import Registry
    
    reg = Registry.Registry(sys.argv[1])


Print all keys in a Registry


    def rec(key, depth=0):
        print "\t" * depth + key.path()
    
        for subkey in key.subkeys():
            rec(subkey, depth + 1)
    
    rec(reg.root())


Find a key and print all string values


    try:
        key = reg.open("SOFTWARE\\Microsoft\\Windows\\Current Version\\Run")
    except Registry.RegistryKeyNotFoundException:
        print "Couldn't find Run key. Exiting..."
        sys.exit(-1)
    
    for value in [v for v in key.values() \
                       if v.value_type() == Registry.RegSZ or \
                          v.value_type() == Registry.RegExpandSZ]:
        print "%s: %s" % (value.name(), value.value())


Advanced users who wish to study the structure of the Windows
Registry may find the `Registry.RegistryParse` module useful.
This module implements all known structures of the Windows Registry.

Offline baseline checks
----------------------

`Registry.BaselineCheck` provides a batch entry point for offline Windows
baseline verification.  It keeps three evidence states distinct for every
`(rule, source)` pair, instead of collapsing every missing read into a
default value:

- `value_present` -- the value was located and decoded.  A RegDWord `0` and
  a RegSZ empty string `""` are real values and are never treated as missing.
- `confirmed_absent` -- the path is inside a scope the source declared as
  collected completely, the real `Registry.open`/value path was walked, and
  the record is genuinely unconfigured.  The rule's baseline `default` is
  applied (`apply_baseline_default`).
- `not_covered` -- the source's declared collection scope does not cover the
  path (for example a partial export).  A raw not-found here is not evidence
  of absence; the item is flagged `manual_review`.
- `unreadable` -- the key/value was located but the current parser failed to
  decode it (or navigation hit a parse error); the item is flagged
  `manual_review`.

Each result carries a trace of the coverage match, every `Registry.open`
attempt (with the resolved key path or exception), the value lookup and the
actual value read.  Rules are evaluated independently per source, so a
confirmed-absent conclusion from one collection is never reused for another
source with a different scope.

Python API:

    from Registry.BaselineCheck import BaselineChecker, BaselineRule, RegistryHiveSource, CoverageScope

    rules = [BaselineRule(id="telemetry", path=r"SOFTWARE\Policies\Example\Telemetry",
                          value="Level", default=3, expected=3)]
    sources = [
        RegistryHiveSource(path="full-system.hive", source_id="full",
                           coverage=CoverageScope([r"SOFTWARE\Policies"])),
        RegistryHiveSource(path="partial-export.hive", source_id="partial",
                           coverage=CoverageScope([r"SOFTWARE\Policies\Example\Settings"])),
    ]
    report = BaselineChecker(rules).check_batch(sources)
    print(report.to_json())

Declarative batch job (JSON with `rules` and `sources[].hive` /
`sources[].coverage`) can be run from the command line:

    python -m Registry.BaselineCheck job.json --output report.json
    python -m Registry.BaselineCheck job.json --fail-on-review   # exit 2 if review items exist

A self-contained scenario with two scoped offline hives and a parse-failure
double is runnable via `samples/baseline_check_demo.py`, and the acceptance
behavior is covered by `tests/test_baseline_check.py`.

Wanted
------
  - Bug reports.
  - Feedback.

python-registry was originally developed to scratch one of
the author's itches.  Now he hopes it can be of use to
someone outside of his lonely NYC apartment.


License
-------
As of version 0.2.0, python-registry is released under the Apache 2.0 license.
Before that, python-registry was released under the GPLv3.


Sources
-------
Nearly all structure definitions used in python-registry
came from one of two sources:
1) WinReg.txt, by B.H., which may be accessed at:
   http://pogostick.net/~pnh/ntpasswd/WinReg.txt
2) The Windows NT Registry File Format version 0.4, by
   Timothy D. Morgan, which may be accessed at:
   https://docs.google.com/viewer?url=http%3A%2F%2Fsentinelchicken.com%2Fdata%2FTheWindowsNTRegistryFileFormat.pdf
Copies of these resources are included in the
`documentation/` directory of the python-registry source.


The source directory for python-registry contains a `sample/`
subdirectory that contains small programs that use python-registry.
For example, `regview.py` is a read-only clone of Microsoft Window's
Regedit, implemented in a few hundred lines.
