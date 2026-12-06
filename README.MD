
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

AppData composite settings (optional source references)
--------------------------------------------------------

AppContainer `settings.dat` values of type `RegCompositeValue` (`0x10D`)
store a serialized `ApplicationDataCompositeValue` stream parsed by
`Registry.SettingsParse.ParseAppDataCompositeStream`, which keeps returning
the historical plain dictionary.  For field-level forensic review an optional
structured evidence view is available:

    from Registry import Registry
    from Registry import SettingsParse

    reg = Registry.Registry("settings.dat")
    value = reg.root().value("SomeComposite")   # a 0x10D value
    report = value.composite_source_report()

    # Full hierarchy, original in-stream type, sibling order and the exact
    # half-open byte interval inside the composite value:
    inner = report.locate(("Profile", "Name"))
    print(inner.path, inner.type_name, inner.path_indices,
          inner.value_range.start, inner.value_range.end)
    print(inner.value_range.read(value.raw_data()))  # original bytes

The same-named `Name` items of an outer and an inner layer are two distinct
references (`("Name",)` and `("Profile", "Name")`) with disjoint ranges.
Alignment padding after a record is reported as a separate
`SourceRange(kind="padding")` and is never part of a leaf value range.

An allowlist of full path identities gates value disclosure while structural
location and ranges are still derived from the original bytes:

    report = value.composite_source_report(
        allowed_paths=[("Profile", "Name")])
    # Unauthorized containers are status "restricted" with value=None but
    # their ranges remain provable.

`SettingsParse.locate_composite_path(buf, path)` re-walks the original input
for one identity and returns a `CompositeLocation` with status `ok`,
`restricted`, `missing`, `unparseable` or `truncated`;
`SettingsParse.extract_allowed_composite_items(buf, paths)` re-acquires the
permitted sub-items with one location per request.  A runnable two-layer
sample and its tests live in `samples/composite_source_reference.py`,
`tests/composite_fixture.py` and
`tests/test_composite_source_references.py`, with committed fixtures under
`testing/reg_samples/appdata_composite/`.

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
