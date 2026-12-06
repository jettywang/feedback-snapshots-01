#!/bin/python
# 
# This implements the composite value types used in settings.dat registry hive
# used to store AppContainer settings in Windows Apps aka UWP.
# 
# ApplicationDataCompositeValue class is documented here:
# https://docs.microsoft.com/en-us/uwp/api/windows.storage.applicationdatacompositevalue
#
# The internals of types, values and structures had to be reverse engineered.
#
# Copyright (c) 2019 Yogesh Khatri <yogesh@swiftforensics.com> 
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.
from __future__ import print_function
from __future__ import unicode_literals

from datetime import datetime, timedelta
from collections import namedtuple
import binascii
import struct

REG_COMPOSITE_TYPE = 0x100 
# When used in registry to denote value type, the REG_COMPOSITE_TYPE is or'd with one of the 
# values below. Example: RegUInt8 will be (REG_COMPOSITE_TYPE | RegUint8)
# In the serialized ApplicationDataCompositeValue stream, the REG_COMPOSITE_TYPE is not present.  
RegUint8 = 0x001
RegInt16 = 0x002
RegUint16 = 0x003
RegInt32 = 0x004
RegUint32 = 0x005
RegInt64 = 0x006
RegUint64 = 0x007
RegFloat = 0x008 # aka Single
RegDouble = 0x009
RegUnicodeChar = 0x00A
RegBoolean = 0x00B
RegUnicodeString = 0x00C
RegCompositeValue = 0x00D # Application Data Composite Value (Dictionary Object) 
RegDateTimeOffset = 0x00E # Date as FILETIME
RegTimeSpan = 0x00F #  Span in 100ns ticks 
RegGUID = 0x010
RegUnk111 = 0x011
RegUnk112 = 0x012
RegUnk113 = 0x013
RegBytesArray = 0x014
RegInt16Array = 0x015
RegUint16Array = 0x016
RegInt32Array = 0x017
RegUInt32Array = 0x018
RegInt64Array = 0x019
RegUInt64Array = 0x01A
RegFloatArray = 0x01B
RegDoubleArray = 0x01C
RegUnicodeCharArray = 0x01D
RegBooleanArray = 0x01E
RegUnicodeStringArray = 0x01F

def parse_windows_timestamp(qword):
    # see http://integriography.wordpress.com/2010/01/16/using-phython-to-parse-and-present-windows-64-bit-timestamps/
    return datetime.utcfromtimestamp(float(qword) * 1e-7 - 11644473600 )

def ReadUnicodeStringArray(buf):
    """Read a buffer containing an array of struct { int size; wchar string[size]; }
       Returns a list of utf8 encoded strings
    """
    strings = []
    buf_len = len(buf)
    pos = 0
    while pos < buf_len:
        item_byte_len = struct.unpack_from(str("<I"), buf, pos)[0]
        pos += 4
        strings.append(buf[pos:pos+(item_byte_len)].decode('utf-16').rstrip('\0'))
        pos += item_byte_len
    return strings

def ReadGuid(buf):
    # mimics UUID(bytes_le=buf[0:16]) but without the security vulnerabilities of uuid (see https://bugs.python.org/issue40501 , normally fixed in python 3.9)
    b = buf[0:16]
    if isinstance(b, str):  # python 2
        return "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}".format(ord(b[3]),ord(b[2]),ord(b[1]),ord(b[0]),ord(b[5]),ord(b[4]),ord(b[7]),ord(b[6]),ord(b[8]),ord(b[9]),ord(b[10]),ord(b[11]),ord(b[12]),ord(b[13]), ord(b[14]),ord(b[15]))
    else:  # python 3
        return "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}".format(b[3],b[2],b[1],b[0],b[5],b[4],b[7],b[6],b[8],b[9],b[10],b[11],b[12],b[13],b[14],b[15])


def ParseAppDataCompositeValue(item_type, data, data_size):
    """
    Reads an individual Composite type entry from buffer
    Arguments:
        - `item_type`: composite data type (from registry value type)
        - `data`: Byte string containing a single CompositeData object
        - `data_size`: size of data
    """
    value = None
    if   item_type == RegUint8: value = struct.unpack_from(str("<B"), data, 0)[0]
    elif item_type == RegInt16: value = struct.unpack_from(str("<h"), data, 0)[0]
    elif item_type == RegUint16: value = struct.unpack_from(str("<H"), data, 0)[0]
    elif item_type == RegInt32: value = struct.unpack_from(str("<i"), data, 0)[0]
    elif item_type == RegUint32: value = struct.unpack_from(str("<I"), data, 0)[0]
    elif item_type == RegInt64: value = struct.unpack_from(str("<q"), data, 0)[0]
    elif item_type == RegUint64: value = struct.unpack_from(str("<Q"), data, 0)[0]
    elif item_type == RegFloat: value = struct.unpack_from(str("<f"), data, 0)[0]
    elif item_type == RegDouble: value = struct.unpack_from(str("<d"), data, 0)[0]
    elif item_type == RegUnicodeChar: value = data[0:2].decode('utf-16')
    elif item_type == RegBoolean: value = True if data[0:1] != b'\x00' else False
    elif item_type == RegUnicodeString: value = data.decode('utf-16')
    elif item_type == RegCompositeValue: value = ParseAppDataCompositeStream(data)
    elif item_type == RegDateTimeOffset: value = parse_windows_timestamp(struct.unpack_from(str("<Q"), data, 0)[0])
    elif item_type == RegTimeSpan: value = timedelta(seconds= 10e-8 * struct.unpack_from(str("<Q"), data, 0)[0])
    elif item_type == RegGUID: value = ReadGuid(data)
    #elif item_type in ( RegUnk111, RegUnk112, RegUnk113): value = "UNKNOWN TYPE"
    elif item_type == RegBytesArray: value = struct.unpack_from(str("<{}B").format(data_size), data, 0)
    elif item_type == RegInt16Array: value = struct.unpack_from(str("<{}h").format(data_size//2), data, 0)
    elif item_type == RegUint16Array: value = struct.unpack_from(str("<{}H").format(data_size//2), data, 0)
    elif item_type == RegInt32Array: value = struct.unpack_from(str("<{}i").format(data_size//4), data, 0)
    elif item_type == RegUInt32Array: value = struct.unpack_from(str("<{}I").format(data_size//4), data, 0)
    elif item_type == RegInt64Array: value = struct.unpack_from(str("<{}q").format(data_size//8), data, 0)
    elif item_type == RegUInt64Array: value = struct.unpack_from(str("<{}Q").format(data_size//8), data, 0)
    elif item_type == RegFloatArray: value = struct.unpack_from(str("<{}f").format(data_size//4), data, 0)
    elif item_type == RegDoubleArray: value = struct.unpack_from(str("<{}d").format(data_size//8), data, 0)
    elif item_type == RegUnicodeCharArray: value = data.decode('utf-16')
    elif item_type == RegBooleanArray: value = [True if data[x:x+1] != b'\x00' else False for x in range(data_size)]
    elif item_type == RegUnicodeStringArray: value = ReadUnicodeStringArray(data)
    else:
        print("UNKNOWN TYPE FOUND 0x{:X} data={} \nPlease report to developers!".format(item_type, str(data)))
        value = str(data)
    return value

def ParseAppDataCompositeStream(buf):
    """
    Read a buffer containing an ApplicationDataCompositeData binary object 
    and returns a dictionary of items present.
    Arguments:
        - `buf`: Byte string containing the serialized ApplicationDataCompositeData object
    """
    composite_data = {}
    buf_len = len(buf)
    pos = 0
    item_pos = 0
    while pos < buf_len:
        item_byte_len, item_type, item_name_len = struct.unpack_from(str("<III"), buf, pos)
        item_pos = pos
        pos += 12
        item_name = buf[pos:pos+item_name_len*2].decode('utf-16')
        pos += (item_name_len + 1) * 2
        data_size = item_byte_len - 12 - (item_name_len + 1) * 2
        data = buf[pos:pos+data_size]
        value = ParseAppDataCompositeValue(item_type, data, data_size)
        composite_data[item_name] = value

        pos = item_pos + item_byte_len
        if pos % 8: # alignment to 8 byte boundary
            pos += (8 - (pos % 8))

    return composite_data


# ---------------------------------------------------------------------------
# Optional field-level source references
# ---------------------------------------------------------------------------
#
# ``ParseAppDataCompositeStream`` returns the historical plain dictionary and
# collapses duplicate names (the last sibling wins).  For forensic review of a
# specific sub-item the dictionary alone cannot answer:
#
#   * the full hierarchy of a field when outer and inner layers reuse a name;
#   * the original in-stream item type code;
#   * the zero-based order of the item among its siblings;
#   * the exact half-open byte interval of the decoded value inside the
#     original composite value (never including 8-byte alignment padding);
#   * whether a cited range was actually located in the original input when
#     the containing content was not expanded/authorized;
#   * the difference between a name that is absent and bytes that cannot be
#     parsed.
#
# The structures below are opt-in.  Every existing call that only wants Python
# values keeps using ``ParseAppDataCompositeStream`` (and the dictionary it
# returns) unchanged.
#

COMPOSITE_ALIGNMENT = 8

# Status of a located entry / lookup request.
COMPOSITE_STATUS_OK = "ok"                    # framed and decoded (or legacy fallback)
COMPOSITE_STATUS_RESTRICTED = "restricted"    # located structurally; value withheld
COMPOSITE_STATUS_UNPARSEABLE = "unparseable"  # framing or value bytes cannot be parsed
COMPOSITE_STATUS_TRUNCATED = "truncated"      # declared extent runs past the input
COMPOSITE_STATUS_MISSING = "missing"          # requested identity does not exist

# Kinds of source spans carried by ``SourceRange``.
COMPOSITE_RANGE_HEADER = "header"
COMPOSITE_RANGE_NAME = "name"
COMPOSITE_RANGE_NAME_FIELD = "name_field"
COMPOSITE_RANGE_VALUE = "value"
COMPOSITE_RANGE_RECORD = "record"
COMPOSITE_RANGE_PADDING = "padding"
COMPOSITE_RANGE_CONTAINER = "container"

COMPOSITE_TYPE_NAMES = {
    RegUint8: "RegUint8",
    RegInt16: "RegInt16",
    RegUint16: "RegUint16",
    RegInt32: "RegInt32",
    RegUint32: "RegUint32",
    RegInt64: "RegInt64",
    RegUint64: "RegUint64",
    RegFloat: "RegFloat",
    RegDouble: "RegDouble",
    RegUnicodeChar: "RegUnicodeChar",
    RegBoolean: "RegBoolean",
    RegUnicodeString: "RegUnicodeString",
    RegCompositeValue: "RegCompositeValue",
    RegDateTimeOffset: "RegDateTimeOffset",
    RegTimeSpan: "RegTimeSpan",
    RegGUID: "RegGUID",
    RegUnk111: "RegUnk111",
    RegUnk112: "RegUnk112",
    RegUnk113: "RegUnk113",
    RegBytesArray: "RegBytesArray",
    RegInt16Array: "RegInt16Array",
    RegUint16Array: "RegUint16Array",
    RegInt32Array: "RegInt32Array",
    RegUInt32Array: "RegUInt32Array",
    RegInt64Array: "RegInt64Array",
    RegUInt64Array: "RegUInt64Array",
    RegFloatArray: "RegFloatArray",
    RegDoubleArray: "RegDoubleArray",
    RegUnicodeCharArray: "RegUnicodeCharArray",
    RegBooleanArray: "RegBooleanArray",
    RegUnicodeStringArray: "RegUnicodeStringArray",
}


def composite_type_name(item_type):
    """Return the original composite type name for an in-stream type code."""
    return COMPOSITE_TYPE_NAMES.get(item_type, "Unknown(0x%02X)" % (item_type & 0xFF))


def _json_safe(value):
    """Convert decoder outputs that are not JSON-native into JSON-safe data."""
    if isinstance(value, (datetime,)):
        return value.isoformat()
    if isinstance(value, timedelta):
        return value.total_seconds()
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).hex()
    if isinstance(value, dict):
        return {str(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]
    return value


class SourceRange(namedtuple("SourceRange", ["start", "end", "kind"])):
    """
    A half-open byte span ``[start, end)`` inside the composite stream that
    was parsed.  Offsets are always relative to the *original top-level
    composite value* passed to the evidence parser; nested layers contribute
    their parent base offset.

    ``kind`` is one of the ``COMPOSITE_RANGE_*`` constants.  Value ranges
    never include the alignment padding that follows a record.
    """
    __slots__ = ()

    @property
    def length(self):
        return self.end - self.start

    def read(self, buf):
        """Return the exact original bytes covered by this range."""
        return bytes(buf[self.start:self.end])

    def contains(self, offset):
        return self.start <= offset < self.end

    def to_dict(self):
        return {"start": self.start, "end": self.end, "length": self.length,
                "kind": self.kind}


class CompositeReference(namedtuple("CompositeReference", [
        "name", "path", "parent_path", "depth", "index", "path_indices",
        "item_type", "type_name", "type_known", "registry_type",
        "value_range", "record_range", "header_range", "name_range",
        "name_field_range", "padding_range", "status", "located",
        "authorized", "value", "children", "issues"])):
    """
    A structured source reference to one composite item.

    Identity is the full ``path`` tuple of UTF-16 item names from the root
    composite (the item's own name is the last component).  ``index`` is the
    zero-based order of the item among its siblings at its layer and
    ``path_indices`` records the ordinal at every hierarchy level, so two
    same-named items in different layers remain independently addressable.

    ``value_range`` is the exact payload interval handed to the type decoder
    (the "byte interval in the value"); ``record_range`` covers the complete
    declared record (header, name and payload) and ``padding_range`` is the
    separate 8-byte alignment gap after the record, when present.

    When the caller supplies an allowlist, entries outside it are still
    located structurally (``located=True``, ranges populated) but
    ``authorized=False``, ``status=COMPOSITE_STATUS_RESTRICTED`` and
    ``value=None``: the range is proven against the original bytes without
    disclosing the value.
    """
    __slots__ = ()

    @property
    def byte_range(self):
        """Alias for ``value_range``: the byte interval of the decoded value."""
        return self.value_range

    @property
    def range(self):
        """The value byte interval (``value_range``)."""
        return self.value_range

    @property
    def start(self):
        """Start offset of the value interval in the original stream."""
        return self.value_range.start if self.value_range else None

    @property
    def end(self):
        """End offset (exclusive) of the value interval in the original stream."""
        return self.value_range.end if self.value_range else None

    @property
    def is_composite(self):
        return self.item_type == RegCompositeValue

    @property
    def is_located(self):
        return self.located

    def walk(self):
        """Yield this reference and every descendant reference in order."""
        yield self
        for child in self.children:
            for node in child.walk():
                yield node

    def read_value_bytes(self, buf):
        """Slice the original input at ``value_range`` (no padding included)."""
        return self.value_range.read(buf)

    def verify(self, buf):
        """
        Re-walk the original input for this reference's full path identity
        and return a fresh :class:`CompositeLocation`.

        The citation is confirmed when the returned location is found and its
        ``range`` equals this reference's ``value_range``; this lets a reviewer
        re-check a carried reference against the imported material even when
        the carrying view did not expand the content.
        """
        return locate_composite_path(buf, self.path)

    def to_dict(self):
        return {
            "name": self.name,
            "path": list(self.path),
            "parent_path": list(self.parent_path),
            "depth": self.depth,
            "index": self.index,
            "path_indices": list(self.path_indices),
            "item_type": self.item_type,
            "item_type_hex": "0x%02X" % (self.item_type & 0xFF),
            "type_name": self.type_name,
            "type_known": self.type_known,
            "registry_type": self.registry_type,
            "value_range": self.value_range.to_dict() if self.value_range else None,
            "record_range": self.record_range.to_dict() if self.record_range else None,
            "header_range": self.header_range.to_dict() if self.header_range else None,
            "name_range": self.name_range.to_dict() if self.name_range else None,
            "name_field_range": self.name_field_range.to_dict()
            if self.name_field_range else None,
            "padding_range": self.padding_range.to_dict() if self.padding_range else None,
            "status": self.status,
            "located": self.located,
            "authorized": self.authorized,
            "value": _json_safe(self.value) if self.authorized else None,
            "children": [child.to_dict() for child in self.children],
            "issues": list(self.issues),
        }


class CompositeLocation(namedtuple("CompositeLocation", ["path", "status",
                                                        "reference", "issues"])):
    """
    Result of re-locating one path identity in the original input.

    ``status`` is ``COMPOSITE_STATUS_OK``/``RESTRICTED`` when the identity was
    actually located (``reference`` carries the ranges),
    ``COMPOSITE_STATUS_MISSING`` when no such named item exists among the
    parseable siblings, or ``COMPOSITE_STATUS_UNPARSEABLE``/
    ``COMPOSITE_STATUS_TRUNCATED`` when the bytes cannot be framed.  These
    outcomes are intentionally distinct.
    """
    __slots__ = ()

    @property
    def found(self):
        return self.reference is not None and self.reference.located and \
            self.status in (COMPOSITE_STATUS_OK, COMPOSITE_STATUS_RESTRICTED)

    @property
    def located(self):
        return self.found

    @property
    def is_missing(self):
        return self.status == COMPOSITE_STATUS_MISSING

    @property
    def is_unparseable(self):
        return self.status in (COMPOSITE_STATUS_UNPARSEABLE,
                               COMPOSITE_STATUS_TRUNCATED)

    @property
    def range(self):
        return self.reference.value_range if self.reference is not None else None

    def to_dict(self):
        return {"path": list(self.path), "status": self.status,
                "found": self.found, "issues": list(self.issues),
                "reference": self.reference.to_dict() if self.reference else None}


class CompositeFault(namedtuple("CompositeFault", ["path", "start", "end",
                                                   "reason", "status"])):
    """A structural part of a composite layer that could not be parsed."""
    __slots__ = ()

    def to_dict(self):
        return {"path": list(self.path), "start": self.start, "end": self.end,
                "reason": self.reason, "status": self.status}


class CompositeExtraction(namedtuple("CompositeExtraction", ["locations"])):
    """
    The result of re-acquiring an allowlist of sub-items from the original
    input.  Every requested identity has its own ``CompositeLocation`` so
    obtained, missing and unparseable items never collapse into one another.
    """
    __slots__ = ()

    @property
    def references(self):
        return tuple(location.reference for location in self.locations
                      if location.reference is not None)

    @property
    def items(self):
        return self.references

    @property
    def obtained(self):
        return tuple(location.reference for location in self.locations
                     if location.status == COMPOSITE_STATUS_OK
                     and location.reference is not None)

    @property
    def missing_paths(self):
        return tuple(location.path for location in self.locations
                     if location.is_missing)

    @property
    def unparseable_locations(self):
        return tuple(location for location in self.locations
                     if location.is_unparseable)

    def to_dict(self):
        return {"locations": [location.to_dict() for location in self.locations],
                "obtained": [list(ref.path) for ref in self.obtained],
                "missing": [list(path) for path in self.missing_paths],
                "unparseable": [list(loc.path) for loc in self.unparseable_locations]}


class CompositeSourceReport(object):
    """
    Structured evidence view of one serialized ApplicationDataCompositeValue
    stream.

    ``entries`` are the root-level ``CompositeReference`` objects in stream
    order; nested composites expose their own ordered ``children``.  Use
    ``locate(path)`` / ``find(name=...)`` to address the two same-named items
    of a two-layer sample by their full identity, ``to_dict()`` for a
    serializable evidence tree and ``render()`` for a text report.  The
    historical plain dictionary remains available through
    ``ParseAppDataCompositeStream(buf)`` (and through
    :meth:`to_values_dict` for a fully authorized report).
    """

    def __init__(self, buffer_length, entries, padding_ranges, faults,
                 issues, allowed_paths=None, registry_type=None,
                 frame="composite_stream"):
        self.buffer_length = buffer_length
        self.entries = tuple(entries)
        self.padding_ranges = tuple(padding_ranges)
        self.faults = tuple(faults)
        self.issues = tuple(issues)
        self.allowed_paths = (frozenset(tuple(path) for path in allowed_paths)
                              if allowed_paths is not None else None)
        self.registry_type = registry_type
        self.frame = frame

    @property
    def complete(self):
        """True when every layer framed without a structural fault."""
        return not self.faults

    @property
    def items(self):
        """Root-level references in stream order (alias for ``entries``)."""
        return self.entries

    @property
    def references(self):
        """All references across every layer in depth-first order."""
        return self.all_references()

    def iter_references(self):
        """Depth-first iteration of every reference in original order."""
        for entry in self.entries:
            for node in entry.walk():
                yield node

    def all_references(self):
        return tuple(self.iter_references())

    def find(self, name=None, path=None, item_type=None):
        """
        Return all references matching the given identity filters.

        ``name`` matches the item's own name (duplicate names at different
        layers return multiple independent references); ``path`` matches the
        full hierarchy tuple; ``item_type`` matches the original in-stream
        type code.  Filters are combined with AND.
        """
        wanted_path = _normalize_path(path) if path is not None else None
        results = []
        for ref in self.all_references():
            if name is not None and ref.name != name:
                continue
            if wanted_path is not None and ref.path != wanted_path:
                continue
            if item_type is not None and ref.item_type != item_type:
                continue
            results.append(ref)
        return tuple(results)

    def locate(self, path):
        """Return the reference at the exact full ``path`` tuple, or None."""
        wanted = _normalize_path(path)
        for ref in self.all_references():
            if ref.path == wanted:
                return ref
        return None

    def references_named(self, name):
        return self.find(name=name)

    def allowed_references(self):
        """All references whose value the current policy permits to reveal."""
        return tuple(ref for ref in self.all_references() if ref.authorized)

    def to_values_dict(self):
        """
        Reconstruct the historical ``{name: value}`` mapping from the
        materialized references.  With no allowlist this equals
        ``ParseAppDataCompositeStream``; under a restricted policy withheld
        entries appear as ``None`` placeholders.
        """
        return dict((entry.name, entry.value) for entry in self.entries)

    def to_dict(self):
        return {
            "frame": self.frame,
            "buffer_length": self.buffer_length,
            "registry_type": self.registry_type,
            "complete": self.complete,
            "allowed_paths": [list(path) for path in sorted(self.allowed_paths,
                                                            key=lambda p: "/".join(p))]
            if self.allowed_paths is not None else None,
            "entries": [entry.to_dict() for entry in self.entries],
            "padding_ranges": [r.to_dict() for r in self.padding_ranges],
            "faults": [fault.to_dict() for fault in self.faults],
            "issues": list(self.issues),
        }

    def render(self):
        """Return a human-readable forensic listing with source spans."""
        lines = ["ApplicationDataComposite source report (%d bytes, %s)" %
                 (self.buffer_length, "complete" if self.complete else "has faults")]
        if self.registry_type is not None:
            lines.append("  registry value type: 0x%04X" % (self.registry_type,))

        def render_ref(ref, indent):
            pad = "  " * indent
            value_span = "[%d, %d)" % (ref.value_range.start, ref.value_range.end) \
                if ref.value_range else "no-range"
            lines.append("%s#%d %s (%s, type 0x%02X) path=%s order=%s value-range=%s "
                         "status=%s located=%s authorized=%s" % (
                             pad, ref.index, ref.name, ref.type_name,
                             ref.item_type & 0xFF,
                             "/".join(ref.path),
                             ".".join(str(i) for i in ref.path_indices),
                             value_span, ref.status, ref.located, ref.authorized))
            if ref.padding_range is not None and ref.padding_range.length:
                lines.append("%s  alignment padding: [%d, %d) (%d bytes, excluded "
                             "from value)" % (pad, ref.padding_range.start,
                                              ref.padding_range.end,
                                              ref.padding_range.length))
            for issue in ref.issues:
                lines.append("%s  issue: %s" % (pad, issue))
            for child in ref.children:
                render_ref(child, indent + 1)

        for entry in self.entries:
            render_ref(entry, 1)
        for fault in self.faults:
            lines.append("  FAULT at [%d, %d) path=%s: %s" %
                         (fault.start, fault.end, "/".join(fault.path), fault.reason))
        return "\n".join(lines)

    def __repr__(self):
        return "<CompositeSourceReport entries=%d complete=%s>" % (
            len(self.entries), self.complete)


class _CompositeFrame(namedtuple("_CompositeFrame", [
        "pos", "item_byte_len", "item_type", "name_len", "name",
        "name_chars_start", "name_chars_end", "name_field_end",
        "data_start", "data_end", "data_size", "record_end",
        "next_start", "padding_start", "padding_end", "truncated"])):
    """One parsed record framing; all offsets are local to its layer buffer."""
    __slots__ = ()


def _normalize_path(path):
    if path is None:
        return None
    if isinstance(path, CompositeReference):
        return tuple(path.path)
    if isinstance(path, str):
        # A bare string is the single component (the item's own name).
        return (path,)
    return tuple(path)


def _normalize_allowed_paths(allowed_paths):
    if allowed_paths is None:
        return None
    normalized = set()
    for path in allowed_paths:
        normalized.add(_normalize_path(path))
    return normalized


def _read_composite_frame(buf, pos):
    """
    Parse the 12-byte header and name framing of the record at ``pos``.

    Returns ``(frame, None)`` or ``(None, fault_dict)``.  This never raises
    for malformed input: the caller decides how to record the failure.
    """
    buf_len = len(buf)
    if buf_len - pos < 12:
        return None, {"offset": pos, "end": buf_len,
                      "reason": "record header truncated: need 12 bytes at offset %d, "
                                "only %d available" % (pos, buf_len - pos),
                      "status": COMPOSITE_STATUS_TRUNCATED}

    item_byte_len, item_type, item_name_len = struct.unpack_from("<III", buf, pos)
    name_field_len = (item_name_len + 1) * 2
    name_chars_start = pos + 12
    name_chars_end = name_chars_start + item_name_len * 2
    data_start = name_chars_end + 2  # skip the UTF-16 NUL terminator
    record_end = pos + item_byte_len

    if item_byte_len < 12 + name_field_len:
        return None, {"offset": pos,
                      "end": min(record_end, buf_len),
                      "reason": "item_byte_len=%d is smaller than header plus name "
                                "field (%d)" % (item_byte_len, 12 + name_field_len),
                      "status": COMPOSITE_STATUS_UNPARSEABLE}

    if name_chars_end > buf_len or data_start > buf_len:
        return None, {"offset": pos, "end": buf_len,
                      "reason": "item name or its terminator extends past end of "
                                "stream at offset %d" % (pos,),
                      "status": COMPOSITE_STATUS_TRUNCATED}

    try:
        name = bytes(buf[name_chars_start:name_chars_end]).decode("utf-16-le")
    except UnicodeDecodeError as exc:
        return None, {"offset": name_chars_start, "end": name_chars_end,
                      "reason": "item name is not valid UTF-16LE: %s" % exc,
                      "status": COMPOSITE_STATUS_UNPARSEABLE}

    data_size = item_byte_len - 12 - name_field_len
    data_end = data_start + data_size  # == record_end for a consistent length
    truncated = record_end > buf_len
    if data_end > buf_len and not truncated:
        truncated = True

    next_start = record_end
    if next_start % COMPOSITE_ALIGNMENT:
        next_start += COMPOSITE_ALIGNMENT - (next_start % COMPOSITE_ALIGNMENT)
    padding_start = record_end
    padding_end = min(next_start, buf_len)

    frame = _CompositeFrame(
        pos=pos, item_byte_len=item_byte_len, item_type=item_type,
        name_len=item_name_len, name=name,
        name_chars_start=name_chars_start, name_chars_end=name_chars_end,
        name_field_end=data_start, data_start=data_start,
        data_end=min(data_end, buf_len) if truncated else data_end,
        data_size=data_size, record_end=record_end, next_start=next_start,
        padding_start=padding_start, padding_end=padding_end,
        truncated=truncated)
    return frame, None


def _make_range(start, end, kind, root_base):
    return SourceRange(root_base + start, root_base + end, kind)


def _decode_reference_value(frame, layer_buf, authorized):
    """
    Decode a framed item's value using the historical decoder.

    Returns ``(status, value, issues)``.  Decoding failures are contained so
    one unparseable item does not discard the surrounding source map.
    """
    if not authorized:
        return COMPOSITE_STATUS_RESTRICTED, None, ()

    data_bytes = bytes(layer_buf[frame.data_start:frame.data_end])
    try:
        value = ParseAppDataCompositeValue(frame.item_type, data_bytes,
                                           frame.data_size)
    except Exception as exc:  # malformed value payload must stay distinguishable
        return COMPOSITE_STATUS_UNPARSEABLE, None, (
            "value of type 0x%02X at [%d, %d) could not be decoded: %s: %s" % (
                frame.item_type & 0xFF, frame.data_start, frame.data_end,
                type(exc).__name__, exc),)
    return COMPOSITE_STATUS_OK, value, ()


def _build_reference(layer_buf, root_base, frame, path, path_indices,
                     allowed, registry_type, state, build_children=True):
    """Build one CompositeReference (and recursively its children)."""
    authorized = allowed is None or path in allowed
    issues = []
    status = COMPOSITE_STATUS_OK
    value = None
    children = ()

    value_range = _make_range(frame.data_start, frame.data_end,
                              COMPOSITE_RANGE_VALUE, root_base)
    record_range = _make_range(frame.pos, min(frame.record_end, len(layer_buf))
                               if frame.truncated else frame.record_end,
                               COMPOSITE_RANGE_RECORD, root_base)
    header_range = _make_range(frame.pos, frame.pos + 12,
                               COMPOSITE_RANGE_HEADER, root_base)
    name_range = _make_range(frame.name_chars_start, frame.name_chars_end,
                             COMPOSITE_RANGE_NAME, root_base)
    name_field_range = _make_range(frame.pos + 12, frame.name_field_end,
                                   COMPOSITE_RANGE_NAME_FIELD, root_base)
    padding_range = None
    if frame.padding_end > frame.padding_start:
        padding_range = _make_range(frame.padding_start, frame.padding_end,
                                    COMPOSITE_RANGE_PADDING, root_base)
        state["padding"].append(padding_range)

    type_known = frame.item_type in COMPOSITE_TYPE_NAMES

    if frame.truncated:
        status = COMPOSITE_STATUS_TRUNCATED
        issues.append("declared record length %d at offset %d runs past the "
                      "layer end (%d bytes available)" %
                      (frame.item_byte_len, root_base + frame.pos,
                       len(layer_buf)))
        state["faults"].append(CompositeFault(
            path=path, start=root_base + frame.pos,
            end=root_base + min(frame.record_end, len(layer_buf)),
            reason=issues[-1], status=COMPOSITE_STATUS_TRUNCATED))

    if frame.item_type == RegCompositeValue and build_children and not frame.truncated:
        child_layer = bytes(layer_buf[frame.data_start:frame.data_end])
        children = tuple(_scan_layer(
            child_layer, root_base + frame.data_start, path, path_indices,
            allowed, registry_type, state))
        if authorized:
            # Assemble the historical nested mapping from the very same framed
            # children that carry the ranges, so the value tree and the source
            # map describe one parse (and corrupted layers never trigger a
            # second, non-fault-tolerant legacy walk).  Duplicate sibling names
            # collapse to the last value exactly as in the dictionary API.
            value = dict((child.name, child.value) for child in children)
            status = COMPOSITE_STATUS_OK
        else:
            # The container's own decoded dictionary is withheld, but the
            # structural child map (including authorized descendants) remains
            # available so ranges can still be proven on the original bytes.
            status = COMPOSITE_STATUS_RESTRICTED
    elif not frame.truncated:
        item_status, decoded, decode_issues = _decode_reference_value(
            frame, layer_buf, authorized)
        if item_status == COMPOSITE_STATUS_RESTRICTED:
            status = COMPOSITE_STATUS_RESTRICTED
        elif item_status == COMPOSITE_STATUS_UNPARSEABLE:
            status = COMPOSITE_STATUS_UNPARSEABLE
            issues.extend(decode_issues)
            state["faults"].append(CompositeFault(
                path=path, start=value_range.start, end=value_range.end,
                reason=decode_issues[0] if decode_issues else "decode failed",
                status=COMPOSITE_STATUS_UNPARSEABLE))
        else:
            value = decoded

    if not type_known and status == COMPOSITE_STATUS_OK:
        issues.append("unknown composite type code 0x%02X; legacy raw "
                      "representation retained" % (frame.item_type & 0xFF))

    return CompositeReference(
        name=frame.name, path=path, parent_path=path[:-1], depth=len(path) - 1,
        index=path_indices[-1], path_indices=path_indices,
        item_type=frame.item_type, type_name=composite_type_name(frame.item_type),
        type_known=type_known, registry_type=registry_type,
        value_range=value_range, record_range=record_range,
        header_range=header_range, name_range=name_range,
        name_field_range=name_field_range, padding_range=padding_range,
        status=status, located=True, authorized=authorized, value=value,
        children=children, issues=tuple(issues))


def _scan_layer(layer_buf, root_base, path_prefix, index_prefix, allowed,
                registry_type, state):
    """Scan one composite stream layer, returning ordered references."""
    references = []
    pos = 0
    sibling_index = 0
    buf_len = len(layer_buf)
    while pos < buf_len:
        frame, fault = _read_composite_frame(layer_buf, pos)
        if fault is not None:
            fault_path = path_prefix
            state["faults"].append(CompositeFault(
                path=fault_path, start=root_base + fault["offset"],
                end=root_base + fault["end"], reason=fault["reason"],
                status=fault["status"]))
            state["issues"].append("%s: %s" % ("/".join(path_prefix) or "<root>",
                                               fault["reason"]))
            break

        path = path_prefix + (frame.name,)
        path_indices = index_prefix + (sibling_index,)
        references.append(_build_reference(
            layer_buf, root_base, frame, path, path_indices, allowed,
            registry_type, state, build_children=True))

        pos = frame.next_start
        sibling_index += 1
        if frame.truncated:
            break
    return references


def ParseAppDataCompositeStreamWithReferences(buf, allowed_paths=None,
                                              registry_type=None):
    """
    Parse a serialized ApplicationDataCompositeValue stream into a
    :class:`CompositeSourceReport` carrying optional structured references.

    Arguments:
        - `buf`: the exact composite stream bytes (for a registry value of
          type ``RegCompositeValue`` this is the value data with the
          AppContainer 8-byte timestamp trailer removed, i.e. the same buffer
          ``ParseAppDataCompositeStream`` receives).
        - `allowed_paths`: optional iterable of full path identities (tuples
          of item names, e.g. ``("Profile", "Name")``) whose values may be
          decoded and returned.  When ``None`` (the default) every value is
          materialized.  Structural identity, order, type and ranges are
          always derived from the original bytes.
        - `registry_type`: optional original registry value type (for example
          ``0x10D``) recorded on every reference.

    The legacy :func:`ParseAppDataCompositeStream` dictionary API is unaffected.
    """
    if isinstance(buf, memoryview):
        buf = bytes(buf)
    if not isinstance(buf, (bytes, bytearray)):
        raise TypeError("buf must be bytes-like containing the composite stream")
    buf = bytes(buf)
    allowed = _normalize_allowed_paths(allowed_paths)
    state = {"padding": [], "faults": [], "issues": []}
    entries = _scan_layer(buf, 0, (), (), allowed, registry_type, state)
    return CompositeSourceReport(
        buffer_length=len(buf), entries=entries,
        padding_ranges=state["padding"], faults=state["faults"],
        issues=state["issues"], allowed_paths=allowed,
        registry_type=registry_type)


# Shorter alias for callers that prefer the evidence naming.
build_composite_source_report = ParseAppDataCompositeStreamWithReferences


def locate_composite_path(buf, path, allowed_paths=None):
    """
    Re-locate one full item identity by re-walking the *original* input bytes
    layer by layer (using declared record lengths and 8-byte alignment, never
    cached dictionary state).

    Returns a :class:`CompositeLocation`.  A matching record always yields
    ``status`` ``ok`` or ``restricted`` with exact root-relative ranges; a
    missing name yields ``missing``; a framing/decoding failure yields
    ``unparseable`` or ``truncated``.  The function never raises on malformed
    composite data.

    ``allowed_paths`` optionally gates value decoding for the located item;
    location and ranges are reported regardless of authorization.
    """
    if isinstance(buf, memoryview):
        buf = bytes(buf)
    buf = bytes(buf)
    wanted = _normalize_path(path)
    if not wanted:
        return CompositeLocation((), COMPOSITE_STATUS_MISSING, None,
                                 ("an empty path cannot identify a composite item",))
    allowed = _normalize_allowed_paths(allowed_paths)
    # The allowlist only gates value materialization.  The target identity is
    # located and its ranges are returned even when its path is absent from
    # the allowlist (the "located but not authorized" case).  Callers that
    # want the decoded value include the target path in ``allowed_paths``;
    # ``extract_allowed_composite_items`` does so for every request.

    layer_buf = buf
    root_base = 0
    path_prefix = ()
    index_prefix = ()

    for depth, component in enumerate(wanted):
        pos = 0
        sibling_index = 0
        matched_frame = None
        matched_index = None
        scan_fault = None
        while pos < len(layer_buf):
            frame, fault = _read_composite_frame(layer_buf, pos)
            if fault is not None:
                scan_fault = fault
                break
            if frame.name == component:
                matched_frame = frame
                matched_index = sibling_index
                break
            pos = frame.next_start
            sibling_index += 1

        if scan_fault is not None:
            status = scan_fault["status"]
            return CompositeLocation(wanted, status, None,
                                     (scan_fault["reason"],))

        if matched_frame is None:
            return CompositeLocation(
                wanted, COMPOSITE_STATUS_MISSING, None,
                ("item named %r not found at hierarchy depth %d (layer path %s)"
                 % (component, depth, "/".join(path_prefix) or "<root>"),))

        current_path = path_prefix + (component,)
        current_indices = index_prefix + (matched_index,)
        is_target = depth == len(wanted) - 1

        if not is_target:
            if matched_frame.item_type != RegCompositeValue:
                return CompositeLocation(
                    wanted, COMPOSITE_STATUS_MISSING, None,
                    ("path component %r exists but its type is 0x%02X (%s), not "
                     "a nested composite" % (component,
                                              matched_frame.item_type & 0xFF,
                                              composite_type_name(
                                                  matched_frame.item_type))))
            if matched_frame.truncated:
                return CompositeLocation(
                    wanted, COMPOSITE_STATUS_TRUNCATED, None,
                    ("nested composite %r record is truncated" % component,))
            child_start = matched_frame.data_start
            layer_buf = bytes(layer_buf[child_start:matched_frame.data_end])
            root_base += child_start
            path_prefix = current_path
            index_prefix = current_indices
            continue

        state = {"padding": [], "faults": [], "issues": []}
        reference = _build_reference(
            layer_buf, root_base, matched_frame, current_path,
            current_indices, allowed, None, state, build_children=False)
        return CompositeLocation(wanted, reference.status, reference,
                                  reference.issues)

    # Unreachable: the loop returns on every branch.
    return CompositeLocation(wanted, COMPOSITE_STATUS_MISSING, None,
                             ("path resolution failed",))


def extract_allowed_composite_items(buf, allowed_paths):
    """
    Re-acquire exactly the permitted sub-items from the original input.

    Each requested path is resolved by a fresh structural walk of ``buf``;
    the returned :class:`CompositeExtraction` keeps one
    :class:`CompositeLocation` per request, so obtained items, genuinely
    absent identities and unparseable byte ranges are reported separately.
    """
    if isinstance(buf, memoryview):
        buf = bytes(buf)
    buf = bytes(buf)
    requested = [_normalize_path(path) for path in allowed_paths]
    locations = [locate_composite_path(buf, path, allowed_paths=requested)
                 for path in requested]
    return CompositeExtraction(tuple(locations))
