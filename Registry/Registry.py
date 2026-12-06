#!/bin/python

#    This file is part of python-registry.
#
#   Copyright 2011, 2012 Willi Ballenthin <william.ballenthin@mandiant.com>
#                    while at Mandiant <http://www.mandiant.com>
#
#   Licensed under the Apache License, Version 2.0 (the "License");
#   you may not use this file except in compliance with the License.
#   You may obtain a copy of the License at
#
#       http://www.apache.org/licenses/LICENSE-2.0
#
#   Unless required by applicable law or agreed to in writing, software
#   distributed under the License is distributed on an "AS IS" BASIS,
#   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#   See the License for the specific language governing permissions and
#   limitations under the License.
from __future__ import print_function

import sys
import hashlib
import ntpath
from enum import Enum

from . import RegistryParse

RegSZ = 0x0001
RegExpandSZ = 0x0002
RegBin = 0x0003
RegDWord = 0x0004
RegMultiSZ = 0x0007
RegQWord = 0x000B
RegNone = 0x0000
RegBigEndian = 0x0005
RegLink = 0x0006
RegResourceList = 0x0008
RegFullResourceDescriptor = 0x0009
RegResourceRequirementsList = 0x000A
RegFileTime = 0x0010

DEVPROP_MASK_TYPE = 0x00000FFF

class HiveType(Enum):
    UNKNOWN = ""
    NTUSER = "ntuser.dat"
    SAM = "sam"
    SECURITY = "security"
    SOFTWARE = "software"
    SYSTEM = "system"
    USRCLASS = "usrclass.dat"
    BCD = "bcd"
    COMPONENTS = "components"
    DEFAULT = "default"
    SCHEMA = "schema.dat"
    SETTINGS = "settings.dat"


class ReadState(Enum):
    """
    Disjoint classification of how an evidence stream ended up.

    - INCOMPLETE: the input ended before a full hive could be read.
    - UNKNOWN_TYPE: a full hive was read, but its internal name does not
      map to a known hive type.
    - CONFIRMED: a full hive was read and its internal name is recognized.
    """
    INCOMPLETE = "incomplete"
    UNKNOWN_TYPE = "unknown_type"
    CONFIRMED = "confirmed"


# Size of the chunks pulled from non-seekable, forward-only streams.
# The registry header (REGF) is 0x1000 bytes; reading in fixed chunks keeps
# the number of read() calls deterministic and independent of the transport.
_EVIDENCE_CHUNK_SIZE = 0x1000


class EvidenceDescriptor(object):
    """
    Forensic description of the bytes that were actually read for a hive.

    The collection label is supplied by the caller (for example, a case
    specific evidence name) and is kept separate from the hive's internal
    name and derived type. The material hashes and the parsed header fields
    are computed from the same in-memory buffer, so a report generated from
    this object can never describe one byte stream while hashing another.
    """
    def __init__(self, label, buf, read_count, state, regf=None):
        """
        Arguments:
        - `label`: caller supplied collection label. May be None.
        - `buf`: the exact byte string that was read and parsed.
        - `read_count`: number of read() calls issued against the source.
        - `state`: a ReadState value describing the acquisition outcome.
        - `regf`: the parsed REGFBlock, or None if no header was parsed.
        """
        self._label = label
        self._buf = buf
        self._read_count = read_count
        self._state = state
        self._regf = regf
        self._md5 = hashlib.md5(buf).hexdigest()
        self._sha1 = hashlib.sha1(buf).hexdigest()
        self._sha256 = hashlib.sha256(buf).hexdigest()

    def __repr__(self):
        return ('EvidenceDescriptor(label="{0}", state="{1}", '
                'sha256="{2}")').format(self.label(), self.state().value,
                                        self.sha256())

    def label(self):
        """Return the caller supplied collection label (may be None)."""
        return self._label

    def md5(self):
        """MD5 hex digest of the bytes that were actually read."""
        return self._md5

    def sha1(self):
        """SHA1 hex digest of the bytes that were actually read."""
        return self._sha1

    def sha256(self):
        """SHA256 hex digest of the bytes that were actually read."""
        return self._sha256

    def size(self):
        """Number of bytes that were actually read."""
        return len(self._buf)

    def read_count(self):
        """Number of read() calls issued against the input source."""
        return self._read_count

    def state(self):
        """Return the ReadState classification of this acquisition."""
        return self._state

    def is_complete(self):
        """True if the input was read to its natural end."""
        return self._state != ReadState.INCOMPLETE

    def is_confirmed(self):
        """True if a complete, known-type hive was acquired."""
        return self._state == ReadState.CONFIRMED

    def header(self):
        """
        Return a dict of parsed REGF header fields, or None if no header
        could be parsed. The fields are taken from the same byte buffer that
        the hashes in this descriptor were computed over.
        """
        if self._regf is None:
            return None
        regf = self._regf
        return {
            "signature": regf.unpack_dword(0),
            "hive_name": regf.hive_name(),
            "major_version": regf.major_version(),
            "minor_version": regf.minor_version(),
            "hive_sequence1": regf.hive_sequence1(),
            "hive_sequence2": regf.hive_sequence2(),
            "file_type": regf.file_type(),
            "file_format": regf.file_format(),
            "hbins_size": regf.hbins_size(),
            "hive_flags": regf.hive_flags(),
            "checksum": regf.checksum(),
            "checksum_valid": regf.validate_checksum(),
            "modification_timestamp": regf.modification_timestamp(),
        }


def _read_all_chunks(filelike, chunk_size=_EVIDENCE_CHUNK_SIZE):
    """
    Read a forward-only, possibly non-seekable, file-like object to the end
    using only read(size) calls.

    Returns (buf, read_count). read_count is the number of read() calls,
    including the final call that returned an empty string and signalled EOF.
    """
    parts = []
    read_count = 0
    while True:
        chunk = filelike.read(chunk_size)
        read_count += 1
        if not chunk:
            break
        parts.append(chunk)
    return b"".join(parts), read_count


def _classify_read_state(buf, regf, hive_type):
    """
    Decide the disjoint ReadState for bytes that produced a parsed header.
    A hive whose declared HBIN region extends past the bytes actually read
    is treated as incomplete, even though its header parsed successfully.
    """
    expected_size = regf.first_hbin_offset() + regf.hbins_size()
    if len(buf) < expected_size:
        return ReadState.INCOMPLETE
    if hive_type == HiveType.UNKNOWN:
        return ReadState.UNKNOWN_TYPE
    return ReadState.CONFIRMED


class RegistryKeyHasNoParentException(RegistryParse.RegistryStructureDoesNotExist):
    """
    """
    def __init__(self, value):
        """
        Constructor.
        Arguments:
        - `value`: A string description.
        """
        super(RegistryKeyHasNoParentException, self).__init__(value)

    def __str__(self):
        return "Registry key has no parent key: %s" % (self._value)


class RegistryKeyNotFoundException(RegistryParse.RegistryStructureDoesNotExist):
    """
    """
    def __init__(self, value):
        """

        Arguments:
        - `value`:
        """
        super(RegistryKeyNotFoundException, self).__init__(value)

    def __str__(self):
        return "Registry key not found: %s" % (self._value)

class RegistryValueNotFoundException(RegistryParse.RegistryStructureDoesNotExist):
    """
    """
    def __init__(self, value):
        """

        Arguments:
        - `value`:
        """
        super(RegistryValueNotFoundException, self).__init__(value)

    def __str__(self):
        return "Registry value not found: %s" % (self._value)

class RegistryValue(object):
    """
    This is a high level structure for working with the Windows Registry.
    It represents the 3-tuple of (name, type, value) associated with 
      a registry value.
    """
    def __init__(self, vkrecord):
        self._vkrecord = vkrecord

    def __repr__(self):
        return 'RegistryValue(name="{0}", value="{1}", type="{2}")'.format(self.name(), self.value(), self.value_type_str())
        
    def name(self):
        """
        Get the name of the value as a string.
        The name of the default value is returned as "(default)".
        """
        if self._vkrecord.has_name():
            return self._vkrecord.name()
        else:
            return  "(default)"

    def value_type(self):
        """
        Get the type of the value as an integer constant.

        One of:
         - RegSZ = 0x0001
         - RegExpandSZ = 0x0002
         - RegBin = 0x0003
         - RegDWord = 0x0004
         - RegMultiSZ = 0x0007
         - RegQWord = 0x000B
         - RegNone = 0x0000
         - RegBigEndian = 0x0005
         - RegLink = 0x0006
         - RegResourceList = 0x0008
         - RegFullResourceDescriptor = 0x0009
         - RegResourceRequirementsList = 0x000A
         - RegUint8 = 0x101
         - RegInt16 = 0x102
         - RegUint16 = 0x103
         - RegInt32 = 0x104
         - RegUint32 = 0x105
         - RegInt64 = 0x106
         - RegUint64 = 0x107
         - RegFloat = 0x108
         - RegDouble = 0x109
         - RegUnicodeChar = 0x10A
         - RegBoolean = 0x10B
         - RegUnicodeString = 0x10C
         - RegCompositeValue = 0x10D
         - RegDateTimeOffset = 0x10E
         - RegTimeSpan = 0x10F
         - RegGUID = 0x110
         - RegUnk111 = 0x111
         - RegUnk112 = 0x112
         - RegUnk113 = 0x113
         - RegBytesArray = 0x114
         - RegInt16Array = 0x115
         - RegUint16Array = 0x116
         - RegInt32Array = 0x117
         - RegUInt32Array = 0x118
         - RegInt64Array = 0x119
         - RegUInt64Array = 0x11A
         - RegFloatArray = 0x11B
         - RegDoubleArray = 0x11C
         - RegUnicodeCharArray = 0x11D
         - RegBooleanArray = 0x11E
         - RegUnicodeStringArray = 0x11F
        """
        return self._vkrecord.data_type()

    def value_type_str(self):
        """
        Get the type of the value as a string.

        One of:
         - RegSZ
         - RegExpandSZ
         - RegBin
         - RegDWord
         - RegMultiSZ
         - RegQWord
         - RegNone
         - RegBigEndian
         - RegLink
         - RegResourceList
         - RegFullResourceDescriptor
         - RegResourceRequirementsList
         - RegUint8
         - RegInt16
         - RegUint16
         - RegInt32
         - RegUint32
         - RegInt64
         - RegUint64
         - RegFloat
         - RegDouble
         - RegUnicodeChar
         - RegBoolean
         - RegUnicodeString
         - RegCompositeValue
         - RegDateTimeOffset
         - RegTimeSpan
         - RegGUID
         - RegUnk111
         - RegUnk112
         - RegUnk113
         - RegBytesArray
         - RegInt16Array
         - RegUint16Array
         - RegInt32Array
         - RegUInt32Array
         - RegInt64Array
         - RegUInt64Array
         - RegFloatArray
         - RegDoubleArray
         - RegUnicodeCharArray
         - RegBooleanArray
         - RegUnicodeStringArray
        """
        return self._vkrecord.data_type_str()

    def value(self, overrun=0):
        return self._vkrecord.data(overrun)

    def raw_data(self, overrun=0):
        return self._vkrecord.raw_data(overrun)

    def timestamp(self):
        """
        Get the last modified timestamp as a Python datetime. Only valid for
        AppContainer settings.dat reg hive
        """
        return self._vkrecord.timestamp()


class RegistryKey(object):
    """
    A high level structure for use in traversing the Windows Registry.
    A RegistryKey is a node in a tree-like structure.
    A RegistryKey may have a set of values associated with it,
      as well as a last modified timestamp.
    """
    def __init__(self, nkrecord):
        """

        Arguments:
        - `NKRecord`:
        """
        self._nkrecord = nkrecord

    def __str__(self):
        return "Registry Key %s with %d values and %d subkeys" % \
            (self.path(), len(self.values()), len(self.subkeys()))

    def __repr__(self):
        return 'RegistryKey(name="{0}", path="{1}")'.format(self.name(), self.path())
    

    def __getitem__(self, key):
        return self.value(key)

    def timestamp(self):
        """
        Get the last modified timestamp as a Python datetime.
        """
        return self._nkrecord.timestamp()

    def name(self):
        """
        Get the name of the key as a string.

        For example, "Windows" if the key path were
        /{hive name}/SOFTWARE/Microsoft/Windows
        See RegistryKey.path() to get the complete key name.
        """
        return self._nkrecord.name()

    def path(self):
        """
        Get the full path of the RegistryKey as a string.
        For example, "/{hive name}/SOFTWARE/Microsoft/Windows"
        """
        return self._nkrecord.path()

    def parent(self):
        """
        Get the parent RegistryKey of this key, or raise
        RegistryKeyHasNoParentException if it does not exist (for example,
        the root key has no parent).
        """
        # there may be a memory inefficiency here, since we create
        # a new RegistryKey from the NKRecord parent key, rather
        # than using the parent of this instance, if it exists.
        try:
            return RegistryKey(self._nkrecord.parent_key())
        except RegistryParse.ParseException:
            raise RegistryKeyHasNoParentException(self.name())

    def subkeys(self):
        """
        Return a list of all subkeys.
        Each element in the list is a RegistryKey.
        If the key has no subkeys, the empty list is returned.
        """
        if self._nkrecord.subkey_number() == 0:
            return []

        l = self._nkrecord.subkey_list()
        return [RegistryKey(k) for k in l.keys()]

    def subkey(self, name):
        """
        Return the subkey with a given name as a RegistryKey.
        Raises RegistryKeyNotFoundException if the subkey with 
          the given name does not exist.
        """
        if self._nkrecord.subkey_number() == 0:
            raise RegistryKeyNotFoundException(self.path() + "\\" + name)

        for k in self._nkrecord.subkey_list().keys():
            if k.name().lower() == name.lower():
                return RegistryKey(k)
        raise RegistryKeyNotFoundException(self.path() + "\\" + name)

    def values(self):
        """
        Return a list containing the values associated with this RegistryKey.
        Each element of the list will be a RegistryValue.
        If there are no values associated with this RegistryKey, then the
        empty list is returned.
        """
        try:
            return [RegistryValue(v) for v in self._nkrecord.values_list().values()]
        except RegistryParse.RegistryStructureDoesNotExist:
            return []

    def value(self, name):
        """
        Return the value with the given name as a RegistryValue.
        Raises RegistryValueNotFoundExceptiono if the value with
          the given name does not exist.
        """
        if name == "(default)":
            name = ""
        try:
            for v in self._nkrecord.values_list().values():
                if v.name().lower() == name.lower():
                    return RegistryValue(v)
        except RegistryParse.RegistryStructureDoesNotExist:
            raise RegistryValueNotFoundException(self.path() + " : " + name)
        raise RegistryValueNotFoundException(self.path() + " : " + name)

    def find_key(self, path):
        """
        Perform a search for a RegistryKey with a specific path.
        """
        if len(path) == 0:
            return self

        (immediate, _, future) = path.partition("\\")
        return self.subkey(immediate).find_key(future)

    def values_number(self):
    	"""
    	Return the number of values associated with this key
    	"""
    	return self._nkrecord.values_number()

    def subkeys_number(self):
    	"""
    	Return the number of subkeys associated with this key
    	"""
    	return self._nkrecord.subkey_number()


class Registry(object):
    """
    A class for parsing and reading from a Windows Registry file.
    """
    def __init__(self, filelikeobject, evidence_label=None):
        """
        Constructor.
        Arguments:
        - `filelikeobject`: A file-like object with a .read() method.
              If a Python string is passed, it is interpreted as a filename,
              and the corresponding file is opened. The object is consumed
              strictly through .read() calls, so non-seekable, forward-only
              streams such as pipe wrappers are supported.
        - `evidence_label`: Optional, human supplied description of this
              piece of evidence (for example, a case specific acquisition
              name). It is preserved verbatim on the EvidenceDescriptor and
              never influences parsing or the internal hive type. When None,
              the descriptor falls back to the supplied path or a generic
              label. Legacy callers that omit this argument keep the exact
              behavior of earlier releases.

        On a malformed header the same ParseException ("Invalid REGF ID") as
        before is raised; the bytes read up to that point are described by the
        INCOMPLETE descriptor obtainable via Registry._load_evidence().
        """
        self._evidence = self._load_evidence(filelikeobject, evidence_label)
        self._buf = self._evidence._buf
        if self._evidence._regf is None:
            raise RegistryParse.ParseException("Invalid REGF ID")
        self._regf = self._evidence._regf
        # Refine the acquisition state from the same bytes now that the
        # registry and its internal hive type are fully initialized.
        self._evidence._state = _classify_read_state(
            self._buf, self._regf, self.hive_type())

    @staticmethod
    def _load_evidence(filelikeobject, evidence_label):
        """
        Read every byte from the input and build an EvidenceDescriptor over
        the exact buffer that would be parsed. A malformed header yields an
        INCOMPLETE descriptor whose regf is None rather than propagating.
        """
        try:
            buf, read_count = _read_all_chunks(filelikeobject)
            default_label = getattr(filelikeobject, "name", None)
        except AttributeError:
            with open(filelikeobject, "rb") as f:
                buf, read_count = _read_all_chunks(f)
            default_label = filelikeobject

        label = evidence_label if evidence_label is not None else default_label

        try:
            regf = RegistryParse.REGFBlock(buf, 0, False)
        except RegistryParse.ParseException:
            return EvidenceDescriptor(label, buf, read_count,
                                      ReadState.INCOMPLETE, None)

        # Provisional state; the constructor finalizes it once the hive type
        # has been derived.
        return EvidenceDescriptor(label, buf, read_count,
                                  ReadState.UNKNOWN_TYPE, regf)

    def evidence(self):
        """
        Return the EvidenceDescriptor describing the bytes that were read.
        The descriptor's hashes and parsed header fields derive from the same
        in-memory buffer used by this Registry instance.
        """
        return self._evidence

    def __repr__(self):
        return 'Registry(hive_name="{0}", hive_type="{1}")'.format(self.hive_name(), self.hive_type())
    
    def hive_name(self):
        """Returns the internal file name"""
        return self._regf.hive_name()

    def hive_type(self):
        """Returns the hive type"""
        temp = self.hive_name()
        temp = temp.replace('\\??\\', '')
        temp = ntpath.basename(temp)

        if temp.lower() == HiveType.NTUSER.value:
            return HiveType.NTUSER
        elif temp.lower() == HiveType.SAM.value:
            return HiveType.SAM
        elif temp.lower() == HiveType.SECURITY.value:
            return HiveType.SECURITY
        elif temp.lower() == HiveType.SOFTWARE.value:
            return HiveType.SOFTWARE
        elif temp.lower() == HiveType.SYSTEM.value:
            return HiveType.SYSTEM
        elif temp.lower() == HiveType.USRCLASS.value:
            return HiveType.USRCLASS
        elif temp.lower() == HiveType.BCD.value:
            return HiveType.BCD
        elif temp.lower() == HiveType.COMPONENTS.value:
            return HiveType.COMPONENTS
        elif temp.lower() == HiveType.DEFAULT.value:
            return HiveType.DEFAULT
        elif temp.lower() == HiveType.SCHEMA.value:
            return HiveType.SCHEMA
        elif temp.lower() == HiveType.SETTINGS.value:
            return HiveType.SETTINGS
        else:
            return HiveType.UNKNOWN

    def root(self):
        """
        Return the first RegistryKey in the hive.
        """
        return RegistryKey(self._regf.first_key())

    def open(self, path):
        """
        Return a RegistryKey by full path.
        Subkeys are separated by the backslash character ('\').
        A trailing backslash may or may not be present.
        The hive name should not be included.
        """
        # is the first registry key always the root?
        # are there any other keys at this
        # level? is this the name of the hive?
        return RegistryKey(self._regf.first_key()).find_key(path)

def print_all(key):
    if len(key.subkeys()) == 0:
        print(key.path())
    else:
        for k in key.subkeys():
            print_all(k)

if __name__ == '__main__':
    r = Registry(sys.argv[1])
    print_all(r.root())
