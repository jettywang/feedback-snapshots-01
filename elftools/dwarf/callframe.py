#-------------------------------------------------------------------------------
# elftools: dwarf/callframe.py
#
# DWARF call frame information
#
# Eli Bendersky (eliben@gmail.com)
# This code is in the public domain
#-------------------------------------------------------------------------------
from __future__ import annotations

import copy
import os
from functools import cached_property
from typing import IO, TYPE_CHECKING, Any, Literal, NamedTuple, cast
from warnings import warn

from ..common.exceptions import DWARFError
from ..common.utils import dwarf_assert, preserve_stream_pos, struct_parse
from ..construct import Struct, Switch
from ..construct.lib.container import Container
from .constants import DW_CFA
from .enums import DW_EH_encoding_flags
from .structs import DWARFStructs

if TYPE_CHECKING:
    from collections.abc import Callable

    from ..construct.core import Construct
    from ..construct.lib.container import ListContainer


Line = dict[Any, Any]
# TypedDict only supprts `str` as key, but "Line" mixes str|int.
# class Line(TypedDict, total=False):
#     pc: int
#     cfa: CFARule
#     "int": RegisterRule


Augmentation = dict[str | bool, int | Container | Literal[True]]
# TypedDict only supprts `str` as key, but "Stack Frame" is signaled as `True: True`.
# class Augmentation(TypedDict, total=False):
#     length: int
#     LSDA_encoding: int
#     FDE_encoding: int
#     personality: Container
#     "True": Literal[True]


class CallFrameInfo:
    """ DWARF CFI (Call Frame Info)

    Note that this also supports unwinding information as found in .eh_frame
    sections: its format differs slightly from the one in .debug_frame. See
    <http://www.airs.com/blog/archives/460>.

        stream, size:
            A stream holding the .debug_frame section, and the size of the
            section in it.

        address:
            Virtual address for this section. This is used to decode relative
            addresses.

        base_structs:
            The structs to be used as the base for parsing this section.
            Eventually, each entry gets its own structs based on the initial
            length field it starts with. The address_size, however, is taken
            from base_structs. This appears to be a limitation of the DWARFv3
            standard, fixed in v4.
            A discussion I had on dwarf-discuss confirms this.
            So for DWARFv4 we'll take the address size from the CIE header,
            but for earlier versions will use the elfclass of the containing
            file; more sophisticated methods are used by libdwarf and others,
            such as guessing which CU contains which FDEs (based on their
            address ranges) and taking the address_size from those CUs.

        section_name:
            Optional name of the section being parsed (e.g. '.debug_frame').
            It is only used to annotate TruncatedEntry markers.

        If the section data ends before an entry is complete (for example
        in a truncated crash archive), the entry is not parsed at all:
        a TruncatedEntry marker is returned in its place, carrying the
        section name and the offset/PC intervals of the missing data.
        Only complete CIE/FDE entries may yield call frame addresses; the
        marker never does. Entries before the truncated one and other
        archives remain fully queryable.
    """
    def __init__(
        self,
        stream: IO[bytes],
        size: int,
        address: int,
        base_structs: DWARFStructs,
        for_eh_frame: bool = False,
        section_name: str | None = None,
    ) -> None:
        self.stream = stream
        self.size = size
        self.address = address
        self.base_structs = base_structs
        self.section_name = section_name
        self.entries: list[CFIEntry | ZERO | TruncatedEntry] | None = None

        # Map between an offset in the stream and the entry object found at this
        # offset. Useful for assigning CIE to FDEs according to the CIE_pointer
        # header field which contains a stream offset.
        self._entry_cache: dict[int, CFIEntry | TruncatedEntry] = {}

        # Effective end of the section data, computed lazily: the declared
        # section size capped by what the stream actually holds.
        self._data_end: int | None = None

        # The .eh_frame and .debug_frame section use almost the same CFI
        # encoding, but there are tiny variations we need to handle during
        # parsing.
        self.for_eh_frame = for_eh_frame

    def get_entries(self) -> list[CFIEntry | ZERO | TruncatedEntry]:
        """ Get a list of entries that constitute this CFI. The list consists
            of CIE or FDE objects, in the order of their appearance in the
            section. A TruncatedEntry marker appears in place of any entry
            that is incomplete because the section data ends before it does.
        """
        if self.entries is None:
            self.entries = self._parse_entries()
        return self.entries

    #-------------------------

    def _section_data_end(self) -> int:
        """ The effective end of the section data: the declared section
            size, capped by what the stream actually holds (a truncated
            archive may deliver less than the section header promises).
        """
        if self._data_end is None:
            with preserve_stream_pos(self.stream):
                self.stream.seek(0, os.SEEK_END)
                stream_len = self.stream.tell()
            self._data_end = min(self.size, stream_len)
        return self._data_end

    @staticmethod
    def _entry_end_offset(entry: CFIEntry | TruncatedEntry) -> int:
        """ The offset right after the given entry, regardless of the
            current stream position.
        """
        if isinstance(entry, TruncatedEntry):
            return entry.end_offset
        return (entry.offset + entry.header.length +
                entry.structs.initial_length_field_size())

    def _parse_entries(self) -> list[CFIEntry | ZERO | TruncatedEntry]:
        entries = []
        offset = 0
        while offset < self.size:
            entries.append(self._parse_entry_at(offset))
            offset = self.stream.tell()
        return entries

    def _parse_entry_at(self, offset: int) -> CFIEntry | ZERO | TruncatedEntry:
        """ Parse an entry from self.stream starting with the given offset.
            Return the entry object. self.stream will point right after the
            entry (even if pulled from the cache).

            If the entry cannot be complete because the section data ends
            before it does, a TruncatedEntry marker is returned instead of
            raising; parsing a partial entry would let its state leak into
            subsequent entries.
        """
        if offset in self._entry_cache:
            entry = self._entry_cache[offset]
            self.stream.seek(self._entry_end_offset(entry))
            return entry

        data_end = self._section_data_end()

        # The entry must at least contain its initial length field.
        if offset + 4 > data_end:
            return self._truncated_entry(offset, None, self.size)

        entry_length: int = struct_parse(
            self.base_structs.the_Dwarf_uint32, self.stream, offset)

        if self.for_eh_frame and entry_length == 0:
            return ZERO(offset)

        dwarf_format = 64 if entry_length == 0xFFFFFFFF else 32

        # Theoretically possible to have a DWARF bitness transition here.
        # DWARF version doesn't matter (CIEs are versioned separately), endianness can't change.
        # The structs are cached though, so no extraneous creation.
        entry_structs = DWARFStructs(
            little_endian=self.base_structs.little_endian,
            dwarf_format=dwarf_format,
            address_size=self.base_structs.address_size)

        # The declared extent of the entry must lie within the available
        # section data; otherwise the entry is incomplete.
        if dwarf_format == 64:
            if offset + 12 > data_end:
                return self._truncated_entry(offset, None, self.size)
            with preserve_stream_pos(self.stream):
                declared_length: int = struct_parse(
                    entry_structs.the_Dwarf_offset, self.stream, offset + 4)
        else:
            declared_length = entry_length

        declared_end = (
            offset + declared_length +
            entry_structs.initial_length_field_size())
        if declared_end > data_end:
            return self._truncated_entry(
                offset, declared_length, declared_end, entry_structs)

        # Read the next field to see whether this is a CIE or FDE
        CIE_id: int = struct_parse(
            entry_structs.the_Dwarf_offset, self.stream)

        if self.for_eh_frame:
            is_CIE = CIE_id == 0
        else:
            is_CIE = (
                (dwarf_format == 32 and CIE_id == 0xFFFFFFFF) or
                CIE_id == 0xFFFFFFFFFFFFFFFF)

        try:
            # Parse the header, which goes up to and excluding the sequence
            # of instructions.
            if is_CIE:
                header_struct = (entry_structs.EH_CIE_header
                                 if self.for_eh_frame else
                                 entry_structs.Dwarf_CIE_header)
                header = struct_parse(
                    header_struct, self.stream, offset)
            else:
                header = self._parse_fde_header(entry_structs, offset)

            # If the augmentation string is not empty, hope to find a length
            # field in order to skip the data specified augmentation.
            lsda_pointer: int | None = None
            aug_dict: Augmentation | None = None
            if is_CIE:
                aug_bytes, aug_dict = self._parse_cie_augmentation(
                        header, entry_structs)
            else:
                cie = self._parse_cie_for_fde(offset, header, entry_structs)
                assert isinstance(cie, CFIEntry)
                aug_bytes = self._read_augmentation_data(entry_structs)
                lsda_encoding = cast(int, cie.augmentation_dict.get('LSDA_encoding', DW_EH_encoding_flags['DW_EH_PE_omit']))
                if lsda_encoding != DW_EH_encoding_flags['DW_EH_PE_omit']:
                    # parse LSDA pointer
                    lsda_pointer = self._parse_lsda_pointer(entry_structs,
                                                            self.stream.tell() - len(aug_bytes),
                                                            lsda_encoding)

            # For convenience, compute the end offset for this entry
            end_offset: int = (
                offset + header.length +
                entry_structs.initial_length_field_size())

            # At this point self.stream is at the start of the instruction
            # list for this entry
            instructions = self._parse_instructions(
                entry_structs, self.stream.tell(), end_offset)

            if is_CIE:
                entry = CIE(
                    header=header, instructions=instructions, offset=offset,
                    augmentation_dict=aug_dict,
                    augmentation_bytes=aug_bytes,
                    structs=entry_structs)

            else: # FDE
                cie = self._parse_cie_for_fde(offset, header, entry_structs)
                assert isinstance(cie, CIE)
                entry = FDE(
                    header=header, instructions=instructions, offset=offset,
                    structs=entry_structs, cie=cie,
                    augmentation_bytes=aug_bytes,
                    lsda_pointer=lsda_pointer,
                )
        except _DeficientCIE as exc:
            # The CIE this FDE depends on is incomplete, so this FDE cannot
            # yield complete frames either.
            return self._truncated_entry(
                offset, declared_length, declared_end, entry_structs,
                reason=str(exc))
        self._entry_cache[offset] = entry
        return entry

    def _truncated_entry(
        self,
        offset: int,
        declared_length: int | None,
        end_offset: int,
        entry_structs: DWARFStructs | None = None,
        reason: str = '',
    ) -> TruncatedEntry:
        """ Create a TruncatedEntry marker for an incomplete entry, cache
            it and position the stream at the entry's declared end, so that
            sequential parsing can continue (or terminate) deterministically.
        """
        entry = TruncatedEntry(
            offset=offset,
            end_offset=end_offset,
            declared_length=declared_length,
            section_name=self.section_name,
            reason=reason or 'section data ends before the entry is complete')
        # Cache the marker before the best-effort PC interval lookup below:
        # the lookup may re-enter _parse_entry_at (e.g. through an FDE's
        # CIE pointer) and must not recurse.
        self._entry_cache[offset] = entry
        if entry_structs is not None:
            entry.pc_interval = self._fde_pc_interval(entry_structs, offset)
        self.stream.seek(end_offset)
        return entry

    def _fde_pc_interval(
        self,
        entry_structs: DWARFStructs,
        offset: int,
    ) -> tuple[int, int] | None:
        """ Best-effort PC interval of a truncated FDE: if the entry at the
            given offset is an FDE whose header survived, return the
            (begin, end) PC range it was meant to describe. Return None if
            the entry is a CIE or its header cannot be parsed.
        """
        try:
            with preserve_stream_pos(self.stream):
                CIE_id: int = struct_parse(
                    entry_structs.the_Dwarf_offset, self.stream,
                    offset + entry_structs.initial_length_field_size())
                if self.for_eh_frame:
                    is_CIE = CIE_id == 0
                else:
                    is_CIE = (
                        (entry_structs.dwarf_format == 32 and
                            CIE_id == 0xFFFFFFFF) or
                        CIE_id == 0xFFFFFFFFFFFFFFFF)
                if is_CIE:
                    return None
                header = self._parse_fde_header(entry_structs, offset)
                return (header['initial_location'],
                        header['initial_location'] + header['address_range'])
        except Exception:
            return None

    def _parse_instructions(
        self,
        structs: DWARFStructs,
        offset: int,
        end_offset: int,
    ) -> list[CallFrameInstruction]:
        """ Parse a list of CFI instructions from self.stream, starting with
            the offset and until (not including) end_offset.
            Return a list of CallFrameInstruction objects.
        """
        instructions = []
        while offset < end_offset:
            raw_opcode: int = struct_parse(structs.the_Dwarf_uint8, self.stream, offset)

            opcode, *args = DW_CFA.parse_raw_opcode(raw_opcode)
            match opcode:
                case DW_CFA.advance_loc | DW_CFA.restore | DW_CFA.nop | DW_CFA.remember_state | DW_CFA.restore_state | DW_CFA.AARCH64_negate_ra_state:
                    pass
                case DW_CFA.offset:
                    args += [struct_parse(structs.the_Dwarf_uleb128, self.stream)]
                case DW_CFA.set_loc:
                    args = [struct_parse(structs.the_Dwarf_target_addr, self.stream)]
                case DW_CFA.advance_loc1:
                    args = [struct_parse(structs.the_Dwarf_uint8, self.stream)]
                case DW_CFA.advance_loc2:
                    args = [struct_parse(structs.the_Dwarf_uint16, self.stream)]
                case DW_CFA.advance_loc4:
                    args = [struct_parse(structs.the_Dwarf_uint32, self.stream)]
                case DW_CFA.offset_extended | DW_CFA.register | DW_CFA.def_cfa | DW_CFA.val_offset:
                    args = [
                        struct_parse(structs.the_Dwarf_uleb128, self.stream),
                        struct_parse(structs.the_Dwarf_uleb128, self.stream)]
                case DW_CFA.restore_extended | DW_CFA.undefined | DW_CFA.same_value | DW_CFA.def_cfa_register | DW_CFA.def_cfa_offset:
                    args = [struct_parse(structs.the_Dwarf_uleb128, self.stream)]
                case DW_CFA.def_cfa_offset_sf:
                    args = [struct_parse(structs.the_Dwarf_sleb128, self.stream)]
                case DW_CFA.def_cfa_expression:
                    struct = structs.Dwarf_dw_form['DW_FORM_block']
                    assert struct is not None
                    args = [struct_parse(struct, self.stream)]
                case DW_CFA.expression | DW_CFA.val_expression:
                    struct = structs.Dwarf_dw_form['DW_FORM_block']
                    assert struct is not None
                    args = [
                        struct_parse(structs.the_Dwarf_uleb128, self.stream),
                        struct_parse(struct, self.stream)]
                case DW_CFA.offset_extended_sf | DW_CFA.def_cfa_sf | DW_CFA.val_offset_sf:
                    args = [
                        struct_parse(structs.the_Dwarf_uleb128, self.stream),
                        struct_parse(structs.the_Dwarf_sleb128, self.stream)]
                case DW_CFA.GNU_args_size:
                    args = [struct_parse(structs.the_Dwarf_uleb128, self.stream)]
                case _:
                    raise DWARFError(f"Unknown CFI opcode: {raw_opcode:#04x}")

            instructions.append(CallFrameInstruction(opcode=opcode, args=args))
            offset = self.stream.tell()
        return instructions

    def _parse_cie_for_fde(
        self,
        fde_offset: int,
        fde_header: Container,
        entry_structs: DWARFStructs,
    ) -> CFIEntry | ZERO:
        """ Parse the CIE that corresponds to an FDE.

            Raises _DeficientCIE if the CIE turns out to be a
            TruncatedEntry: an FDE whose CIE is incomplete cannot yield
            complete frames.
        """
        # Determine the offset of the CIE that corresponds to this FDE
        if self.for_eh_frame:
            # CIE_pointer contains the offset for a reverse displacement from
            # the section offset of the CIE_pointer field itself (not from the
            # FDE header offset).
            cie_displacement: int = fde_header['CIE_pointer']
            cie_offset: int = (fde_offset + entry_structs.dwarf_format // 8
                          - cie_displacement)
        else:
            cie_offset = fde_header['CIE_pointer']

        # Then read it
        with preserve_stream_pos(self.stream):
            cie = self._parse_entry_at(cie_offset)
        if isinstance(cie, TruncatedEntry):
            raise _DeficientCIE(
                f'the CIE at offset {cie_offset:#x} is incomplete')
        return cie

    def _parse_cie_augmentation(
        self,
        header: Container,
        entry_structs: DWARFStructs,
    ) -> tuple[bytes, Augmentation]:
        """ Parse CIE augmentation data from the annotation string in `header`.

        Return a tuple that contains 1) the augmentation data as a string
        (without the length field) and 2) the augmentation data as a dict.
        """
        augmentation: bytes | None = header.get('augmentation')
        if not augmentation:
            return (b'', {})

        # Ignore armcc augmentations.
        if augmentation.startswith(b'armcc'):
            return (b'', {})

        # Augmentation parsing works in minimal mode here: we need the length
        # field to be able to skip unhandled augmentation fields.
        assert augmentation.startswith(b'z'), (
            f'Unhandled augmentation string: {augmentation!r}')

        available_fields: dict[str, Construct | Literal[True]] = {
            'z': entry_structs.Dwarf_uleb128('length'),
            'L': entry_structs.Dwarf_uint8('LSDA_encoding'),
            'R': entry_structs.Dwarf_uint8('FDE_encoding'),
            'S': True,
            'P': Struct(
                'personality',
                entry_structs.Dwarf_uint8('encoding'),
                Switch('function', lambda ctx: ctx.encoding & 0x0f, {
                    enc: fld_cons('function')
                    for enc, fld_cons
                    in self._eh_encoding_to_field(entry_structs).items()})),
        }

        # Build the Struct we will be using to parse the augmentation data.
        # Stop as soon as we are not able to match the augmentation string.
        fields: list[Construct] = []
        aug_dict: Augmentation = {}

        for b in augmentation:
            try:
                fld = available_fields[chr(b)]
            except KeyError:
                break

            if fld is True:
                aug_dict[fld] = True
            else:
                fields.append(fld)

        # Read the augmentation twice: once with the Struct, once for the raw
        # bytes. Read the raw bytes last so we are sure we leave the stream
        # pointing right after the augmentation: the Struct may be incomplete
        # (missing trailing fields) due to an unknown char: see the KeyError
        # above.
        offset = self.stream.tell()
        struct = Struct('Augmentation_Data', *fields)
        aug_dict.update(struct_parse(struct, self.stream, offset))
        self.stream.seek(offset)
        aug_bytes = self._read_augmentation_data(entry_structs)
        return (aug_bytes, aug_dict)

    def _read_augmentation_data(self, entry_structs: DWARFStructs) -> bytes:
        """ Read augmentation data.

        This assumes that the augmentation string starts with 'z', i.e. that
        augmentation data is prefixed by a length field, which is not returned.
        """
        if not self.for_eh_frame:
            return b''

        augmentation_data_length: int = struct_parse(
            Struct('Dummy_Augmentation_Data',
                   entry_structs.Dwarf_uleb128('length')),
            self.stream)['length']
        return self.stream.read(augmentation_data_length)

    def _parse_lsda_pointer(self, structs: DWARFStructs, stream_offset: int, encoding: int) -> int:
        """ Parse bytes to get an LSDA pointer.

        The basic encoding (lower four bits of the encoding) describes how the values are encoded in a CIE or an FDE.
        The modifier (upper four bits of the encoding) describes how the raw values, after decoded using a basic
        encoding, should be modified before using.

        Ref: https://www.airs.com/blog/archives/460
        """
        assert encoding != DW_EH_encoding_flags['DW_EH_PE_omit']
        basic_encoding = encoding & 0x0f
        modifier = encoding & 0xf0

        formats = self._eh_encoding_to_field(structs)

        ptr: int = struct_parse(
            Struct('Augmentation_Data',
                   formats[basic_encoding]('LSDA_pointer')),
            self.stream, stream_pos=stream_offset)['LSDA_pointer']

        if modifier == DW_EH_encoding_flags['DW_EH_PE_absptr']:
            pass

        elif modifier == DW_EH_encoding_flags['DW_EH_PE_pcrel']:
            ptr += self.address + stream_offset

        else:
            assert False, f'Unsupported encoding modifier for LSDA pointer: {modifier:#x}'

        return ptr

    def _parse_fde_header(self, entry_structs: DWARFStructs, offset: int) -> Container:
        """ Compute a struct to parse the header of the current FDE.
        """
        if not self.for_eh_frame:
            return struct_parse(entry_structs.Dwarf_FDE_header, self.stream,
                                offset)

        fields: list[Construct] = [entry_structs.Dwarf_initial_length('length'),
                  entry_structs.Dwarf_offset('CIE_pointer')]

        # Parse the couple of header fields that are always here so we can
        # fetch the corresponding CIE.
        minimal_header = struct_parse(Struct('eh_frame_minimal_header',
                                             *fields), self.stream, offset)
        cie = self._parse_cie_for_fde(offset, minimal_header, entry_structs)
        assert isinstance(cie, CFIEntry)
        initial_location_offset = self.stream.tell()

        # Try to parse the initial location. We need the initial location in
        # order to create a meaningful FDE, so assume it's there. Omission does
        # not seem to happen in practice.
        encoding = cast(int, cie.augmentation_dict['FDE_encoding'])
        assert encoding != DW_EH_encoding_flags['DW_EH_PE_omit']
        basic_encoding = encoding & 0x0f
        encoding_modifier = encoding & 0xf0

        # Depending on the specified encoding, complete the header Struct
        formats = self._eh_encoding_to_field(entry_structs)
        fields.append(formats[basic_encoding]('initial_location'))
        fields.append(formats[basic_encoding]('address_range'))

        result = struct_parse(Struct('Dwarf_FDE_header', *fields),
                              self.stream, offset)

        if encoding_modifier == 0:
            pass

        elif encoding_modifier == DW_EH_encoding_flags['DW_EH_PE_pcrel']:
            # Start address is relative to the address of the
            # "initial_location" field.
            result['initial_location'] += (
                self.address + initial_location_offset)
        else:
            assert False, f'Unsupported encoding: {encoding:#x}'

        return result

    @staticmethod
    def _eh_encoding_to_field(
        entry_structs: DWARFStructs,
    ) -> dict[int, Callable[[str], Construct]]:
        """
        Return a mapping from basic encodings (DW_EH_encoding_flags) the
        corresponding field constructors (for instance
        entry_structs.Dwarf_uint32).
        """
        return {
            DW_EH_encoding_flags['DW_EH_PE_absptr']:
                entry_structs.Dwarf_target_addr,
            DW_EH_encoding_flags['DW_EH_PE_uleb128']:
                entry_structs.Dwarf_uleb128,
            DW_EH_encoding_flags['DW_EH_PE_udata2']:
                entry_structs.Dwarf_uint16,
            DW_EH_encoding_flags['DW_EH_PE_udata4']:
                entry_structs.Dwarf_uint32,
            DW_EH_encoding_flags['DW_EH_PE_udata8']:
                entry_structs.Dwarf_uint64,

            DW_EH_encoding_flags['DW_EH_PE_sleb128']:
                entry_structs.Dwarf_sleb128,
            DW_EH_encoding_flags['DW_EH_PE_sdata2']:
                entry_structs.Dwarf_int16,
            DW_EH_encoding_flags['DW_EH_PE_sdata4']:
                entry_structs.Dwarf_int32,
            DW_EH_encoding_flags['DW_EH_PE_sdata8']:
                entry_structs.Dwarf_int64,
        }


def instruction_name(opcode: DW_CFA) -> str:
    """ Given an opcode, return the instruction name.
    """
    warn("Switch to DW_CFA.FQN", DeprecationWarning, stacklevel=2)
    return opcode.FQN


class CallFrameInstruction:
    """ An instruction in the CFI section. opcode is the instruction
        opcode, numeric - as it appears in the section. args is a list of
        arguments (including arguments embedded in the low bits of some
        instructions, when applicable), decoded from the stream.
    """
    def __init__(self, opcode: DW_CFA, args: list[Any]) -> None:
        self.opcode = opcode
        self.args = args

    def __repr__(self) -> str:
        return f"{self.opcode.FQN} ({self.opcode.value:#02x}): {self.args}"


class CFIEntry:
    """ A common base class for CFI entries.
        Contains a header and a list of instructions (CallFrameInstruction).
        offset: the offset of this entry from the beginning of the section
        cie: for FDEs, a CIE pointer is required
        augmentation_dict: Augmentation data as a parsed struct (dict): see
            CallFrameInfo._parse_cie_augmentation and
            http://www.airs.com/blog/archives/460.
        augmentation_bytes: Augmentation data as a chain of bytes: see
            CallFrameInfo._parse_cie_augmentation and
            http://www.airs.com/blog/archives/460.
    """
    def __init__(
        self,
        header: Container,
        structs: DWARFStructs,
        instructions: list[CallFrameInstruction],
        offset: int,
        augmentation_dict: Augmentation | None = None,
        augmentation_bytes: bytes = b"",
        cie: CIE | None = None,
    ) -> None:
        self.header = header
        self.structs = structs
        self.instructions = instructions
        self.offset = offset
        self.cie = cie
        self.augmentation_dict = augmentation_dict or {}
        self.augmentation_bytes = augmentation_bytes

    def get_decoded(self) -> DecodedCallFrameTable:
        """ Decode the CFI contained in this entry and return a
            DecodedCallFrameTable object representing it. See the documentation
            of that class to understand how to interpret the decoded table.
        """
        return self._decode_CFI_table

    def __getitem__(self, name: str) -> Any:
        """ Implement dict-like access to header entries
        """
        return self.header[name]

    @cached_property
    def _decode_CFI_table(self) -> DecodedCallFrameTable:
        """ Decode the instructions contained in the given CFI entry and return
            a DecodedCallFrameTable.
        """
        last_line_in_CIE: Line | None = None
        if isinstance(self, CIE):
            # For a CIE, initialize cur_line to an "empty" line
            cie = self
            cur_line: Line = {'pc': 0, 'cfa': CFARule(reg=None, offset=0)}
            reg_order = []
        else: # FDE
            # For a FDE, we need to decode the attached CIE first, because its
            # decoded table is needed. Its "initial instructions" describe a
            # line that serves as the base (first) line in the FDE's table.
            assert self.cie is not None
            cie = self.cie
            cie_decoded_table = cie.get_decoded()
            pc = self['initial_location']
            if cie_decoded_table.table:
                last_line_in_CIE = copy.copy(cie_decoded_table.table[-1])
                cur_line = dict(last_line_in_CIE, pc=pc)
            else:
                cur_line = {'cfa': CFARule(reg=None, offset=0), 'pc': pc}
            reg_order = copy.copy(cie_decoded_table.reg_order)

        table: list[Line] = []

        # Keeps a stack for the use of DW_CFA.{remember|restore}_state
        # instructions.
        line_stack: list[Line] = []

        def _add_to_order(regnum: int) -> None:
            # DW_CFA.restore and others remove registers from cur_line,
            #  but they stay in reg_order. Avoid duplicates.
            if regnum not in reg_order:
                reg_order.append(regnum)

        for instr in self.instructions:
            # Throughout this loop, cur_line is the current line. Some
            # instructions add it to the table, but most instructions just
            # update it without adding it to the table.
            match instr.opcode:
                case DW_CFA.set_loc:
                    table.append(copy.copy(cur_line))
                    cur_line['pc'] = instr.args[0]
                case DW_CFA.advance_loc1 | DW_CFA.advance_loc2 | DW_CFA.advance_loc4 | DW_CFA.advance_loc:
                    table.append(copy.copy(cur_line))
                    cur_line['pc'] += instr.args[0] * cie['code_alignment_factor']
                case DW_CFA.def_cfa:
                    cur_line['cfa'] = CFARule(
                        reg=instr.args[0],
                        offset=instr.args[1])
                case DW_CFA.def_cfa_sf:
                    cur_line['cfa'] = CFARule(
                        reg=instr.args[0],
                        offset=instr.args[1] * cie['code_alignment_factor'])
                case DW_CFA.def_cfa_register:
                    cur_line['cfa'] = CFARule(
                        reg=instr.args[0],
                        offset=cur_line['cfa'].offset)
                case DW_CFA.def_cfa_offset:
                    cur_line['cfa'] = CFARule(
                        reg=cur_line['cfa'].reg,
                        offset=instr.args[0])
                case DW_CFA.def_cfa_offset_sf:
                    cur_line['cfa'] = CFARule(
                        reg=cur_line['cfa'].reg,
                        offset=instr.args[0] * cie['data_alignment_factor'])
                case DW_CFA.def_cfa_expression:
                    cur_line['cfa'] = CFARule(expr=instr.args[0])
                case DW_CFA.undefined:
                    _add_to_order(instr.args[0])
                    cur_line[instr.args[0]] = RegisterRule(RegisterRule.UNDEFINED)
                case DW_CFA.same_value:
                    _add_to_order(instr.args[0])
                    cur_line[instr.args[0]] = RegisterRule(RegisterRule.SAME_VALUE)
                case DW_CFA.offset | DW_CFA.offset_extended | DW_CFA.offset_extended_sf:
                    _add_to_order(instr.args[0])
                    cur_line[instr.args[0]] = RegisterRule(
                        RegisterRule.OFFSET,
                        instr.args[1] * cie['data_alignment_factor'])
                case DW_CFA.val_offset | DW_CFA.val_offset_sf:
                    _add_to_order(instr.args[0])
                    cur_line[instr.args[0]] = RegisterRule(
                        RegisterRule.VAL_OFFSET,
                        instr.args[1] * cie['data_alignment_factor'])
                case DW_CFA.register:
                    _add_to_order(instr.args[0])
                    cur_line[instr.args[0]] = RegisterRule(
                        RegisterRule.REGISTER,
                        instr.args[1])
                case DW_CFA.expression:
                    _add_to_order(instr.args[0])
                    cur_line[instr.args[0]] = RegisterRule(
                        RegisterRule.EXPRESSION,
                        instr.args[1])
                case DW_CFA.val_expression:
                    _add_to_order(instr.args[0])
                    cur_line[instr.args[0]] = RegisterRule(
                        RegisterRule.VAL_EXPRESSION,
                        instr.args[1])
                case DW_CFA.restore | DW_CFA.restore_extended as cfa:
                    _add_to_order(instr.args[0])
                    dwarf_assert(
                        isinstance(self, FDE),
                        f'{cfa.FQN} instruction must be in a FDE')
                    assert last_line_in_CIE is not None
                    if instr.args[0] in last_line_in_CIE:
                        cur_line[instr.args[0]] = last_line_in_CIE[instr.args[0]]
                    else:
                        cur_line.pop(instr.args[0], None)
                case DW_CFA.remember_state:
                    line_stack.append(copy.deepcopy(cur_line))
                case DW_CFA.restore_state:
                    pc = cur_line['pc']
                    cur_line = line_stack.pop()
                    cur_line['pc'] = pc
                case DW_CFA.nop | DW_CFA.AARCH64_negate_ra_state:
                    pass
                case _:
                    raise DWARFError(f"Unknown CFI opcode: {instr.opcode:#02x}")

        # The current line is appended to the table after all instructions
        # have ended, if there were instructions.
        if cur_line['cfa'].reg is not None or len(cur_line) > 2:
            table.append(cur_line)

        return DecodedCallFrameTable(table=table, reg_order=reg_order)


# A CIE and FDE have exactly the same functionality, except that a FDE has
# a pointer to its CIE. The functionality was wholly encapsulated in CFIEntry,
# so the CIE and FDE classes exists separately for identification (instead
# of having an explicit "entry_type" field in CFIEntry).
#
class CIE(CFIEntry):
    pass


class FDE(CFIEntry):
    def __init__(
        self,
        header: Container,
        structs: DWARFStructs,
        instructions: list[CallFrameInstruction],
        offset: int,
        augmentation_bytes: bytes = b"",
        cie: CIE | None = None,
        lsda_pointer: int | None = None,
    ) -> None:
        super().__init__(header, structs, instructions, offset, augmentation_bytes=augmentation_bytes, cie=cie)
        self.lsda_pointer = lsda_pointer


class ZERO:
    """ End marker for the sequence of CIE/FDE.

    This is specific to `.eh_frame` sections: this kind of entry does not exist
    in pure DWARF. `readelf` displays these as "ZERO terminator", hence the
    class name.
    """
    def __init__(self, offset: int) -> None:
        self.offset = offset


class TruncatedEntry:
    """ Marker for a CFI entry that is incomplete because the section data
        ends before the entry does (e.g. in a truncated crash archive), or
        because the CIE it depends on is incomplete.

        Only complete CIE/FDE entries may yield call frame addresses; this
        marker never does. It carries enough context to report the
        deficiency precisely:

        offset: offset of the entry from the beginning of the section.

        end_offset: offset where the entry would end according to its
            declared length; may lie past the end of the section.

        declared_length: the length declared by the entry's initial length
            field, or None if even that field could not be read.

        section_name: name of the section the entry was read from
            (e.g. '.debug_frame'), or None if not known.

        pc_interval: for an FDE whose header could be parsed, a (begin, end)
            tuple of the PC range the entry was meant to describe; None when
            unknown.

        reason: human-readable description of the deficiency.
    """
    def __init__(
        self,
        offset: int,
        end_offset: int,
        declared_length: int | None = None,
        section_name: str | None = None,
        pc_interval: tuple[int, int] | None = None,
        reason: str = '',
    ) -> None:
        self.offset = offset
        self.end_offset = end_offset
        self.declared_length = declared_length
        self.section_name = section_name
        self.pc_interval = pc_interval
        self.reason = reason

    def __repr__(self) -> str:
        return (f'TruncatedEntry(offset={self.offset:#x}, '
                f'end_offset={self.end_offset:#x}, '
                f'section_name={self.section_name!r}, '
                f'pc_interval={self.pc_interval!r})')


class _DeficientCIE(Exception):
    """ Raised internally when the CIE an FDE depends on turns out to be a
        TruncatedEntry, so the FDE cannot yield complete frames either.
    """


class RegisterRule:
    """ Register rules are used to find registers in call frames. Each rule
        consists of a type (enumeration following DWARFv3 section 6.4.1)
        and an optional argument to augment the type.
    """
    UNDEFINED = 'UNDEFINED'
    SAME_VALUE = 'SAME_VALUE'
    OFFSET = 'OFFSET'
    VAL_OFFSET = 'VAL_OFFSET'
    REGISTER = 'REGISTER'
    EXPRESSION = 'EXPRESSION'
    VAL_EXPRESSION = 'VAL_EXPRESSION'
    ARCHITECTURAL = 'ARCHITECTURAL'

    def __init__(self, type: str, arg: int | ListContainer | None = None) -> None:
        self.type = type
        self.arg = arg

    def __repr__(self) -> str:
        return f'RegisterRule({self.type}, {self.arg})'


class CFARule:
    """ A CFA rule is used to compute the CFA for each location. It either
        consists of a register+offset, or a DWARF expression.
    """
    def __init__(
        self,
        reg: int | None = None,
        offset: int | None = None,
        expr: ListContainer | None = None,
    ) -> None:
        self.reg = reg
        self.offset = offset
        self.expr = expr

    def __repr__(self) -> str:
        return f'CFARule(reg={self.reg}, offset={self.offset}, expr={self.expr})'


# Represents the decoded CFI for an entry, which is just a large table,
# according to DWARFv3 section 6.4.1
#
# DecodedCallFrameTable is a simple named tuple to group together the table
# and the register appearance order.
#
# table:
#
# A list of dicts that represent "lines" in the decoded table. Each line has
# some special dict entries: 'pc' for the location/program counter (LOC),
# and 'cfa' for the CFARule to locate the CFA on that line.
# The other entries are keyed by register numbers with RegisterRule values,
# and describe the rules for these registers.
#
# reg_order:
#
# A list of register numbers that are described in the table by the order of
# their appearance.
#
class DecodedCallFrameTable(NamedTuple):
    table: list[Line]
    reg_order: list[int]
