#-------------------------------------------------------------------------------
# elftools tests
#
# Eli Bendersky (eliben@gmail.com)
# This code is in the public domain
#-------------------------------------------------------------------------------
import unittest
from io import BytesIO
from os.path import join

from elftools.dwarf.callframe import (
    CIE,
    FDE,
    CFIEntry,
    CallFrameInfo,
    CallFrameInstruction,
    CFARule,
    DecodedCallFrameTable,
    RegisterRule,
    TruncatedEntry,
)
from elftools.dwarf.constants import DW_CFA
from elftools.dwarf.descriptions import (
    describe_CFI_instructions,
    set_global_machine_arch,
)
from elftools.dwarf.enums import DW_EH_encoding_flags
from elftools.dwarf.structs import DWARFStructs
from elftools.elf.elffile import ELFFile


class TestCallFrame(unittest.TestCase):
    def assertInstruction(self, instr, op, args):
        self.assertIsInstance(instr, CallFrameInstruction)
        self.assertEqual(instr.opcode, op)
        self.assertEqual(instr.args, args)

    def test_spec_sample_d6(self):
        # D.6 sample in DWARFv3
        s = BytesIO(
            # first comes the CIE
            b'\x20\x00\x00\x00'        # length
            b'\xff\xff\xff\xff'        # CIE_id
            b'\x03\x00\x04\x7c'        # version, augmentation, caf, daf
            b'\x08'                    # return address
            b'\x0c\x07\x00'
            b'\x08\x00'
            b'\x07\x01'
            b'\x07\x02'
            b'\x07\x03'
            b'\x08\x04'
            b'\x08\x05'
            b'\x08\x06'
            b'\x08\x07'
            b'\x09\x08\x01'
            b'\x00'

            # then comes the FDE
            b'\x28\x00\x00\x00'        # length
            b'\x00\x00\x00\x00'        # CIE_pointer (to CIE at 0)
            b'\x44\x33\x22\x11'        # initial_location
            b'\x54\x00\x00\x00'        # address range
            b'\x41'
            b'\x0e\x0c' b'\x41'
            b'\x88\x01' b'\x41'
            b'\x86\x02' b'\x41'
            b'\x0d\x06' b'\x41'
            b'\x84\x03' b'\x4b'
            b'\xc4' b'\x41'
            b'\xc6'
            b'\x0d\x07' b'\x41'
            b'\xc8' b'\x41'
            b'\x0e\x00'
            b'\x00\x00'
            )

        structs = DWARFStructs(little_endian=True, dwarf_format=32, address_size=4)
        cfi = CallFrameInfo(s, len(s.getbuffer()), 0, structs)
        entries = cfi.get_entries()

        self.assertEqual(len(entries), 2)
        self.assertIsInstance(entries[0], CIE)
        self.assertEqual(entries[0]['length'], 32)
        self.assertEqual(entries[0]['data_alignment_factor'], -4)
        self.assertEqual(entries[0]['return_address_register'], 8)
        self.assertEqual(len(entries[0].instructions), 11)
        self.assertInstruction(entries[0].instructions[0],
            DW_CFA.def_cfa, [7, 0])
        self.assertInstruction(entries[0].instructions[8],
            DW_CFA.same_value, [7])
        self.assertInstruction(entries[0].instructions[9],
            DW_CFA.register, [8, 1])

        self.assertTrue(isinstance(entries[1], FDE))
        self.assertEqual(entries[1]['length'], 40)
        self.assertEqual(entries[1]['CIE_pointer'], 0)
        self.assertEqual(entries[1]['address_range'], 84)
        self.assertIsNone(entries[1].lsda_pointer)
        self.assertIs(entries[1].cie, entries[0])
        self.assertEqual(len(entries[1].instructions), 21)
        self.assertInstruction(entries[1].instructions[0],
            DW_CFA.advance_loc, [1])
        self.assertInstruction(entries[1].instructions[1],
            DW_CFA.def_cfa_offset, [12])
        self.assertInstruction(entries[1].instructions[9],
            DW_CFA.offset, [4, 3])
        self.assertInstruction(entries[1].instructions[18],
            DW_CFA.def_cfa_offset, [0])
        self.assertInstruction(entries[1].instructions[20],
            DW_CFA.nop, [])

        # Now let's decode it...
        decoded_CIE = entries[0].get_decoded()
        self.assertEqual(decoded_CIE.reg_order, list(range(9)))
        self.assertEqual(len(decoded_CIE.table), 1)
        self.assertEqual(decoded_CIE.table[0]['cfa'].reg, 7)
        self.assertEqual(decoded_CIE.table[0]['pc'], 0)
        self.assertEqual(decoded_CIE.table[0]['cfa'].offset, 0)
        self.assertEqual(decoded_CIE.table[0][4].type, RegisterRule.SAME_VALUE)
        self.assertEqual(decoded_CIE.table[0][8].type, RegisterRule.REGISTER)
        self.assertEqual(decoded_CIE.table[0][8].arg, 1)

        decoded_FDE = entries[1].get_decoded()
        self.assertEqual(decoded_FDE.reg_order, list(range(9)))
        self.assertEqual(decoded_FDE.table[0]['cfa'].reg, 7)
        self.assertEqual(decoded_FDE.table[0]['cfa'].offset, 0)
        self.assertEqual(decoded_FDE.table[0]['pc'], 0x11223344)
        self.assertEqual(decoded_FDE.table[0][8].type, RegisterRule.REGISTER)
        self.assertEqual(decoded_FDE.table[0][8].arg, 1)
        self.assertEqual(decoded_FDE.table[1]['cfa'].reg, 7)
        self.assertEqual(decoded_FDE.table[1]['cfa'].offset, 12)
        self.assertEqual(decoded_FDE.table[2][8].type, RegisterRule.OFFSET)
        self.assertEqual(decoded_FDE.table[2][8].arg, -4)
        self.assertEqual(decoded_FDE.table[2][4].type, RegisterRule.SAME_VALUE)
        self.assertEqual(decoded_FDE.table[5]['pc'], 0x11223344 + 20)
        self.assertEqual(decoded_FDE.table[5][4].type, RegisterRule.OFFSET)
        self.assertEqual(decoded_FDE.table[5][4].arg, -12)
        self.assertEqual(decoded_FDE.table[6]['pc'], 0x11223344 + 64)
        self.assertEqual(decoded_FDE.table[9]['pc'], 0x11223344 + 76)

    def test_describe_CFI_instructions(self):
        # The data here represents a single CIE
        s = BytesIO(
            b'\x16\x00\x00\x00'        # length
            b'\xff\xff\xff\xff'        # CIE_id
            b'\x03\x00\x04\x7c'        # version, augmentation, caf, daf
            b'\x08'                    # return address
            b'\x0c\x07\x02'
            b'\x10\x02\x07\x03\x01\x02\x00\x00\x06\x06')

        structs = DWARFStructs(little_endian=True, dwarf_format=32, address_size=4)
        cfi = CallFrameInfo(s, len(s.getbuffer()), 0, structs)
        entries = cfi.get_entries()

        set_global_machine_arch('x86')
        self.assertEqual(describe_CFI_instructions(entries[0]),
            (   '  DW_CFA_def_cfa: r7 (edi) ofs 2\n'
                '  DW_CFA_expression: r2 (edx) (DW_OP_addr: 201; DW_OP_deref; DW_OP_deref)\n'))

    def test_describe_CFI_register(self):
        # A single CIE whose DW_CFA_register is followed by another instruction
        s = BytesIO(
            b'\x11\x00\x00\x00'        # length
            b'\xff\xff\xff\xff'        # CIE_id
            b'\x03\x00\x04\x7c'        # version, augmentation, caf, daf
            b'\x08'                    # return address
            b'\x0c\x07\x02'            # DW_CFA_def_cfa: r7 ofs 2
            b'\x09\x08\x01'            # DW_CFA_register: r8 in r1
            b'\x08\x07')               # DW_CFA_same_value: r7

        structs = DWARFStructs(little_endian=True, dwarf_format=32, address_size=4)
        cfi = CallFrameInfo(s, len(s.getbuffer()), 0, structs)
        entries = cfi.get_entries()

        set_global_machine_arch('x86')
        self.assertEqual(describe_CFI_instructions(entries[0]),
            (   '  DW_CFA_def_cfa: r7 (edi) ofs 2\n'
                '  DW_CFA_register: r8 (eip) in r1 (ecx)\n'
                '  DW_CFA_same_value: r7 (edi)\n'))

    def test_CFIEntry_get_decoded(self):
        oracle_decoded = DecodedCallFrameTable(
            table = [
                {'pc': 0, 'cfa': CFARule(reg = 29, offset = 0, expr = None)}
            ],
            reg_order = []
        )

        test_dir = join('test', 'testfiles_for_unittests')
        with open(join(test_dir, 'simple_mipsel.elf'), 'rb') as f:
            elf = ELFFile(f)
            di = elf.get_dwarf_info()
            entries = di.CFI_entries()
            decoded = entries[0].get_decoded()
            self.assertEqual(oracle_decoded.table[0]['cfa'].reg,
                decoded.table[0]['cfa'].reg
            )
            self.assertEqual(oracle_decoded.table[0]['cfa'].offset,
                decoded.table[0]['cfa'].offset)

    def test_ehframe_fde_with_lsda_pointer(self):
        # CIE and FDE dumped from exceptions_0, offset 0xcc0
        # binary is at https://github.com/angr/binaries/blob/master/tests/x86_64/exceptions_0
        s = BytesIO(
            # CIE
            b'\x1c\x00\x00\x00'       # length
            b'\x00\x00\x00\x00'       # ID
            b'\x01'                   # version
            b'\x7a\x50\x4c\x52\x00'   # augmentation string
            b'\x01'                   # code alignment
            b'\x78'                   # data alignment
            b'\x10'                   # return address register
            b'\x07'                   # augmentation data length
            b'\x9b'                   # personality function pointer encoding
            b'\x3d\x13\x20\x00'       # personality function pointer
            b'\x1b'                   # LSDA pointer encoding
            b'\x1b'                   # FDE encoding
            b'\x0c\x07\x08\x90'       # initial instructions
            b'\x01\x00\x00'
            # FDE
            b'\x24\x00\x00\x00'       # length
            b'\x24\x00\x00\x00'       # CIE reference pointer
            b'\x62\xfd\xff\xff'       # pc begin
            b'\x89\x00\x00\x00'       # pc range
            b'\x04'                   # augmentation data length
            b'\xb7\x00\x00\x00'       # LSDA pointer
            b'\x41\x0e\x10\x86'       # initial instructions
            b'\x02\x43\x0d\x06'
            b'\x45\x83\x03\x02'
            b'\x7f\x0c\x07\x08'
            b'\x00\x00\x00'
            )

        structs = DWARFStructs(little_endian=True, dwarf_format=32, address_size=8)
        cfi = CallFrameInfo(s, len(s.getbuffer()), 0, structs, for_eh_frame=True)
        entries = cfi.get_entries()

        self.assertEqual(len(entries), 2)
        self.assertIsInstance(entries[0], CIE)
        self.assertIn('LSDA_encoding', entries[0].augmentation_dict)
        # check LSDA encoding
        lsda_encoding = entries[0].augmentation_dict['LSDA_encoding']
        basic_encoding = lsda_encoding & 0x0f
        modifier = lsda_encoding & 0xf0
        self.assertEqual(basic_encoding, DW_EH_encoding_flags['DW_EH_PE_sdata4'])
        self.assertEqual(modifier, DW_EH_encoding_flags['DW_EH_PE_pcrel'])
        self.assertIsInstance(entries[1], FDE)
        self.assertEqual(entries[1].lsda_pointer, 232)

    # The D.6 sample CIE and FDE from the DWARFv3 spec, reused by the
    # truncation tests below.
    SPEC_CIE = (
        b'\x20\x00\x00\x00'        # length
        b'\xff\xff\xff\xff'        # CIE_id
        b'\x03\x00\x04\x7c'        # version, augmentation, caf, daf
        b'\x08'                    # return address
        b'\x0c\x07\x00'
        b'\x08\x00'
        b'\x07\x01'
        b'\x07\x02'
        b'\x07\x03'
        b'\x08\x04'
        b'\x08\x05'
        b'\x08\x06'
        b'\x08\x07'
        b'\x09\x08\x01'
        b'\x00'
    )
    SPEC_FDE = (
        b'\x28\x00\x00\x00'        # length
        b'\x00\x00\x00\x00'        # CIE_pointer (to CIE at 0)
        b'\x44\x33\x22\x11'        # initial_location
        b'\x54\x00\x00\x00'        # address range
        b'\x41'
        b'\x0e\x0c' b'\x41'
        b'\x88\x01' b'\x41'
        b'\x86\x02' b'\x41'
        b'\x0d\x06' b'\x41'
        b'\x84\x03' b'\x4b'
        b'\xc4' b'\x41'
        b'\xc6'
        b'\x0d\x07' b'\x41'
        b'\xc8' b'\x41'
        b'\x0e\x00'
        b'\x00\x00'
    )
    # An FDE header (declared length 0x28) whose instruction stream is cut
    # off after half of a DW_CFA_offset_extended instruction.
    TRUNCATED_FDE = (
        b'\x28\x00\x00\x00'        # length
        b'\x00\x00\x00\x00'        # CIE_pointer (to CIE at 0)
        b'\x78\x56\x34\x12'        # initial_location
        b'\x20\x00\x00\x00'        # address range
        b'\x05\x08'                # offset_extended, then EOF mid-instruction
    )

    def _spec_cfi(self, *chunks, **kwargs):
        structs = DWARFStructs(little_endian=True, dwarf_format=32,
                               address_size=4)
        data = b''.join(chunks)
        return CallFrameInfo(BytesIO(data), len(data), 0, structs, **kwargs)

    def test_truncated_tail_entry(self):
        # A CIE and a complete FDE, followed by an FDE whose declared length
        # extends past the end of the section.
        cfi = self._spec_cfi(self.SPEC_CIE, self.SPEC_FDE, self.TRUNCATED_FDE,
                             section_name='.debug_frame')
        entries = cfi.get_entries()

        self.assertEqual(len(entries), 3)
        self.assertIsInstance(entries[0], CIE)
        self.assertIsInstance(entries[1], FDE)

        # The truncated entry is a marker, not a frame: it must not yield
        # call frame addresses.
        marker = entries[2]
        self.assertIsInstance(marker, TruncatedEntry)
        self.assertNotIsInstance(marker, CFIEntry)

        # The marker pinpoints the deficient segment and intervals.
        self.assertEqual(marker.offset, 0x50)
        self.assertEqual(marker.end_offset, 0x50 + 4 + 0x28)
        self.assertEqual(marker.declared_length, 0x28)
        self.assertEqual(marker.section_name, '.debug_frame')
        self.assertEqual(marker.pc_interval, (0x12345678, 0x12345678 + 0x20))

        # The adjacent healthy frames remain fully queryable.
        self.assertEqual(len(entries[1].get_decoded().table), 10)

        # Repeated sequential aggregation reaches the same conclusion.
        self.assertIs(cfi.get_entries(), entries)

        # Random point queries agree with the sequential aggregation.
        self.assertIs(cfi._parse_entry_at(0x24), entries[1])
        self.assertIs(cfi._parse_entry_at(0x50), marker)

    def test_truncated_entry_interleaved_archives(self):
        # Two archives read interleaved: the truncated entry in one must
        # not leak state into the other, and conclusions must be stable
        # no matter how queries are ordered.
        cfi_a = self._spec_cfi(self.SPEC_CIE, self.SPEC_FDE,
                               self.TRUNCATED_FDE)
        cfi_b = self._spec_cfi(self.SPEC_CIE, self.SPEC_FDE)

        entries_a = cfi_a.get_entries()
        entries_b = cfi_b.get_entries()
        self.assertEqual([type(e) for e in entries_a],
                         [CIE, FDE, TruncatedEntry])
        self.assertEqual([type(e) for e in entries_b], [CIE, FDE])

        # Re-querying the truncated archive after the healthy one returns
        # the identical result instead of a partial or garbage one.
        self.assertIs(cfi_a.get_entries(), entries_a)
        self.assertIs(cfi_b.get_entries(), entries_b)

        # Point queries on both archives still agree with aggregation.
        self.assertIs(cfi_a._parse_entry_at(0x24), entries_a[1])
        self.assertIs(cfi_b._parse_entry_at(0x24), entries_b[1])
        decoded_a = cfi_a._parse_entry_at(0x24).get_decoded().table
        decoded_b = cfi_b._parse_entry_at(0x24).get_decoded().table
        self.assertEqual([line['pc'] for line in decoded_a],
                         [line['pc'] for line in decoded_b])
        self.assertEqual(
            [(line['cfa'].reg, line['cfa'].offset) for line in decoded_a],
            [(line['cfa'].reg, line['cfa'].offset) for line in decoded_b])

    def test_fde_with_truncated_cie(self):
        # An FDE ahead of its CIE, where the CIE at the tail of the section
        # is truncated: the FDE cannot yield complete frames either.
        fde = self.SPEC_FDE[:4] + b'\x2c\x00\x00\x00' + self.SPEC_FDE[8:]
        truncated_cie = (
            b'\x20\x00\x00\x00'        # length
            b'\xff\xff\xff\xff'        # CIE_id
            b'\x03\x00\x04'            # cut off mid-header
        )
        cfi = self._spec_cfi(fde, truncated_cie)
        entries = cfi.get_entries()

        self.assertEqual(len(entries), 2)
        fde_marker, cie_marker = entries
        self.assertIsInstance(fde_marker, TruncatedEntry)
        self.assertIsInstance(cie_marker, TruncatedEntry)
        # The FDE's own header survived, so its PC interval is known.
        self.assertEqual(fde_marker.offset, 0)
        self.assertEqual(fde_marker.end_offset, 0x2c)
        self.assertEqual(fde_marker.pc_interval,
                         (0x11223344, 0x11223344 + 0x54))
        self.assertEqual(cie_marker.offset, 0x2c)
        self.assertIsNone(cie_marker.pc_interval)

    def test_ehframe_truncated_fde(self):
        # The CIE of test_ehframe_fde_with_lsda_pointer, followed by an FDE
        # whose instruction stream is cut short.
        s = BytesIO(
            # CIE
            b'\x1c\x00\x00\x00'       # length
            b'\x00\x00\x00\x00'       # ID
            b'\x01'                   # version
            b'\x7a\x50\x4c\x52\x00'   # augmentation string
            b'\x01'                   # code alignment
            b'\x78'                   # data alignment
            b'\x10'                   # return address register
            b'\x07'                   # augmentation data length
            b'\x9b'                   # personality function pointer encoding
            b'\x3d\x13\x20\x00'       # personality function pointer
            b'\x1b'                   # LSDA pointer encoding
            b'\x1b'                   # FDE encoding
            b'\x0c\x07\x08\x90'       # initial instructions
            b'\x01\x00\x00'
            # FDE: declared length 0x24, data ends mid-instructions
            b'\x24\x00\x00\x00'       # length
            b'\x24\x00\x00\x00'       # CIE reference pointer
            b'\x62\xfd\xff\xff'       # pc begin
            b'\x89\x00\x00\x00'       # pc range
            b'\x04'                   # augmentation data length
            b'\xb7\x00\x00\x00'       # LSDA pointer
            b'\x41\x0e'               # cut off mid-instructions
            )

        structs = DWARFStructs(little_endian=True, dwarf_format=32,
                               address_size=8)
        cfi = CallFrameInfo(s, len(s.getbuffer()), 0, structs,
                            for_eh_frame=True, section_name='.eh_frame')
        entries = cfi.get_entries()

        self.assertEqual(len(entries), 2)
        self.assertIsInstance(entries[0], CIE)
        marker = entries[1]
        self.assertIsInstance(marker, TruncatedEntry)
        self.assertEqual(marker.section_name, '.eh_frame')
        self.assertEqual(marker.declared_length, 0x24)
        # The FDE header survived, so the PC interval is known; the range
        # is the declared 0x89 bytes.
        self.assertIsNotNone(marker.pc_interval)
        begin, end = marker.pc_interval
        self.assertEqual(end - begin, 0x89)

if __name__ == '__main__':
    unittest.main()
