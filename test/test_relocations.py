import os
import struct
import unittest
from io import BytesIO
from unittest.mock import Mock

from elftools.common.exceptions import (
    ELFRelocationCorruptEntry,
    ELFRelocationError,
    ELFRelocationUndefinedSymbol,
)
from elftools.construct import Container
from elftools.dwarf.dwarf_expr import DWARFExprParser
from elftools.elf.dynamic import DynamicSection, DynamicSegment
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import Relocation, RelocationHandler, RelocationSection
from elftools.elf.sections import SymbolTableSection
from elftools.elf.structs import ELFStructs


class TestRelocation(unittest.TestCase):
    def _make_handler(self, arch):
        elf = Mock(spec=ELFFile)
        elf.get_machine_arch.return_value = arch
        elf.structs = ELFStructs(little_endian=True, elfclass=64)
        elf.structs.create_basic_structs()
        symtab = Mock(spec=SymbolTableSection)
        symtab.num_symbols.return_value = 1
        symtab.get_symbol.return_value = {'st_value': 0x100}
        return RelocationHandler(elf), symtab

    def test_find_relocations_duplicate_names(self):
        # Issue #564: verify relocation lookup for duplicate section names.
        # This does not test loading all of them through get_dwarf_info(),
        # which still selects only one DWARF section per name.
        path = os.path.join('test', 'testfiles_for_unittests', 'gmtime_r.o.elf')
        with open(path, 'rb') as f:
            elf = ELFFile(f)
            handler = RelocationHandler(elf)
            for name in ('.debug_info', '.debug_line'):
                sections = [(i, s) for i, s in enumerate(elf.iter_sections()) if s.name == name]
                self.assertGreater(len(sections), 1)
                relocated = 0
                for index, section in sections:
                    with self.subTest(name=name, section=index):
                        relocation = handler.find_relocations_for_section(section)
                        if relocation is not None:
                            # The returned relocation must target this particular
                            # section, not another section with the same name.
                            self.assertEqual(relocation['sh_info'], index)
                            relocated += 1
                # Every .debug_info has relocations, but only one .debug_line
                # does; lookup must return None for the remaining line sections.
                self.assertEqual(relocated, len(sections) if name == '.debug_info' else 1)

    def test_find_relocations_rela(self):
        path = os.path.join('test', 'testfiles_for_unittests', 'sample_exe64.elf')
        with open(path, 'rb') as f:
            elf = ELFFile(f)
            handler = RelocationHandler(elf)
            self.assertEqual(
                handler.find_relocations_for_section(elf.get_section_by_name('.plt')),
                elf.get_section_by_name('.rela.plt'))
            # .rela.dyn has sh_info == 0, which does not target the null section.
            self.assertIsNone(handler.find_relocations_for_section(elf.get_section(0)))

    def test_none_relocations(self):
        # Exercise every supported architecture, including both AArch64 codes
        # and both REL and RELA. NONE must ignore its symbol, offset and addend.
        cases = (
            ('x86', 0), ('x64', 0), ('MIPS', 0), ('ARM', 0),
            ('AArch64', 0), ('AArch64', 256), ('64-bit PowerPC', 0),
            ('IBM S/390', 0), ('Linux BPF - in-kernel virtual machine', 0),
            ('LoongArch', 0), ('RISC-V', 0),
        )
        targets = (
            (b'', 0, 0),
            (b'x\0', 0, 0),
            (b'abcdefgh', 0, 0),
            (b'x\0', 100, 100),
        )
        for arch, reloc_type in cases:
            for is_rela in (False, True):
                for data, offset, symbol in targets:
                    with self.subTest(arch=arch, type=reloc_type, rela=is_rela,
                                      data=data, offset=offset, symbol=symbol):
                        handler, symtab = self._make_handler(arch)
                        target = BytesIO(data)
                        stream = Mock(wraps=target)
                        entry = Container(r_info_type=reloc_type,
                                          r_info_sym=symbol, r_offset=offset)
                        if is_rela:
                            entry['r_addend'] = 123
                        reloc = Relocation(entry, handler.elffile)
                        handler._do_apply_relocation(stream, reloc, symtab)
                        self.assertEqual(stream.mock_calls, [])
                        self.assertEqual(symtab.mock_calls, [])
                        self.assertEqual(target.getvalue(), data)

    def test_non_none_relocation(self):
        handler, symtab = self._make_handler('x64')
        # R_X86_64_32 still resolves its symbol and writes S + A at r_offset.
        reloc = Relocation(Container(r_info_type=10, r_info_sym=0,
                                     r_offset=1, r_addend=0x23), handler.elffile)
        stream = BytesIO(b'\xaa\0\0\0\0\xbb')
        handler._do_apply_relocation(stream, reloc, symtab)
        self.assertEqual(stream.getvalue(), b'\xaa\x23\x01\0\0\xbb')
        symtab.get_symbol.assert_called_once_with(0)

    def test_unsupported_relocations(self):
        # A no-op code on one architecture must not be skipped on another.
        for arch, reloc_type in (('x64', 256), ('AArch64', 9999), ('<unknown>', 0)):
            with self.subTest(arch=arch, type=reloc_type):
                handler, symtab = self._make_handler(arch)
                reloc = Relocation(Container(r_info_type=reloc_type, r_info_sym=0,
                                             r_offset=0, r_addend=0), handler.elffile)
                with self.assertRaisesRegex(ELFRelocationError, 'Unsupported relocation type') as error:
                    handler._do_apply_relocation(BytesIO(), reloc, symtab)
                self.assertIn(f'type: {reloc_type}', str(error.exception))
                self.assertIn(f'for {arch}', str(error.exception))

    def test_unsupported_dynamic_relocation(self):
        # Issue #143: applying .rela.dyn requires dynamic-linker functionality
        # that the section relocation handler does not provide.
        path = os.path.join('test', 'testfiles_for_unittests', 'sample_exe64.elf')
        with open(path, 'rb') as f:
            elf = ELFFile(f)
            data = elf.get_section_by_name('.got').data()
            stream = BytesIO(data)
            relocs = elf.get_section_by_name('.rela.dyn')
            with self.assertRaisesRegex(
                    ELFRelocationError,
                    r'Unsupported relocation type: 6 \(R_X86_64_GLOB_DAT\) for x64'):
                RelocationHandler(elf).apply_section_relocations(stream, relocs)
            self.assertEqual(stream.getvalue(), data)

    def test_mips_composed_relocation_is_not_none(self):
        # MIPS64 has up to three operations in a single relocation entry.
        for type2, type3 in ((2, 0), (0, 2)):
            with self.subTest(type2=type2, type3=type3):
                handler, symtab = self._make_handler('MIPS')
                reloc = Relocation(Container(r_info_type=0, r_type2=type2,
                                             r_type3=type3, r_info_sym=0,
                                             r_offset=0, r_addend=0), handler.elffile)
                with self.assertRaisesRegex(ELFRelocationError, 'Unsupported relocation type'):
                    handler._do_apply_relocation(BytesIO(b'\0' * 4), reloc, symtab)

    def test_tls_offsets_in_debug_info(self):
        # The location of a thread-local variable in the debug info of an
        # object file is its offset in its TLS section. The offsets are the
        # ones objdump --dwarf=info shows.
        test_dir = os.path.join('test', 'testfiles_for_unittests')
        for filename, offsets in (
            ('tls_relocs_x64_gcc.o', {'first': 4, 'second': 0, 'buffer': 0}),
            ('tls_relocs_x64_clang.o', {'first': 0, 'second': 4, 'buffer': 0}),
            ('tls_relocs_i386_gcc.o', {'first': 4, 'second': 0, 'buffer': 0}),
        ):
            with (self.subTest(filename=filename),
                  open(os.path.join(test_dir, filename), 'rb') as f):
                dwarfinfo = ELFFile(f).get_dwarf_info()
                locations = {}
                for cu in dwarfinfo.iter_CUs():
                    parser = DWARFExprParser(cu.structs)
                    for die in cu.iter_DIEs():
                        if die.tag == 'DW_TAG_variable':
                            expr = parser.parse_expr(die.attributes['DW_AT_location'].value)
                            locations[die.attributes['DW_AT_name'].value.decode()] = expr[0].args[0]
                self.assertEqual(locations, offsets)

    def test_dynamic_segment(self):
        """Verify that we can process relocations on the PT_DYNAMIC segment without section headers"""

        test_dir = os.path.join('test', 'testfiles_for_unittests')
        with open(os.path.join(test_dir, 'x64_bad_sections.elf'), 'rb') as f:
            elff = ELFFile(f)

            for seg in elff.iter_segments():
                if isinstance(seg, DynamicSegment):
                    relos = seg.get_relocation_tables()
                    self.assertEqual(set(relos), {'JMPREL', 'RELA'})

    def test_dynamic_section(self):
        """Verify that we can parse relocations from the .dynamic section"""

        test_dir = os.path.join('test', 'testfiles_for_unittests')
        with open(os.path.join(test_dir, 'sample_exe64.elf'), 'rb') as f:
            elff = ELFFile(f)

            for sect in elff.iter_sections():
                if isinstance(sect, DynamicSection):
                    relos = sect.get_relocation_tables()
                    self.assertEqual(set(relos), {'JMPREL', 'RELA'})

    def test_dynamic_section_solaris(self):
        """Verify that we can parse relocations from the .dynamic section"""

        test_dir = os.path.join('test', 'testfiles_for_unittests')
        with open(os.path.join(test_dir, 'exe_solaris32_cc.elf'), 'rb') as f:
            elff = ELFFile(f)

            for sect in elff.iter_sections():
                if isinstance(sect, DynamicSection):
                    relos = sect.get_relocation_tables()
                    self.assertEqual(set(relos), {'JMPREL', 'REL'})

class TestRelocationBoundaries(unittest.TestCase):
    """Distinguish unresolved symbols, resolved addresses and corrupt input."""

    def _elf_and_rela_section(self, filename, section_name):
        path = os.path.join('test', 'testfiles_for_unittests', filename)
        stream = open(path, 'rb')
        elf = ELFFile(stream)
        section = elf.get_section_by_name(section_name)
        self.assertIsInstance(section, RelocationSection)
        return stream, elf, section

    def test_rel_sections_are_not_treated_as_rela(self):
        # sh_type decodes to a name such as 'SHT_RELA'; comparing it with a
        # truthiness check instead of an equality would make every section
        # look like RELA and reject valid 32-bit REL entries.
        for elfclass, machine, rela, expected in (
                (32, 3, False, False), (32, 3, True, True),
                (64, 62, False, False), (64, 62, True, True)):
            with self.subTest(elfclass=elfclass, rela=rela):
                image = self._make_object(
                    elfclass, machine, [(0x0, 1, 1, 0)],
                    [('', 0, 0), ('sym', 0x10, 1)], is_rela=rela)
                elf = ELFFile(BytesIO(image))
                section = elf.get_section_by_name(
                    '.rela.text' if rela else '.rel.text')
                self.assertIsInstance(section, RelocationSection)
                self.assertEqual(section.is_RELA(), expected)
                self.assertEqual(section.num_relocations(), 1)

    def test_truncated_entry_size_is_not_rounded_down(self):
        # A table whose declared size ends in a partial entry must be
        # reported as truncated, not silently floored to whole entries.
        with open(os.path.join('test', 'testfiles_for_unittests',
                               'tls_relocs_x64_gcc.o'), 'rb') as f:
            elf = ELFFile(f)
            section = elf.get_section_by_name('.rela.debug_info')
            self.assertIsInstance(section, RelocationSection)
            full_count = section.num_relocations()
            section._size = section['sh_size'] - 1
            with self.assertRaisesRegex(ELFRelocationCorruptEntry,
                                        'final entry is truncated') as caught:
                section.num_relocations()
            self.assertEqual(caught.exception.section_name, '.rela.debug_info')
            self.assertEqual(caught.exception.section_offset, section['sh_offset'])
            # The intact size still yields all entries, so the diagnostic is
            # strictly about the short tail.
            section._size = section['sh_size']
            self.assertEqual(section.num_relocations(), full_count)

    def test_declared_range_past_eof_is_corrupt(self):
        # The section header can declare a range that extends past the bytes
        # actually saved. That must be reported as damage, attributed to this
        # section, rather than parsed as a shorter-but-valid table.
        for elfclass, machine, rela in ((32, 3, False), (64, 62, True)):
            with self.subTest(elfclass=elfclass):
                symbols = [('', 0, 0), ('local_sym', 0x40, 1)]
                image = bytearray(self._make_object(
                    elfclass, machine, [(0x4, 1, 2, 0)], symbols, is_rela=rela))
                elf = ELFFile(BytesIO(image))
                section = elf.get_section_by_name(
                    '.rela.text' if rela else '.rel.text')
                self.assertIsInstance(section, RelocationSection)
                shoff = elf['e_shoff']
                shentsize = elf['e_shentsize']
                section_index = elf.get_section_index(section.name)
                # Elf_Shdr.sh_size is the sixth field: after name/type/flags/
                # addr/offset, at a different width for 32 and 64 bits.
                if elfclass == 64:
                    size_pos = shoff + section_index * shentsize + 32
                    struct.pack_into('<Q', image, size_pos, section['sh_size'] + 0x1000)
                else:
                    size_pos = shoff + section_index * shentsize + 20
                    struct.pack_into('<I', image, size_pos, section['sh_size'] + 0x1000)
                elf = ELFFile(BytesIO(bytes(image)))
                section = elf.get_section_by_name(
                    '.rela.text' if rela else '.rel.text')
                with self.assertRaisesRegex(ELFRelocationCorruptEntry,
                                            'extends past end of file') as caught:
                    RelocationHandler(elf).preview_section_relocations(section)
                self.assertEqual(caught.exception.section_name, section.name)
                with self.assertRaises(ELFRelocationCorruptEntry):
                    RelocationHandler(elf).apply_section_relocations(
                        BytesIO(b'\0' * 0x100), section)

    def _make_object(self, elfclass, machine, reloc_entries, symbols, is_rela=True):
        """Build a minimal ET_REL image with .text, .rela/.rel.text, .symtab.

            reloc_entries: list of (offset, symbol_index, type, addend).
            symbols: list of (name, st_value, st_shndx) with symbol 0 first.
            is_rela: build SHT_RELA (with addends) or SHT_REL (without).
            Returns the file bytes.
        """
        endian = '<'

        # Header sizes.
        ehdr_size = 64 if elfclass == 64 else 52
        shdr_size = 64 if elfclass == 64 else 40
        sym_size = 24 if elfclass == 64 else 16
        rel_size = ((24 if elfclass == 64 else 12) if is_rela
                    else (16 if elfclass == 64 else 8))

        text = b'\0' * 0x20
        strtab = b'\0' + b''.join(name.encode() + b'\0' for name, _, _ in symbols[1:])
        name_offsets = {}
        cursor = 1
        for name, _, _ in symbols[1:]:
            name_offsets[name] = cursor
            cursor += len(name) + 1

        if elfclass == 64:
            sym_fmt = endian + 'IBBHQQ'
            def pack_sym(name_off, value, shndx):
                return struct.pack(sym_fmt, name_off, 0, 0, shndx, value, 0)
            def pack_rel(offset, sym, typ, addend):
                info = (sym << 32) | (typ & 0xffffffff)
                if is_rela:
                    return struct.pack(endian + 'QQq', offset, info, addend)
                return struct.pack(endian + 'QQ', offset, info)
            def pack_shdr(name, typ, flags, addr, off, size, link, info, align, entsize):
                return struct.pack(endian + 'IIQQQQIIQQ', name, typ, flags, addr,
                                   off, size, link, info, align, entsize)
        else:
            sym_fmt = endian + 'IIIBBH'
            def pack_sym(name_off, value, shndx):
                return struct.pack(sym_fmt, name_off, value, 0, 0, 0, shndx)
            def pack_rel(offset, sym, typ, addend):
                info = (sym << 8) | (typ & 0xff)
                if is_rela:
                    return struct.pack(endian + 'IIi', offset, info, addend)
                return struct.pack(endian + 'II', offset, info)
            def pack_shdr(name, typ, flags, addr, off, size, link, info, align, entsize):
                return struct.pack(endian + 'IIIIIIIIII', name, typ, flags, addr,
                                   off, size, link, info, align, entsize)

        sections = [
            ('', 0),                    # 0 NULL
            ('.text', 1),
            ('.rela.text' if is_rela else '.rel.text', 4 if is_rela else 9),
            ('.symtab', 2),
            ('.strtab', 3),
            ('.shstrtab', 3),
        ]
        shstrtab = b'\0' + b''.join(n.encode() + b'\0' for n, _ in sections[1:])
        sh_name_off = {}
        c = 1
        for n, _ in sections[1:]:
            sh_name_off[n] = c
            c += len(n) + 1

        symdata = b''.join(
            pack_sym(0 if i == 0 else name_offsets[name], value, shndx)
            for i, (name, value, shndx) in enumerate(symbols))
        reldata = b''.join(pack_rel(*entry) for entry in reloc_entries)

        shstr_off = ehdr_size
        strtab_off = shstr_off + len(shstrtab)
        symtab_off = strtab_off + len(strtab)
        text_off = symtab_off + len(symdata)
        rel_off = text_off + len(text)
        shoff = rel_off + len(reldata)

        body = bytearray()
        body += shstrtab + strtab + symdata + text + reldata

        shdrs = []
        shdrs.append(pack_shdr(0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
        shdrs.append(pack_shdr(sh_name_off['.text'], 1, 6, 0, text_off, len(text), 0, 0, 1, 0))
        shdrs.append(pack_shdr(sh_name_off['.rela.text' if is_rela else '.rel.text'],
                               4 if is_rela else 9, 0, 0, rel_off, len(reldata),
                               3, 1, 8, rel_size))
        shdrs.append(pack_shdr(sh_name_off['.symtab'], 2, 0, 0, symtab_off,
                               len(symdata), 4, 1, 8, sym_size))
        shdrs.append(pack_shdr(sh_name_off['.strtab'], 3, 0, 0, strtab_off,
                               len(strtab), 0, 0, 1, 0))
        shdrs.append(pack_shdr(sh_name_off['.shstrtab'], 3, 0, 0, shstr_off,
                               len(shstrtab), 0, 0, 1, 0))

        ident = b'\x7fELF' + bytes([2 if elfclass == 64 else 1, 1, 1]) + bytes(9)
        if elfclass == 64:
            ehdr = struct.pack(endian + 'HHIQQQIHHHHHH',
                               1, machine, 1, 0, 0, shoff, 0, ehdr_size, 0, 0,
                               shdr_size, len(sections), 5)
        else:
            ehdr = struct.pack(endian + 'HHIIIIIHHHHHH',
                               1, machine, 1, 0, 0, shoff, 0, ehdr_size, 0, 0,
                               shdr_size, len(sections), 5)
        return ident + bytes(16 - len(ident)) + ehdr + bytes(body) + b''.join(shdrs)

    def _preview(self, image):
        elf = ELFFile(BytesIO(image))
        section = (elf.get_section_by_name('.rela.text')
                   or elf.get_section_by_name('.rel.text'))
        self.assertIsInstance(section, RelocationSection)
        return elf, section, RelocationHandler(elf).preview_section_relocations(section)

    def test_three_states_on_both_architectures(self):
        # For x86 (REL) and x64 (RELA), a healthy object mixes a locally
        # resolved symbol, a symbol resolved by the final link, and an
        # out-of-range reference. Each must classify independently.
        for elfclass, machine in ((32, 3), (64, 62)):
            rela = elfclass == 64
            typ = 2  # R_386_PC32 / R_X86_64_PC32.
            symbols = [
                ('', 0, 0),                        # null symbol
                ('local_sym', 0x40, 1),            # defined in .text
                ('external', 0, 0),                # undefined, waits for link
            ]
            if rela:
                relocs = [(0x4, 1, typ, -4), (0x8, 2, typ, 0), (0xC, 99, typ, 0)]
            else:
                relocs = [(0x4, 1, typ, 0), (0x8, 2, typ, 0), (0xC, 99, typ, 0)]
            image = self._make_object(elfclass, machine, relocs, symbols, is_rela=rela)
            with self.subTest(elfclass=elfclass):
                _, section, entries = self._preview(image)
                self.assertEqual(section.num_relocations(), 3)
                statuses = [e.status for e in entries]
                self.assertEqual(statuses, ['resolved', 'undefined', 'missing'])

                resolved = entries[0]
                self.assertEqual(resolved.symbol_name, 'local_sym')
                # RELA: S + A, REL: the existing field value (0) + S.
                expected = 0x40 - 4 if rela else 0x40
                self.assertEqual(resolved.target_offset, expected)

                undefined = entries[1]
                self.assertEqual(undefined.symbol_name, 'external')
                self.assertEqual(undefined.symbol_value, 0)
                self.assertIsNone(undefined.target_offset)
                self.assertIn('final link', ELFRelocationUndefinedSymbol(
                    'resolved by the final link').args[0])

                missing = entries[2]
                self.assertEqual(missing.symbol_index, 99)
                self.assertIn('outside the', missing.reason)

    def test_apply_keeps_undefined_symbols_applicable(self):
        # Relocating a DWARF section may reference a symbol the final link
        # resolves (e.g. __gxx_personality_v0). apply_section_relocations
        # keeps applying such entries (st_value 0), while the preview labels
        # them 'undefined'. Only genuine table damage interrupts apply().
        # x86 objects use REL; x64 objects use RELA.
        for elfclass, machine, rela in ((32, 3, False), (64, 62, True)):
            with self.subTest(elfclass=elfclass):
                symbols = [('', 0, 0), ('external', 0, 0)]
                image = self._make_object(
                    elfclass, machine, [(0x4, 1, 1, 0)], symbols, is_rela=rela)
                elf = ELFFile(BytesIO(image))
                section = elf.get_section_by_name(
                    '.rela.text' if rela else '.rel.text')
                target = BytesIO(b'\x01\x00\x00\x00' * 8)
                # Applying must not reject the undefined reference; S is 0.
                RelocationHandler(elf).apply_section_relocations(target, section)
                field = target.getvalue()[0x4:0x8]
                if rela:
                    self.assertEqual(field, b'\0\0\0\0')       # S + A = 0
                else:
                    self.assertEqual(field, b'\x01\0\0\0')     # value + S

                _, _, entries = self._preview(image)
                self.assertEqual(entries[0].status, 'undefined')

                bad = self._make_object(
                    elfclass, machine, [(0x4, 5, 2, 0)], symbols, is_rela=rela)
                elf = ELFFile(BytesIO(bad))
                section = elf.get_section_by_name(
                    '.rela.text' if rela else '.rel.text')
                with self.assertRaises(ELFRelocationCorruptEntry):
                    RelocationHandler(elf).apply_section_relocations(
                        BytesIO(b'\xa5' * 0x20), section)

    def test_short_file_fails_for_that_table_only(self):
        # A section header can claim more bytes than the archive actually
        # saved. That table is rejected, while another section in the same
        # object previews normally.
        path = os.path.join('test', 'testfiles_for_unittests', 'tls_relocs_x64_gcc.o')
        with open(path, 'rb') as f:
            data = bytearray(f.read())
        elf = ELFFile(BytesIO(data))
        bad = elf.get_section_by_name('.rela.debug_aranges')
        good = elf.get_section_by_name('.rela.debug_info')
        self.assertIsInstance(bad, RelocationSection)
        self.assertIsInstance(good, RelocationSection)
        good_before = RelocationHandler(elf).preview_section_relocations(good)

        index = elf.get_section_index(bad.name)
        size_pos = elf['e_shoff'] + index * elf['e_shentsize'] + 32  # sh_size (ELF64)
        struct.pack_into('<Q', data, size_pos, bad['sh_size'] + 0x1000)
        elf = ELFFile(BytesIO(bytes(data)))
        bad = elf.get_section_by_name('.rela.debug_aranges')
        handler = RelocationHandler(elf)
        with self.assertRaises(ELFRelocationCorruptEntry) as caught:
            handler.preview_section_relocations(bad)
        self.assertEqual(caught.exception.section_name, bad.name)
        # The other section is unaffected by the damaged neighbour.
        self.assertEqual(handler.preview_section_relocations(
            elf.get_section_by_name('.rela.debug_info')), good_before)

    def test_corrupt_table_does_not_affect_other_sections(self):
        # A damaged relocation table is diagnosed only for itself. A healthy
        # section in the same object still previews with exact addresses.
        path = os.path.join('test', 'testfiles_for_unittests', 'tls_relocs_x64_gcc.o')
        with open(path, 'rb') as f:
            data = f.read()
        elf = ELFFile(BytesIO(data))
        healthy = elf.get_section_by_name('.rela.debug_line')
        self.assertIsInstance(healthy, RelocationSection)
        healthy_entries = RelocationHandler(elf).preview_section_relocations(healthy)
        self.assertTrue(healthy_entries)
        self.assertTrue(all(e.status == 'resolved' for e in healthy_entries))

        # Corrupt a different section: shrink its declared size to a partial
        # entry. The healthy section's results must be unchanged.
        corrupt = elf.get_section_by_name('.rela.debug_info')
        self.assertIsInstance(corrupt, RelocationSection)
        corrupt._size = corrupt['sh_size'] - 1
        with self.assertRaises(ELFRelocationCorruptEntry) as caught:
            RelocationHandler(elf).preview_section_relocations(corrupt)
        self.assertEqual(caught.exception.section_name, '.rela.debug_info')

        again = RelocationHandler(elf).preview_section_relocations(healthy)
        self.assertEqual(again, healthy_entries)


if __name__ == '__main__':
    unittest.main()
