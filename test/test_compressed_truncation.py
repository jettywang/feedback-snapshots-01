"""Regression tests for truncated compressed sections and section-scoped
symbol name resolution.

These cover the offline-archive failure mode where a complete section
header directory is backed by a compressed payload that lost its tail:

* the old zlib decode did not check the end-of-stream marker, so a stream
  missing its terminal bytes was accepted once the produced length matched;
* string-table name lookups read the shared file stream at
  ``sh_offset + st_name`` without bounding the offset by the table size, so
  a bad ``st_name`` could resolve a NUL-terminated string (even the same
  symbol name) stored in a neighbouring section.

The fixed behaviour is: truncation/corruption raises ELFCompressionError
whose message names the section and its original file range; name lookups
never leave their own string table; results are identical across reopening
and standalone per-section access.
"""
import struct
import unittest
import zlib
from io import BytesIO

from elftools.common.exceptions import ELFCompressionError, ELFParseError
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection

EHDR_SIZE = 64
SHDR_SIZE = 64

SHT_NULL = 0
SHT_PROGBITS = 1
SHT_SYMTAB = 2
SHT_STRTAB = 3

SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4
SHF_COMPRESSED = 0x800


def elf64_header(shoff, shnum, shstrndx, entry=0):
    ident = b'\x7fELF' + bytes((2, 1, 1, 0)) + b'\x00' * 8
    return ident + struct.pack(
        '<HHIQQQIHHHHHH', 1, 62, 1, entry, 0, shoff, 0,
        EHDR_SIZE, 0, 0, SHDR_SIZE, shnum, shstrndx)


def section_header(name_off, sh_type, flags, addr, offset, size,
                   link=0, info=0, addralign=1, entsize=0):
    return struct.pack(
        '<IIQQQQIIQQ', name_off, sh_type, flags, addr, offset, size,
        link, info, addralign, entsize)


def symbol_record(st_name, value, size=0, info=0x12, other=0, shndx=1):
    # Elf64_Sym: st_name, st_info, st_other, st_shndx, st_value, st_size.
    return struct.pack('<IBBHQQ', st_name, info, other, shndx, value, size)


def zlib_compress(data):
    compressor = zlib.compressobj()
    return compressor.compress(data) + compressor.flush()


def elf64_chdr(decompressed_size, addralign=1):
    # Elf64_Chdr: ch_type=ELFCOMPRESS_ZLIB(1), ch_reserved=0,
    # ch_size, ch_addralign.
    return struct.pack('<IIQQ', 1, 0, decompressed_size, addralign)


class _SectionSpec:
    def __init__(self, name, data, sh_type=SHT_PROGBITS, flags=0, addr=0,
                 link=0, info=0, addralign=1, entsize=0):
        self.name = name
        self.data = data
        self.sh_type = sh_type
        self.flags = flags
        self.addr = addr
        self.link = link
        self.info = info
        self.addralign = addralign
        self.entsize = entsize
        self.offset = 0
        self.size = len(data)


def build_elf(specs, shstr_names):
    """ Lay specs out sequentially after the ELF header, then the section
        header table. ``shstr_names`` is the raw .shstrtab bytes; the spec
        named ``.shstrtab`` must carry those bytes. Returns the ELF bytes.
    """
    name_offsets = {}
    cursor = 0
    for name in shstr_names.split(b'\x00'):
        if name and name not in name_offsets:
            name_offsets[name] = cursor
        cursor += len(name) + 1

    offset = EHDR_SIZE
    for spec in specs:
        spec.offset = offset
        spec.size = len(spec.data)
        offset += spec.size

    shoff = offset
    shnum = len(specs) + 1
    shstrndx = next(i for i, spec in enumerate(specs, start=1)
                    if spec.name == '.shstrtab')

    headers = [section_header(0, SHT_NULL, 0, 0, 0, 0)]
    for index, spec in enumerate(specs, start=1):
        name_off = name_offsets[spec.name.encode()]
        link = spec.link
        if spec.name == '.symtab':
            # sh_link is the index of the associated string table section.
            link = next(i for i, candidate in enumerate(specs, start=1)
                        if candidate.name in ('.strtab', '.zstrtab'))
        headers.append(section_header(
            name_off, spec.sh_type, spec.flags, spec.addr,
            spec.offset, spec.size, link=link, info=spec.info,
            addralign=spec.addralign, entsize=spec.entsize))

    header = elf64_header(shoff, shnum, shstrndx)
    return header + b''.join(spec.data for spec in specs) + b''.join(headers)


def symbol_archive_blob(*, compress_strtab=False, truncate_tail=0,
                       bad_name_offset=None, decoy_same_name=False):
    """ Build the archive fixture: a healthy .text, an optional neighbour
        section holding a decoy string, a (possibly compressed) string table
        linked by .symtab, and .shstrtab.

        ``truncate_tail`` removes that many bytes from the end of the
        compressed string payload while the section header keeps matching
        the stored length, modelling a complete directory over a body that
        never received its terminal bytes.
    """
    strtab = b'\x00alpha_func\x00beta_func\x00'
    alpha_off = strtab.index(b'alpha_func')
    beta_off = strtab.index(b'beta_func')

    text_data = b'\x90' * 64
    text_spec = _SectionSpec(
        '.text', text_data, flags=SHF_ALLOC | SHF_EXECINSTR,
        addr=0x401000, addralign=16)

    specs = [text_spec]
    text_index = 1

    if decoy_same_name:
        # The neighbouring section contains a NUL-terminated copy of the
        # same symbol name that an out-of-range st_name could land on.
        neighbor_data = b'\x00NEIGHBOR\x00' + b'alpha_func\x00' + b'\xcc' * 16
        specs.append(_SectionSpec(
            '.neighbor', neighbor_data, flags=SHF_ALLOC, addr=0x402000,
            addralign=1))

    if compress_strtab:
        payload = elf64_chdr(len(strtab)) + zlib_compress(strtab)
        if truncate_tail:
            payload = payload[:-truncate_tail]
        strtab_spec = _SectionSpec(
            '.zstrtab', payload, sh_type=SHT_STRTAB, flags=SHF_COMPRESSED,
            addralign=1)
        strtab_name = '.zstrtab'
    else:
        payload = strtab
        strtab_spec = _SectionSpec(
            '.strtab', payload, sh_type=SHT_STRTAB, addralign=1)
        strtab_name = '.strtab'

    specs.append(strtab_spec)

    first_name = 0 if bad_name_offset is None else bad_name_offset
    sym_data = (
        bytes(24) +
        symbol_record(alpha_off if bad_name_offset is None else first_name,
                      value=0x401010, size=16) +
        symbol_record(beta_off, value=0x401030, size=8, shndx=text_index))
    symtab_spec = _SectionSpec(
        '.symtab', sym_data, sh_type=SHT_SYMTAB, info=1,
        addralign=8, entsize=24)
    specs.append(symtab_spec)

    names = b'\x00' + b''.join(
        spec.name.encode() + b'\x00' for spec in specs) + b'.shstrtab\x00'
    shstr_spec = _SectionSpec('.shstrtab', names, sh_type=SHT_STRTAB)
    specs.append(shstr_spec)

    blob = build_elf(specs, names)
    return blob, {
        'strtab_name': strtab_name,
        'alpha': ('alpha_func', 0x401010, 16),
        'beta': ('beta_func', 0x401030, 8),
        'text_range': (0x401000, 0x401000 + len(text_data)),
    }


def zdebug_blob(*, flavor='gnu', truncate_tail=0, payload=None):
    """ Build an ELF carrying one compressed debug section, either as a
        GNU-style .zdebug_* section (ZLIB magic + big-endian size) or as an
        SHF_COMPRESSED .debug_* section.
    """
    if payload is None:
        payload = b'\x00' + b'DWARF-PAYLOAD-' + b'x' * 64
    compressed = zlib_compress(payload)

    if flavor == 'gnu':
        debug_name = '.zdebug_info'
        debug_data = b'ZLIB' + struct.pack('>Q', len(payload)) + compressed
        debug_flags = 0
        debug_type = SHT_PROGBITS
    else:
        debug_name = '.debug_info'
        debug_data = elf64_chdr(len(payload)) + compressed
        debug_flags = SHF_COMPRESSED
        debug_type = SHT_PROGBITS

    if truncate_tail:
        debug_data = debug_data[:-truncate_tail]

    text_spec = _SectionSpec('.text', b'\x90' * 8,
                             flags=SHF_ALLOC | SHF_EXECINSTR, addr=0x401000)
    debug_spec = _SectionSpec(
        debug_name, debug_data, sh_type=debug_type, flags=debug_flags,
        addralign=1)
    names = (b'\x00.text\x00' + debug_name.encode() + b'\x00.shstrtab\x00')
    shstr_spec = _SectionSpec('.shstrtab', names, sh_type=SHT_STRTAB)
    return build_elf([text_spec, debug_spec, shstr_spec], names), debug_name


def archive_symbols(elf):
    """ Archive-style symbol listing across every symbol table section. """
    result = []
    for section in elf.iter_sections():
        if isinstance(section, SymbolTableSection):
            for symbol in section.iter_symbols():
                result.append((section.name, symbol.name,
                                symbol['st_value'], symbol['st_size'],
                                symbol['st_shndx']))
    return result


def reverse_lookup(elf, address):
    """ Archive-style address reverse lookup confined to the owning
        section's declared address range and the symbol's size.
    """
    hits = []
    for section in elf.iter_sections():
        if not isinstance(section, SymbolTableSection):
            continue
        for symbol in section.iter_symbols():
            shndx = symbol['st_shndx']
            if isinstance(shndx, str) or shndx == 0:
                continue
            owner = elf.get_section(shndx)
            base = owner['sh_addr']
            value = symbol['st_value']
            size = symbol['st_size']
            within_symbol = (
                size > 0 and value <= address < value + size) or (
                size == 0 and address == value)
            # For relocatable objects sh_addr is zero and st_value is a
            # section-relative offset, so only the symbol range applies.
            within_section = (
                base == 0 or base <= address < base + owner['sh_size'])
            if within_symbol and within_section:
                hits.append((symbol.name, value, section.name, owner.name))
    return hits


class TestHealthyArchivePrecision(unittest.TestCase):
    def test_plain_and_compressed_strtab_symbols_exact(self):
        for compress in (False, True):
            with self.subTest(compress=compress):
                blob, meta = symbol_archive_blob(compress_strtab=compress)
                with ELFFile(BytesIO(blob)) as elf:
                    symbols = archive_symbols(elf)
                # Null entry plus alpha/beta; names and addresses exact.
                named = [item for item in symbols if item[1]]
                self.assertEqual(
                    [(name, value, size) for _, name, value, size, _ in named],
                    [('alpha_func', 0x401010, 16),
                     ('beta_func', 0x401030, 8)])

                with ELFFile(BytesIO(blob)) as elf:
                    self.assertEqual(reverse_lookup(elf, 0x401018),
                                     [('alpha_func', 0x401010, '.symtab', '.text')])
                    self.assertEqual(reverse_lookup(elf, 0x401034),
                                     [('beta_func', 0x401030, '.symtab', '.text')])
                    self.assertEqual(reverse_lookup(elf, 0x401099), [])

    def test_reopen_and_per_section_views_agree(self):
        blob, _ = symbol_archive_blob(compress_strtab=True)

        with ELFFile(BytesIO(blob)) as first:
            whole = archive_symbols(first)
            symtab_by_name = first.get_section_by_name('.symtab')
            standalone_name = [
                ('.symtab', s.name, s['st_value'], s['st_size'], s['st_shndx'])
                for s in symtab_by_name.iter_symbols()]
            symtab_index = first.get_section_index('.symtab')
            symtab_by_index = first.get_section(symtab_index)
            standalone_index = [
                ('.symtab', s.name, s['st_value'], s['st_size'], s['st_shndx'])
                for s in symtab_by_index.iter_symbols()]

        with ELFFile(BytesIO(blob)) as reopened:
            reopened_view = archive_symbols(reopened)

        self.assertEqual(standalone_name, whole)
        self.assertEqual(standalone_index, whole)
        self.assertEqual(reopened_view, whole)

    def test_healthy_gnu_zdebug_roundtrip(self):
        blob, name = zdebug_blob(flavor='gnu')
        with ELFFile(BytesIO(blob)) as elf:
            dwarf = elf.get_dwarf_info()
            self.assertEqual(dwarf.debug_info_sec.name, name)
            dwarf.debug_info_sec.stream.seek(0)
            self.assertEqual(
                dwarf.debug_info_sec.stream.read(),
                b'\x00' + b'DWARF-PAYLOAD-' + b'x' * 64)


class TestTruncatedCompressedBody(unittest.TestCase):
    def test_tail_cut_silently_accepted_by_seed_shape_is_now_rejected(self):
        # Cutting only the terminal zlib bytes (checksum/end marker) leaves
        # the full decompressed length available; this is the exact case the
        # old decoder accepted and the listing reported all symbols usable.
        good_blob, _ = symbol_archive_blob(compress_strtab=True)
        bad_blob, meta = symbol_archive_blob(
            compress_strtab=True, truncate_tail=3)

        with ELFFile(BytesIO(good_blob)) as elf:
            self.assertEqual(len(archive_symbols(elf)), 3)

        # The section directory is still fully listable.
        with ELFFile(BytesIO(bad_blob)) as elf:
            names = [section.name for section in elf.iter_sections()]
            self.assertIn('.zstrtab', names)
            self.assertIn('.symtab', names)

            strtab = elf.get_section_by_name('.zstrtab')
            with self.assertRaises(ELFCompressionError) as caught:
                strtab.data()
            message = str(caught.exception)
            self.assertIn("'.zstrtab'", message)
            self.assertRegex(message, r'0x[0-9a-f]+\.\.0x[0-9a-f]+')

            symtab = elf.get_section_by_name('.symtab')
            with self.assertRaises(ELFCompressionError) as symbol_caught:
                list(symtab.iter_symbols())
            self.assertEqual(str(symbol_caught.exception), message)

        # Reopening and querying the section standalone diagnose the same
        # original range.
        with ELFFile(BytesIO(bad_blob)) as reopened:
            with self.assertRaises(ELFCompressionError) as reopened_caught:
                reopened.get_section_by_name('.zstrtab').data()
            self.assertEqual(str(reopened_caught.exception), message)

    def test_mid_stream_cut_reports_range(self):
        bad_blob, _ = symbol_archive_blob(compress_strtab=True, truncate_tail=12)
        with ELFFile(BytesIO(bad_blob)) as elf:
            with self.assertRaises(ELFCompressionError) as caught:
                list(elf.get_section_by_name('.symtab').iter_symbols())
        self.assertIn("'.zstrtab'", str(caught.exception))
        self.assertIn('file range', str(caught.exception))

    def test_truncated_shf_compressed_debug_info_raises_with_range(self):
        bad_blob, name = zdebug_blob(flavor='chdr', truncate_tail=4)
        with ELFFile(BytesIO(bad_blob)) as elf:
            with self.assertRaises(ELFCompressionError) as caught:
                elf.get_dwarf_info()
        message = str(caught.exception)
        self.assertIn(f"'{name}'", message)
        self.assertRegex(message, r'0x[0-9a-f]+\.\.0x[0-9a-f]+')

    def test_truncated_gnu_zdebug_info_raises_with_range(self):
        bad_blob, name = zdebug_blob(flavor='gnu', truncate_tail=4)
        with ELFFile(BytesIO(bad_blob)) as elf:
            with self.assertRaises(ELFCompressionError) as caught:
                elf.get_dwarf_info()
        message = str(caught.exception)
        self.assertIn(f"'{name}'", message)
        self.assertRegex(message, r'0x[0-9a-f]+\.\.0x[0-9a-f]+')

    def test_corrupt_zlib_magic_reported_for_section(self):
        blob, name = zdebug_blob(flavor='gnu')
        # Overwrite the ZLIB magic at the debug section's file offset.
        with ELFFile(BytesIO(blob)) as elf:
            section = elf.get_section_by_name(name)
            offset = section['sh_offset']
        mutated = bytearray(blob)
        mutated[offset:offset + 4] = b'XXXX'
        with ELFFile(BytesIO(bytes(mutated))) as elf:
            with self.assertRaises(ELFCompressionError) as caught:
                elf.get_dwarf_info()
        self.assertIn(name, str(caught.exception))
        self.assertIn('Invalid compression type', str(caught.exception))


class TestNoCrossSectionBorrowing(unittest.TestCase):
    def test_out_of_range_name_does_not_borrow_neighbour(self):
        # The symbol's st_name points far past the 11-byte-ish plain
        # string table; the neighbour section contains the same name.
        strtab = b'\x00real_name\x00'
        bad_offset = 50
        self.assertGreaterEqual(bad_offset, len(strtab))

        blob, _ = symbol_archive_blob(
            compress_strtab=False, bad_name_offset=bad_offset,
            decoy_same_name=True)

        # The raw file really does contain the tempting decoy after the
        # string table's declared range (documenting the old leak).
        self.assertIn(b'alpha_func\x00', blob)

        with ELFFile(BytesIO(blob)) as elf:
            strtab_section = elf.get_section_by_name('.strtab')
            with self.assertRaises(ELFParseError) as caught:
                strtab_section.get_string(bad_offset)
            message = str(caught.exception)
            self.assertIn("'.strtab'", message)
            self.assertRegex(message, r'0x[0-9a-f]+\.\.0x[0-9a-f]+')

            symtab = elf.get_section_by_name('.symtab')
            with self.assertRaises(ELFParseError):
                symtab.get_symbol(1)
            with self.assertRaises(ELFParseError):
                list(symtab.iter_symbols())

            # Address reverse lookup must not surface a borrowed symbol.
            with self.assertRaises(ELFParseError):
                reverse_lookup(elf, 0x401010)

    def test_out_of_range_name_in_compressed_strtab_rejected(self):
        blob, _ = symbol_archive_blob(
            compress_strtab=True, bad_name_offset=999)
        with ELFFile(BytesIO(blob)) as elf:
            with self.assertRaises(ELFParseError) as caught:
                list(elf.get_section_by_name('.symtab').iter_symbols())
        self.assertIn("'.zstrtab'", str(caught.exception))


    def test_implausible_chdr_size_reported_as_compression_error(self):
        blob, name = zdebug_blob(flavor='chdr')
        with ELFFile(BytesIO(blob)) as elf:
            offset = elf.get_section_by_name(name)['sh_offset']
        mutated = bytearray(blob)
        # Elf64_Chdr.ch_size is the 8-byte field right after ch_type/ch_reserved.
        mutated[offset + 8:offset + 16] = b'\xff' * 8
        with ELFFile(BytesIO(bytes(mutated))) as elf:
            with self.assertRaises(ELFCompressionError) as caught:
                elf.get_section_by_name(name).data()
        self.assertIn(f"'{name}'", str(caught.exception))
        self.assertRegex(str(caught.exception), r'0x[0-9a-f]+\.\.0x[0-9a-f]+')


if __name__ == '__main__':
    unittest.main()
