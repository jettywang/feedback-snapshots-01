#-------------------------------------------------------------------------------
# elftools example: elf_relocations.py
#
# An example of obtaining a relocation section from an ELF file and examining
# the relocation entries it contains.
#
# Eli Bendersky (eliben@gmail.com)
# This code is in the public domain
#-------------------------------------------------------------------------------
import sys

from elftools.common.exceptions import ELFRelocationCorruptEntry
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationHandler, RelocationSection


def process_file(filename):
    print('Processing file:', filename)
    with open(filename, 'rb') as f:
        elffile = ELFFile(f)

        # Read the .rela.dyn section from the file, by explicitly asking
        # ELFFile for this section
        # The section names are strings
        reladyn_name = '.rela.dyn'
        reladyn = elffile.get_section_by_name(reladyn_name)

        if not isinstance(reladyn, RelocationSection):
            print(f'  The file has no {reladyn_name} section')
        else:
            print(f'  {reladyn_name} section with {reladyn.num_relocations()} relocations')

            for reloc in reladyn.iter_relocations():
                print('    Relocation ({})'.format('RELA') if reloc.is_RELA() else 'REL')
                # Relocation entry attributes are available through item lookup
                print(f"      offset = {reloc['r_offset']:#x}")

        # For an object that is not linked yet, show which symbols already
        # have an address here versus which are resolved by the final link.
        if elffile['e_type'] == 'ET_REL':
            handler = RelocationHandler(elffile)
            for section in elffile.iter_sections():
                if not isinstance(section, RelocationSection):
                    continue
                try:
                    entries = handler.preview_section_relocations(section)
                except ELFRelocationCorruptEntry as error:
                    print(f'  {section.name}: corrupt relocation table: {error}')
                    continue
                for entry in entries:
                    if entry.status == 'resolved':
                        detail = f'-> {entry.target_offset:#x}'
                    elif entry.status == 'undefined':
                        detail = f'{entry.symbol_name!r} resolved at link time'
                    else:
                        detail = entry.reason
                    print(f'    [{entry.status}] {section.name} '
                          f'offset={entry.offset:#x}: {detail}')


if __name__ == '__main__':
    if sys.argv[1] == '--test':
        for filename in sys.argv[2:]:
            process_file(filename)
