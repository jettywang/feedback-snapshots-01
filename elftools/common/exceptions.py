#-------------------------------------------------------------------------------
# elftools: common/exceptions.py
#
# Exception classes for elftools
#
# Eli Bendersky (eliben@gmail.com)
# This code is in the public domain
#-------------------------------------------------------------------------------
class ELFError(Exception):
    pass

class ELFRelocationError(ELFError):
    pass

class _ELFRelocationContextError(ELFRelocationError):
    """ Base for relocation errors that identify the entry they came from.

        The attributes make it possible to attribute a failure to the exact
        relocation section, entry and symbol, so a batch reader can report a
        problem against the object that actually owns it.
    """
    def __init__(
        self,
        message: str,
        *,
        section_name: str | None = None,
        section_offset: int | None = None,
        entry_index: int | None = None,
        symbol_index: int | None = None,
        symbol_name: str | None = None,
    ) -> None:
        super().__init__(message)
        self.section_name = section_name
        self.section_offset = section_offset
        self.entry_index = entry_index
        self.symbol_index = symbol_index
        self.symbol_name = symbol_name

class ELFRelocationUndefinedSymbol(_ELFRelocationContextError):
    """ A relocation refers to a symbol that only the final link resolves.

        This is a normal, well-formed state for an unlinked object; it is not
        corruption and must stay distinguishable from missing bytes.
    """

class ELFRelocationCorruptEntry(_ELFRelocationContextError):
    """ A relocation table or one of its entries is malformed or incomplete.

        Raised when the declared table boundary cannot be trusted, for
        example a short final entry, an out-of-range symbol reference, or a
        symbol table that cannot be read.
    """

class ELFParseError(ELFError):
    pass

class ELFCompressionError(ELFError):
    pass

class DWARFError(Exception):
    pass
