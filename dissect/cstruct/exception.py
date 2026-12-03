from __future__ import annotations

import builtins
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Sequence


class Error(Exception):
    """Base class for all exceptions."""


class DefinitionError(Error, ValueError):
    """A type definition is invalid."""


class LexerError(DefinitionError):
    """The type definition can't be tokenized."""


class ParserError(DefinitionError):
    """The type definition can't be parsed."""


class ResolveError(DefinitionError):
    """The type definition can't be resolved."""


class ExpressionParserError(DefinitionError):
    """The expression can't be parsed."""


class UnknownIdentifierError(ExpressionParserError):
    """The identifier is not defined."""


class ReadError(Error, ValueError):
    """The data can't be parsed."""


class NullPointerDereference(ReadError):
    """A pointer is null, but it was dereferenced."""


class StructureReadError(ReadError):
    """A structure can't be fully read, while reading one or more records with forensic evidence.

    The records that were read successfully are kept in :attr:`evidence`, and the offsets at which the failing
    record started and where the stream stopped are kept in :attr:`start` and :attr:`offset`. The :attr:`stage`
    is the path of fields being read, from the outermost structure to the field that failed, and :attr:`field`
    is its last element. :attr:`field_offset` is the offset where that field started, or ``None`` if it isn't
    known yet. The original error is available as ``__cause__``.

    Args:
        message: A description of the error.
        start: The offset where the failing record started in the stream.
        offset: The offset in the stream where reading stopped.
        stage: The path of fields being read when the error occurred.
        field_offset: The offset where the failing field started, if known.
        evidence: The records that were read successfully before the error, each with its range in the stream.
    """

    def __init__(
        self,
        message: str,
        *,
        start: int,
        offset: int,
        stage: Sequence[str],
        field_offset: int | None = None,
        evidence: Sequence[Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.start: int = start
        self.offset: int = offset
        self.stage: tuple[str, ...] = tuple(stage)
        self.field_offset: int | None = field_offset
        self.evidence: tuple[Any, ...] = tuple(evidence or ())

    @property
    def field(self) -> str | None:
        """The name of the field that failed, or ``None`` if the structure itself failed before any field."""
        return self.stage[-1] if self.stage else None


class WriteError(Error, ValueError):
    """The value can't be written."""


class EOFError(Error, builtins.EOFError):
    """The data ends before the value does."""
