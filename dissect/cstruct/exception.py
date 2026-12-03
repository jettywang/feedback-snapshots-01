from __future__ import annotations

import builtins
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence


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
    """A record could not be fully read while collecting forensic evidence.

    This is raised by :meth:`StructureMetaType.read_evidence`. The records that were read successfully
    are kept in :attr:`evidence`. The record that failed is described by :attr:`start` and :attr:`offset`
    (where the record started and where reading stopped), :attr:`stage` (the path of fields being read),
    :attr:`confirmed` (the fields that were fully read before the failure), :attr:`pending` (the fields that
    were not read yet) and :attr:`array_counts` (the count evidence for each dynamic array of the record that
    failed, with the count unresolved when it was not determined). The original exception is ``__cause__``.

    Args:
        message: A description of the error.
        start: The offset where the failing record started in the stream.
        offset: The offset in the stream where reading stopped.
        stage: The path of fields being read when the error occurred.
        confirmed: The names of the fields that were fully read before the failure.
        pending: The names of the fields that were not read yet.
        array_counts: The array count evidence collected for the failing record.
        evidence: The records that were read successfully before the error.
    """

    def __init__(
        self,
        message: str,
        *,
        start: int,
        offset: int,
        stage: Sequence[str] = (),
        confirmed: Sequence[str] = (),
        pending: Sequence[str] = (),
        array_counts: Mapping[str, Any] | None = None,
        evidence: Sequence[Any] = (),
    ) -> None:
        super().__init__(message)
        self.start: int = start
        self.offset: int = offset
        self.stage: tuple[str, ...] = tuple(stage)
        self.confirmed: tuple[str, ...] = tuple(confirmed)
        self.pending: tuple[str, ...] = tuple(pending)
        self.array_counts: dict[str, Any] = dict(array_counts or {})
        self.evidence: tuple[Any, ...] = tuple(evidence)

    @property
    def field(self) -> str | None:
        """The name of the field that failed, or ``None`` if the structure itself failed before any field."""
        return self.stage[-1] if self.stage else None

    @property
    def complete(self) -> bool:
        """Always ``False``: a failed record never counts as fully read evidence."""
        return False


class WriteError(Error, ValueError):
    """The value can't be written."""


class EOFError(Error, builtins.EOFError):
    """The data ends before the value does."""
