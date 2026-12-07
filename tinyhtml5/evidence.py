"""Forensic evidence captured while parsing documents.

The :class:`~tinyhtml5.parser.HTMLParser` can be reused to parse several
documents in a batch.  The objects defined here keep the reviewable
diagnostics of each document *separately* from the mutable parser instance:

* positions and event identities stay attached to the document that produced
  them, even after the parser is reused for another document;
* only the diagnostics of the tree that was actually adopted are retained —
  diagnostics emitted during a first encoding guess that is later re-read are
  discarded;
* the snapshots are immutable and store their own copies, so mutating the
  inputs (or the parser) after a batch cannot alter already collected evidence.

The legacy :attr:`~tinyhtml5.parser.HTMLParser.errors` list keeps its original
behavior and remains available for debugging.

"""

from copy import deepcopy
from dataclasses import dataclass, field
from types import MappingProxyType


@dataclass(frozen=True)
class Diagnostic:
    """A single reviewable parse diagnostic.

    :param error:
        Stable machine-readable identity of the event, for example
        ``"expected-closing-tag-but-got-eof"``.
    :param line:
        1-based line of the source position where the event was detected.
    :param column:
        0-based column of the source position where the event was detected.
    :param variables:
        Structured variables associated with the event (tag names, …), copied
        defensively and exposed read-only.
    :param encoding:
        Name of the character encoding actually used to decode the document
        when the event was recorded.
    :param encoding_confidence:
        Confidence of that encoding (``"certain"`` or ``"tentative"``).
    :param sequence:
        Monotonically increasing number identifying the event across all
        documents parsed by the same parser.

    """

    error: str
    line: int
    column: int
    variables: dict = field(default_factory=dict)
    encoding: str | None = None
    encoding_confidence: str | None = None
    sequence: int = 0

    def __init__(
        self,
        error,
        position,
        variables=None,
        encoding=None,
        encoding_confidence=None,
        sequence=0,
    ):
        line, column = position
        # Copy the variables so later mutation of the parser's datavars (or of
        # a caller-provided dict) can never reach the stored evidence.
        variables = deepcopy(variables) if variables else {}
        object.__setattr__(self, "error", error)
        object.__setattr__(self, "line", line)
        object.__setattr__(self, "column", column)
        object.__setattr__(self, "variables", MappingProxyType(variables))
        object.__setattr__(self, "encoding", encoding)
        object.__setattr__(self, "encoding_confidence", encoding_confidence)
        object.__setattr__(self, "sequence", sequence)

    @property
    def position(self):
        """Source position of the event as a ``(line, column)`` tuple."""
        return (self.line, self.column)

    @property
    def datavars(self):
        """Read-only structured variables of the event."""
        return self.variables


@dataclass(frozen=True)
class DocumentEvidence:
    """Reviewable diagnostics captured for one parsed document.

    Only diagnostics of the parse attempt whose tree was adopted are kept:
    diagnostics of a superseded encoding guess are filtered out, as are the
    low-level stream diagnostics (such as invalid code points) that are not
    meant for review.

    :param source:
        Identity of the document inside the batch: the ``source`` given to the
        parser, or the zero-based index of the document in the batch.
    :param diagnostics:
        Tuple of :class:`Diagnostic` objects, in emission order.
    :param encoding:
        Name of the encoding actually used for the adopted tree.
    :param encoding_confidence:
        Confidence of that encoding (``"certain"`` or ``"tentative"``).
    :param attempts:
        Number of parse attempts before the tree was adopted (``1`` for a
        document parsed without re-reading, ``2`` or more when the encoding
        was corrected).
    :param tree:
        The root element of the tree that was actually adopted.

    """

    source: object
    diagnostics: tuple
    encoding: str | None = None
    encoding_confidence: str | None = None
    attempts: int = 1
    tree: object = None

    def __iter__(self):
        return iter(self.diagnostics)

    def __len__(self):
        return len(self.diagnostics)

    def __getitem__(self, index):
        return self.diagnostics[index]
