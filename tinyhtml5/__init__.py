"""HTML parsing library based on the WHATWG HTML specification.

The parser is designed to be compatible with existing HTML found in the wild
and implements well-defined error recovery that is largely compatible with
modern desktop web browsers.

Example usage::

    import tinyhtml5
    tree = tinyhtml5.parse("/path/to/document.html")

"""

from .context import (
    ContainerMismatchError,
    ContextualHTMLParser,
    ParseContext,
    ParseResult,
    approve_fragment,
    parse_document,
    parse_fragment,
)
from .parser import parse

__all__ = [
    "ContainerMismatchError",
    "ContextualHTMLParser",
    "ParseContext",
    "ParseResult",
    "approve_fragment",
    "parse",
    "parse_document",
    "parse_fragment",
]

VERSION = __version__ = "2.1.0"
