"""HTML parsing library based on the WHATWG HTML specification.

The parser is designed to be compatible with existing HTML found in the wild
and implements well-defined error recovery that is largely compatible with
modern desktop web browsers.

Example usage::

    import tinyhtml5
    tree = tinyhtml5.parse("/path/to/document.html")

"""

from .evidence import Diagnostic, DocumentEvidence
from .parser import HTMLParser, parse

__all__ = ["Diagnostic", "DocumentEvidence", "HTMLParser", "parse"]

VERSION = __version__ = "2.1.0"
