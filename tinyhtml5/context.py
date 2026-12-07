"""Context-bound HTML parsing.

A HTML fragment has no meaning on its own: the same markup parsed in a
``table`` context is interpreted differently than in a generic ``div``
context.  The editor can therefore send a table fragment that the reviewer
renders as plain text when it uses the wrong parsing context.

This module keeps the existing fragment semantics intact (including the
legal interpretation of fragments in table containers) while binding the
parsing context chosen for each call to its result.  The resulting
:class:`ParseResult` and its :class:`ParseContext` are immutable snapshots:
reusing the same parser for another parse never updates a record that was
already returned, and applications can reject a preview whose container
does not match the one expected for the fragment.

Example usage::

    parser = ContextualHTMLParser()
    result = parser.parse_fragment("<tr><td>编辑内容</td></tr>", "tbody")
    approve_fragment(result, "tbody")  # passes
    approve_fragment(result, "div")    # raises ContainerMismatchError

"""

from dataclasses import dataclass
from xml.etree.ElementTree import Element

from .parser import HTMLParser

__all__ = [
    "ContainerMismatchError",
    "ContextualHTMLParser",
    "ParseContext",
    "ParseResult",
    "approve_fragment",
    "parse_document",
    "parse_fragment",
]


class ContainerMismatchError(ValueError):
    """Raised when a fragment is approved against another container."""

    def __init__(self, expected, actual):
        self.expected = expected
        self.actual = actual
        super().__init__(
            f"Container mismatch: fragment was parsed in {actual!r}, "
            f"but {expected!r} was expected")


@dataclass(frozen=True, slots=True)
class ParseContext:
    """Immutable record of the context used for a single parse.

    :ivar kind:
        ``"fragment"`` or ``"document"``.
    :ivar container:
        Tag name of the fragment's container, or :obj:`None` for a complete
        document.
    :ivar scripting:
        Whether scripting was enabled during parsing.
    :ivar namespace_html_elements:
        Whether HTML elements were namespaced.

    """

    kind: str
    container: str | None
    scripting: bool
    namespace_html_elements: bool

    @property
    def is_fragment(self):
        """Whether this context describes a fragment parse."""
        return self.kind == "fragment"


@dataclass(frozen=True, slots=True)
class ParseResult:
    """Parsed tree bound to the immutable :class:`ParseContext` used."""

    element: Element
    context: ParseContext

    @property
    def container(self):
        """Container recorded by the parse context, :obj:`None` for documents."""
        return self.context.container

    def matches_container(self, container):
        """Return whether the fragment was parsed in ``container``."""
        return self.context.is_fragment and self.context.container == container

    def check_container(self, container):
        """Raise :class:`ContainerMismatchError` unless containers match."""
        if not self.matches_container(container):
            raise ContainerMismatchError(container, self.context.container)
        return self.element


class ContextualHTMLParser:
    """Parser returning context-bound, immutable results.

    Wraps :class:`~tinyhtml5.parser.HTMLParser` and reuses one parser
    instance across calls.  Every call returns a new :class:`ParseResult`
    carrying a frozen snapshot of the selected context, so contexts returned
    earlier are never affected by later parses.

    """

    def __init__(self, namespace_html_elements=True):
        self._parser = HTMLParser(namespace_html_elements)
        self.namespace_html_elements = namespace_html_elements

    def parse(self, document, **kwargs):
        """Parse a complete HTML document and bind it to a document context.

        The output contract of :meth:`HTMLParser.parse` is preserved: only the
        container-bound wrapper is added.

        """
        element = self._parser.parse(document, **kwargs)
        context = ParseContext(
            kind="document",
            container=None,
            scripting=bool(kwargs.get("scripting", False)),
            namespace_html_elements=self.namespace_html_elements,
        )
        return ParseResult(element=element, context=context)

    def parse_fragment(self, stream, container="div", **kwargs):
        """Parse a fragment in ``container`` and bind the context to it.

        :param stream: The HTML fragment to parse.
        :param container: Tag name of the fragment's container.

        """
        element = self._parser.parse_fragment(
            stream, container=container, **kwargs)
        context = ParseContext(
            kind="fragment",
            container=container,
            scripting=bool(kwargs.get("scripting", False)),
            namespace_html_elements=self.namespace_html_elements,
        )
        return ParseResult(element=element, context=context)


def approve_fragment(result, container):
    """Return the parsed element when ``result`` matches ``container``.

    :param result: A fragment :class:`ParseResult` to validate.
    :param container: Container tag name required by the reviewer.
    :raises ContainerMismatchError: if the bound container differs.
    :raises ValueError: if ``result`` comes from a document parse.

    """
    if not result.context.is_fragment:
        raise ValueError("Only fragment results can be approved by container")
    return result.check_container(container)


def parse_fragment(stream, container="div", **kwargs):
    """Parse a fragment using a one-shot :class:`ContextualHTMLParser`."""
    namespace_html_elements = kwargs.pop("namespace_html_elements", True)
    return ContextualHTMLParser(
        namespace_html_elements).parse_fragment(stream, container, **kwargs)


def parse_document(document, **kwargs):
    """Parse a document using a one-shot :class:`ContextualHTMLParser`."""
    namespace_html_elements = kwargs.pop("namespace_html_elements", True)
    return ContextualHTMLParser(namespace_html_elements).parse(document, **kwargs)
