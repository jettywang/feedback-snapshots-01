"""
class Renderer

Generates HTML from parsed token stream. Each instance has independent
copy of rules. Those can be rewritten with ease. Also, you can add new
rules if you create plugin and adds new token types.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import inspect
import re
from typing import Any, ClassVar, Protocol

from .common.utils import MD_TRIM_RE, escapeHtml, mdTrim, unescapeAll
from .token import Token
from .utils import EnvType, OptionsDict

#: ``env`` key that selects the fence rendering scope.
FENCE_SCOPE_ENV_KEY = "fence_scope"
#: Scope value for the editor-internal preview, which retains retrieval tags.
FENCE_SCOPE_INTERNAL = "internal"
#: Reserved info-field key (and exported data-attribute name) for the editor's
#: internal retrieval tags. It is never part of the public language contract.
FENCE_RETRIEVAL_TAGS_KEY = "retrieval-tags"
#: Data attribute carrying the parsed internal retrieval tags in preview output.
FENCE_RETRIEVAL_TAGS_ATTR = "data-retrieval-tags"
#: Data attribute carrying the complete normalized info string in preview output.
FENCE_INFO_ATTR = "data-fence-info"

#: Recognises the reserved retrieval-tag field inside a fence info suffix.
#: The key may be written ``retrieval-tags`` / ``retrieval_tags`` (or the short
#: ``tags`` alias); the value is a quoted string or a bare whitespace-free token.
_FENCE_TAG_FIELD_RE = re.compile(
    r"(?<![\w-])"
    r"(?:retrieval[_\-]tags|tags)"
    r"\s*[:=]\s*"
    r'(?P<value>"[^"]*"|\'[^\']*\'|[^\s]+)',
    flags=re.IGNORECASE,
)


@dataclass(frozen=True)
class FenceInfo:
    """Explicit field decomposition of a fence token's ``info`` string.

    The first whitespace-delimited word is the public language name (CommonMark
    convention). The reserved :data:`FENCE_RETRIEVAL_TAGS_KEY` field holds the
    editor-only retrieval tags. Everything else is the legacy public attribute
    text (the third ``highlight`` argument, ``langAttrs``).

    Instances are immutable and derived purely from ``token.info``; rendering a
    fence never writes these fields back onto the shared token.
    """

    language: str
    """Public language name (first info token), e.g. ``"python"``."""

    public_attrs: str
    """Approved remainder of the info string after internal tag fields are removed."""

    retrieval_tags: tuple[str, ...]
    """Internal retrieval tags parsed from the reserved field, in source order."""

    raw_info: str
    """The trimmed, entity-unescaped original info string."""

    has_tag_field: bool
    """Whether the info string contained the reserved retrieval-tag field."""


def parse_fence_info(info: str) -> FenceInfo:
    """Split a fence ``token.info`` string into explicit public/internal fields.

    The language split keeps the upstream
    ``MD_TRIM_RE.split(info, maxsplit=1)`` semantics, so ordinary suffixes such
    as ``"b  c  d"`` are returned verbatim as :attr:`FenceInfo.public_attrs` when
    they do not use the reserved tag field.

    :param info: The raw ``Token.info`` value of a ``fence`` token.
    """
    raw = mdTrim(unescapeAll(info)) if info else ""
    if not raw:
        return FenceInfo(
            language="",
            public_attrs="",
            retrieval_tags=(),
            raw_info="",
            has_tag_field=False,
        )

    arr = MD_TRIM_RE.split(raw, maxsplit=1)
    language = arr[0]
    remainder = arr[1] if len(arr) == 2 else ""

    tag_matches = list(_FENCE_TAG_FIELD_RE.finditer(remainder))
    if not tag_matches:
        # No explicit internal-tag field: preserve the legacy attrs text exactly.
        return FenceInfo(
            language=language,
            public_attrs=remainder,
            retrieval_tags=(),
            raw_info=raw,
            has_tag_field=False,
        )

    tags: list[str] = []
    for match in tag_matches:
        value = match.group("value")
        if len(value) >= 2 and value[0] in ("'", '"') and value[-1] == value[0]:
            value = value[1:-1]
        tags.extend(part.strip() for part in value.split(",") if part.strip())

    public_attrs = MD_TRIM_RE.sub(" ", _FENCE_TAG_FIELD_RE.sub("", remainder)).strip()
    return FenceInfo(
        language=language,
        public_attrs=public_attrs,
        retrieval_tags=tuple(tags),
        raw_info=raw,
        has_tag_field=True,
    )


def fence_scope_is_internal(env: EnvType | Mapping[str, Any] | None) -> bool:
    """Return whether a render ``env`` requests the editor-internal fence preview.

    The canonical switch is ``env={"fence_scope": "internal"}``. Truthy
    ``internal_preview`` / ``fence_preview="internal"`` and a nested
    ``env={"fence": {"scope": "internal"}}`` are accepted as aliases.
    """
    if not env:
        return False
    if env.get(FENCE_SCOPE_ENV_KEY) == FENCE_SCOPE_INTERNAL:
        return True
    if env.get("fence_preview") == FENCE_SCOPE_INTERNAL or env.get("internal_preview"):
        return True
    fence_env = env.get("fence")
    return (
        isinstance(fence_env, Mapping)
        and fence_env.get("scope") == FENCE_SCOPE_INTERNAL
    )


class RendererProtocol(Protocol):
    """The interface a renderer passed to ``MarkdownIt(renderer_cls=...)`` must have.

    ``MarkdownIt`` creates the renderer as ``renderer_cls(md)``, and its
    ``render`` and ``renderInline`` methods call only :meth:`render`.
    """

    __output__: ClassVar[str]
    """The name of the output format, e.g. ``"html"``.

    ``MarkdownIt.add_render_rule`` only applies rules whose ``fmt`` matches it.
    """

    def render(
        self, tokens: Sequence[Token], options: OptionsDict, env: EnvType
    ) -> Any:
        """Render a token stream to the output format."""


class RendererHTML(RendererProtocol):
    """Contains render rules for tokens. Can be updated and extended.

    Example:

    Each rule is called as independent static function with fixed signature:

    ::

        class Renderer:
            def token_type_name(self, tokens, idx, options, env) {
                # ...
                return renderedHTML

    ::

        class CustomRenderer(RendererHTML):
            def strong_open(self, tokens, idx, options, env):
                return '<b>'
            def strong_close(self, tokens, idx, options, env):
                return '</b>'

        md = MarkdownIt(renderer_cls=CustomRenderer)

        result = md.render(...)

    See https://github.com/markdown-it/markdown-it/blob/master/lib/renderer.js
    for more details and examples.
    """

    __output__ = "html"

    def __init__(self, parser: Any = None):
        self.rules = {
            k: v
            for k, v in inspect.getmembers(self, predicate=inspect.ismethod)
            if not k.startswith(("render", "_"))
        }

    def render(
        self, tokens: Sequence[Token], options: OptionsDict, env: EnvType
    ) -> str:
        """Takes token stream and generates HTML.

        :param tokens: list on block tokens to render
        :param options: params of parser instance
        :param env: additional data from parsed input

        """
        # Collect the fragments and join them once: repeated ``str +=`` is only
        # linear on interpreters that can extend a string in place (the default
        # CPython build), and quadratic in the output size elsewhere (e.g. PyPy,
        # GraalPy and free-threaded CPython 3.13).
        out: list[str] = []

        for i, token in enumerate(tokens):
            if token.type == "inline":
                if token.children:
                    out.append(self.renderInline(token.children, options, env))
            elif token.type in self.rules:
                out.append(self.rules[token.type](tokens, i, options, env))
            else:
                out.append(self.renderToken(tokens, i, options, env))

        return "".join(out)

    def renderInline(
        self, tokens: Sequence[Token], options: OptionsDict, env: EnvType
    ) -> str:
        """The same as ``render``, but for single token of `inline` type.

        :param tokens: list on block tokens to render
        :param options: params of parser instance
        :param env: additional data from parsed input (references, for example)
        """
        out: list[str] = []

        for i, token in enumerate(tokens):
            if token.type in self.rules:
                out.append(self.rules[token.type](tokens, i, options, env))
            else:
                out.append(self.renderToken(tokens, i, options, env))

        return "".join(out)

    def renderToken(
        self,
        tokens: Sequence[Token],
        idx: int,
        options: OptionsDict,
        env: EnvType,
    ) -> str:
        """Default token renderer.

        Can be overridden by custom function

        :param idx: token index to render
        :param options: params of parser instance
        """
        result = ""
        needLf = False
        token = tokens[idx]

        # Tight list paragraphs
        if token.hidden:
            return ""

        # Insert a newline between hidden paragraph and subsequent opening
        # block-level tag.
        #
        # For example, here we should insert a newline before blockquote:
        #  - a
        #    >
        #
        if token.block and token.nesting != -1 and idx and tokens[idx - 1].hidden:
            result += "\n"

        # Add token name, e.g. `<img`
        result += ("</" if token.nesting == -1 else "<") + token.tag

        # Encode attributes, e.g. `<img src="foo"`
        result += self.renderAttrs(token)

        # Add a slash for self-closing tags, e.g. `<img src="foo" /`
        if token.nesting == 0 and options["xhtmlOut"]:
            result += " /"

        # Check if we need to add a newline after this tag
        if token.block:
            needLf = True

            if token.nesting == 1 and (idx + 1 < len(tokens)):
                nextToken = tokens[idx + 1]

                if nextToken.type == "inline" or nextToken.hidden:
                    # Block-level tag containing an inline tag.
                    #
                    needLf = False

                elif nextToken.nesting == -1 and nextToken.tag == token.tag:
                    # Opening tag + closing tag of the same type. E.g. `<li></li>`.
                    #
                    needLf = False

        result += ">\n" if needLf else ">"

        return result

    @staticmethod
    def renderAttrs(token: Token) -> str:
        """Render token attributes to string."""
        result = ""

        for key, value in token.attrItems():
            result += " " + escapeHtml(key) + '="' + escapeHtml(str(value)) + '"'

        return result

    def renderInlineAsText(
        self,
        tokens: Sequence[Token] | None,
        options: OptionsDict,
        env: EnvType,
    ) -> str:
        """Special kludge for image `alt` attributes to conform CommonMark spec.

        Don't try to use it! Spec requires to show `alt` content with stripped markup,
        instead of simple escaping.

        :param tokens: list on block tokens to render
        :param options: params of parser instance
        :param env: additional data from parsed input
        """
        out: list[str] = []

        for token in tokens or []:
            if token.type in ("text", "code_inline"):
                out.append(token.content)
            elif token.type == "image":
                if token.children:
                    out.append(self.renderInlineAsText(token.children, options, env))
            elif token.type in ("html_inline", "html_block"):
                out.append(token.content)
            elif token.type in ("softbreak", "hardbreak"):
                out.append("\n")

        return "".join(out)

    ###################################################

    def list_item_open(
        self,
        tokens: Sequence[Token],
        idx: int,
        options: OptionsDict,
        env: EnvType,
    ) -> str:
        token = tokens[idx]
        result = self.renderToken(tokens, idx, options, env)
        if token.meta and "checked" in token.meta:
            checked_attr = ' checked=""' if token.meta["checked"] else ""
            disabled_attr = (
                "" if options.get("tasklists_editable", False) else ' disabled=""'
            )
            result += (
                '<input class="task-list-item-checkbox"'
                f'{disabled_attr} type="checkbox"{checked_attr}> '
            )
        return result

    def code_inline(
        self, tokens: Sequence[Token], idx: int, options: OptionsDict, env: EnvType
    ) -> str:
        token = tokens[idx]
        return (
            "<code"
            + self.renderAttrs(token)
            + ">"
            + escapeHtml(tokens[idx].content)
            + "</code>"
        )

    def code_block(
        self,
        tokens: Sequence[Token],
        idx: int,
        options: OptionsDict,
        env: EnvType,
    ) -> str:
        token = tokens[idx]

        return (
            "<pre"
            + self.renderAttrs(token)
            + "><code>"
            + escapeHtml(tokens[idx].content)
            + "</code></pre>\n"
        )

    def fence(
        self,
        tokens: Sequence[Token],
        idx: int,
        options: OptionsDict,
        env: EnvType,
    ) -> str:
        """Render a fenced code block through the public field convention.

        The info line is decomposed once by :func:`parse_fence_info`. The public
        highlighter receives only the approved public fields
        ``(content, language, public_attrs)``; internal retrieval tags are stripped
        from those arguments and from every renderer-produced attribute. A
        highlighter may still return a complete ``<pre>`` element, which bypasses
        the default wrapper exactly as in upstream markdown-it.

        Rendering is pure with respect to ``tokens``: class injection happens on
        a throwaway token copy, so the same parsed token stream can be rendered
        again through :meth:`fence_preview` or another public path in any order.
        """
        token = tokens[idx]
        fence_info = parse_fence_info(token.info)

        if fence_scope_is_internal(env):
            return self.fence_preview(tokens, idx, options, env)

        if options.highlight:
            highlighted = options.highlight(
                token.content, fence_info.language, fence_info.public_attrs
            ) or escapeHtml(token.content)
        else:
            highlighted = escapeHtml(token.content)

        if highlighted.startswith("<pre"):
            return highlighted + "\n"

        # If language exists, inject class gently, without modifying original token.
        # May be, one day we will add .deepClone() for token and simplify this part, but
        # now we prefer to keep things local.
        if fence_info.raw_info:
            # Fake token just to render attributes
            tmpToken = Token(type="", tag="", nesting=0, attrs=token.attrs.copy())
            tmpToken.attrJoin("class", options.langPrefix + fence_info.language)

            return (
                "<pre><code"
                + self.renderAttrs(tmpToken)
                + ">"
                + highlighted
                + "</code></pre>\n"
            )

        return (
            "<pre><code"
            + self.renderAttrs(token)
            + ">"
            + highlighted
            + "</code></pre>\n"
        )

    def fence_preview(
        self,
        tokens: Sequence[Token],
        idx: int,
        options: OptionsDict,
        env: EnvType,
    ) -> str:
        """Render the editor-internal preview of a fenced code block.

        This is the internal counterpart of :meth:`fence`. The code body is escaped
        verbatim and the original info fields remain available to the editor via
        ``data-retrieval-tags`` and ``data-fence-info`` attributes (plus the public
        language class). It never invokes the public ``highlight`` callback and
        never mutates the shared token.
        """
        token = tokens[idx]
        fence_info = parse_fence_info(token.info)

        # Throwaway token: attribute injection must not rewrite the parsed token.
        tmpToken = Token(type="", tag="", nesting=0, attrs=token.attrs.copy())
        if fence_info.language:
            tmpToken.attrJoin("class", options.langPrefix + fence_info.language)
        tmpToken.attrSet("data-fence-scope", FENCE_SCOPE_INTERNAL)
        tmpToken.attrSet(FENCE_RETRIEVAL_TAGS_ATTR, ",".join(fence_info.retrieval_tags))
        tmpToken.attrSet(FENCE_INFO_ATTR, fence_info.raw_info)

        return (
            "<pre><code"
            + self.renderAttrs(tmpToken)
            + ">"
            + escapeHtml(token.content)
            + "</code></pre>\n"
        )

    def image(
        self,
        tokens: Sequence[Token],
        idx: int,
        options: OptionsDict,
        env: EnvType,
    ) -> str:
        token = tokens[idx]

        # "alt" attr MUST be set, even if empty. Because it's mandatory and
        # should be placed on proper position for tests.
        if token.children:
            token.attrSet("alt", self.renderInlineAsText(token.children, options, env))
        else:
            token.attrSet("alt", "")

        return self.renderToken(tokens, idx, options, env)

    def hardbreak(
        self, tokens: Sequence[Token], idx: int, options: OptionsDict, env: EnvType
    ) -> str:
        return "<br />\n" if options.xhtmlOut else "<br>\n"

    def softbreak(
        self, tokens: Sequence[Token], idx: int, options: OptionsDict, env: EnvType
    ) -> str:
        return (
            ("<br />\n" if options.xhtmlOut else "<br>\n") if options.breaks else "\n"
        )

    def text(
        self, tokens: Sequence[Token], idx: int, options: OptionsDict, env: EnvType
    ) -> str:
        return escapeHtml(tokens[idx].content)

    def html_block(
        self, tokens: Sequence[Token], idx: int, options: OptionsDict, env: EnvType
    ) -> str:
        return tokens[idx].content

    def html_inline(
        self, tokens: Sequence[Token], idx: int, options: OptionsDict, env: EnvType
    ) -> str:
        return tokens[idx].content
