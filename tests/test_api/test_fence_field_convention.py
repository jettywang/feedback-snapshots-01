"""Explicit public field convention for fenced-code highlighting.

The editor keeps internal retrieval tags in the fence info line. The public
rendering contract is:

* only the public language name (plus sanitized public attrs) is passed to the
  registered ``highlight`` callback;
* internal tag fields never reach callback arguments or exported HTML attributes;
* the editor-internal preview (``env={"fence_scope": "internal"}`` or the
  ``fence_preview`` render rule) still reads the original tags back as
  ``data-retrieval-tags`` / ``data-fence-info`` attributes;
* rendering the same parsed token stream in any interleaved order never rewrites
  the token and never changes either product.

The acceptance scenario below drives one shared token through the internal
preview and the three public highlighter outcomes (complete ``<pre>``, content
fragment, and default escaping fallback), then re-reads the emitted HTML with a
browser-like parser.
"""

from __future__ import annotations

import copy
from html.parser import HTMLParser
from typing import cast

import pytest

from markdown_it import MarkdownIt
from markdown_it.common.utils import escapeHtml
from markdown_it.renderer import (
    FENCE_INFO_ATTR,
    FENCE_RETRIEVAL_TAGS_ATTR,
    FENCE_RETRIEVAL_TAGS_KEY,
    RendererHTML,
    parse_fence_info,
)
from markdown_it.token import Token

LANGUAGE = "python"
TAGS = ("alpha-7", "search-index")
RAW_INFO = f"{LANGUAGE} retrieval-tags={','.join(TAGS)}"

# The code body deliberately repeats the internal tag words (and even the tag
# field spelling): a fix that stripped tags from the whole document/HTML would
# corrupt this body. The renderer only ever decomposes ``token.info``.
CODE_BODY = (
    "# alpha-7 and search-index are retrieval words in the code body\n"
    'TAG_SPELLING = "retrieval-tags=alpha-7"\n'
    "if value < limit and value > 0:\n"
    '    print("search-index alpha-7")\n'
)

MARKDOWN_SOURCE = f"```{RAW_INFO}\n{CODE_BODY}```\n"


class _DomNode:
    """Minimal DOM node sufficient to re-read rendered HTML like a browser."""

    __slots__ = ("tag", "attrs", "children", "text_parts")

    def __init__(self, tag: str, attrs: list[tuple[str, str | None]]):
        self.tag = tag
        self.attrs: dict[str, str] = {
            key: (value if value is not None else "") for key, value in attrs
        }
        self.children: list[_DomNode] = []
        self.text_parts: list[str] = []

    def text_content(self) -> str:
        parts = list(self.text_parts)
        parts.extend(child.text_content() for child in self.children)
        return "".join(parts)

    def find_all(self, tag: str) -> list[_DomNode]:
        found: list[_DomNode] = []
        for child in self.children:
            if child.tag == tag:
                found.append(child)
            found.extend(child.find_all(tag))
        return found

    def all_attrs(self) -> list[tuple[str, str]]:
        result = list(self.attrs.items())
        for child in self.children:
            result.extend(child.all_attrs())
        return result


_VOID_HTML_TAGS = frozenset(
    {
        "br",
        "img",
        "hr",
        "input",
        "meta",
        "link",
        "area",
        "base",
        "col",
        "embed",
        "source",
        "track",
        "wbr",
    }
)


class _DomBuilder(HTMLParser):
    """Build a small tree from an HTML fragment (entity references decoded)."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.root = _DomNode("#root", [])
        self.stack: list[_DomNode] = [self.root]

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        node = _DomNode(tag, attrs)
        self.stack[-1].children.append(node)
        if tag not in _VOID_HTML_TAGS:
            self.stack.append(node)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.stack[-1].children.append(_DomNode(tag, attrs))

    def handle_endtag(self, tag: str) -> None:
        for depth in range(len(self.stack) - 1, 0, -1):
            if self.stack[depth].tag == tag:
                del self.stack[depth:]
                return

    def handle_data(self, data: str) -> None:
        self.stack[-1].text_parts.append(data)


def browser_read(html_fragment: str) -> _DomNode:
    """Parse rendered HTML the way a browser would expose elements and text."""
    builder = _DomBuilder()
    builder.feed(html_fragment)
    builder.close()
    return builder.root


def read_code_element(html_fragment: str) -> _DomNode:
    code_nodes = browser_read(html_fragment).find_all("code")
    assert len(code_nodes) == 1, f"expected exactly one <code>, got {code_nodes}"
    return code_nodes[0]


class ScriptedHighlighter:
    """Recording highlighter whose return value switches between the three paths."""

    def __init__(self, mode: str = "fragment") -> None:
        self.mode = mode
        self.calls: list[tuple[str, str, str, str]] = []

    def set_mode(self, mode: str) -> None:
        self.mode = mode

    def __call__(self, content: str, lang: str, attrs: str) -> str:
        self.calls.append((self.mode, content, lang, attrs))
        if self.mode == "full":
            # A registered highlighter that owns the whole block element.
            return (
                '<pre class="highlight"><code class="language-'
                + lang
                + '">'
                + escapeHtml(content)
                + "</code></pre>"
            )
        if self.mode == "fragment":
            # Only an inner content fragment; the renderer supplies <pre><code>.
            return '<span class="tok-hl">' + escapeHtml(content) + "</span>"
        if self.mode == "fallback":
            # Falsy result: the renderer escapes the body with its default wrapper.
            return ""
        raise AssertionError(f"unknown highlighter mode: {self.mode}")


def _parse_shared_token() -> tuple[MarkdownIt, list[Token], Token]:
    md = MarkdownIt(options_update={"highlight": ScriptedHighlighter()})
    tokens = md.parse(MARKDOWN_SOURCE)
    assert len(tokens) == 1
    token = tokens[0]
    assert token.type == "fence"
    assert token.info == RAW_INFO
    assert token.content == CODE_BODY
    return md, tokens, token


def test_parse_fence_info_field_convention() -> None:
    assert FENCE_RETRIEVAL_TAGS_KEY == "retrieval-tags"
    canonical = parse_fence_info(
        f"{LANGUAGE} {FENCE_RETRIEVAL_TAGS_KEY}={','.join(TAGS)}"
    )
    assert canonical.retrieval_tags == TAGS

    info = parse_fence_info(RAW_INFO)
    assert info.language == LANGUAGE
    assert info.public_attrs == ""
    assert info.retrieval_tags == TAGS
    assert info.raw_info == RAW_INFO
    assert info.has_tag_field is True

    # The legacy suffix contract is preserved verbatim when no tag field is used,
    # including the internal double spaces pinned by test_highlight_arguments.
    legacy = parse_fence_info("a  b  c  d")
    assert legacy.language == "a"
    assert legacy.public_attrs == "b  c  d"
    assert legacy.retrieval_tags == ()
    assert legacy.has_tag_field is False

    # Underscore alias, short alias and quoted comma-separated values.
    assert parse_fence_info("python retrieval_tags=x,y").retrieval_tags == ("x", "y")
    assert parse_fence_info('python tags="a, b"').retrieval_tags == ("a", "b")
    mixed = parse_fence_info("python some-attr=keep retrieval-tags=t1,t2 tail")
    assert mixed.retrieval_tags == ("t1", "t2")
    assert "retrieval-tags" not in mixed.public_attrs
    assert "some-attr=keep" in mixed.public_attrs
    assert mixed.public_attrs.endswith("tail")

    assert parse_fence_info("").language == ""
    assert parse_fence_info("   ").raw_info == ""


def test_public_callback_receives_only_approved_fields() -> None:
    recorder = ScriptedHighlighter("fragment")
    md = MarkdownIt(options_update={"highlight": recorder})
    token = md.parse(MARKDOWN_SOURCE)[0]

    html = md.renderer.render([token], md.options, {})

    assert len(recorder.calls) == 1
    mode, content, lang, attrs = recorder.calls[0]
    assert mode == "fragment"
    assert content == CODE_BODY  # body handed over unchanged
    assert lang == LANGUAGE  # only the language name is public
    assert attrs == ""  # internal tag field removed from public attrs
    assert "retrieval-tags" not in lang
    assert all(tag not in attrs for tag in TAGS)

    code = read_code_element(html)
    assert code.attrs.get("class") == "language-python"
    assert code.text_content() == CODE_BODY


def test_internal_preview_keeps_original_tags() -> None:
    md = MarkdownIt()
    renderer = cast(RendererHTML, md.renderer)
    token = md.parse(MARKDOWN_SOURCE)[0]

    html = renderer.render([token], md.options, {"fence_scope": "internal"})
    code = read_code_element(html)

    assert code.attrs.get("class") == "language-python"
    assert code.attrs.get(FENCE_RETRIEVAL_TAGS_ATTR) == ",".join(TAGS)
    assert code.attrs.get(FENCE_INFO_ATTR) == RAW_INFO
    assert code.attrs.get("data-fence-scope") == "internal"
    assert code.text_content() == CODE_BODY

    # Alias env switches and the explicit preview rule produce the same product.
    via_flag = renderer.render([token], md.options, {"internal_preview": True})
    via_alias = renderer.render([token], md.options, {"fence_preview": "internal"})
    via_nested = renderer.render([token], md.options, {"fence": {"scope": "internal"}})
    via_rule = str(renderer.rules["fence_preview"]([token], 0, md.options, {}))
    assert via_flag == via_alias == via_nested == via_rule == html

    # End-to-end public entry with an internal env still carries the tags.
    end_to_end = md.render(MARKDOWN_SOURCE, {"fence_scope": "internal"})
    assert read_code_element(end_to_end).attrs[FENCE_INFO_ATTR] == RAW_INFO


@pytest.mark.parametrize("mode", ["full", "fragment", "fallback"])
def test_three_public_paths_reread_code_and_attributes(mode: str) -> None:
    recorder = ScriptedHighlighter(mode)
    md = MarkdownIt(options_update={"highlight": recorder})
    tokens = md.parse(MARKDOWN_SOURCE)

    html = md.renderer.render(tokens, md.options, {})

    call = recorder.calls[0]
    assert call[1] == CODE_BODY
    assert call[2] == LANGUAGE
    assert call[3] == ""

    root = browser_read(html)
    code = read_code_element(html)
    assert code.text_content() == CODE_BODY  # identical text, tag words included

    if mode == "full":
        # The callback owns the complete <pre> element and carried the public class.
        assert code.attrs.get("class") == "language-python"
        assert html.startswith('<pre class="highlight">')
    else:
        assert code.attrs.get("class") == "language-python"

    # No internal field may survive as an attribute or markup hook in public output.
    attr_names = {name for name, _ in root.all_attrs()}
    assert FENCE_RETRIEVAL_TAGS_ATTR not in attr_names
    assert FENCE_INFO_ATTR not in attr_names
    assert "data-fence-scope" not in attr_names
    assert "retrieval-tags" not in " ".join(str(value) for _, value in root.all_attrs())
    assert "data-retrieval-tags" not in html
    assert "data-fence-info" not in html


def test_interleaved_internal_and_public_paths_share_one_token() -> None:
    md, tokens, token = _parse_shared_token()
    renderer = cast(RendererHTML, md.renderer)
    recorder = md.options.highlight
    assert isinstance(recorder, ScriptedHighlighter)
    options = md.options

    token_snapshot = copy.deepcopy(token)
    tokens_snapshot = copy.deepcopy(tokens)

    internal_outputs: list[str] = []
    public_outputs: dict[str, str] = {}
    recorded_modes: list[str] = []

    def internal_via_env() -> str:
        output = renderer.render(tokens, options, {"fence_scope": "internal"})
        internal_outputs.append(output)
        return output

    def public_path(mode: str) -> str:
        recorder.set_mode(mode)
        output = renderer.render(tokens, options, {})
        public_outputs[mode] = output
        recorded_modes.append(mode)
        return output

    # Interleave: internal, full, internal-rule, fragment, internal-flag,
    # fallback, internal-alias. The same token stream is used for every call.
    internal_via_env()
    public_path("full")
    internal_outputs.append(
        str(renderer.rules["fence_preview"](tokens, 0, options, {}))
    )
    public_path("fragment")
    internal_outputs.append(
        renderer.render(tokens, options, {"internal_preview": True})
    )
    public_path("fallback")
    internal_outputs.append(
        renderer.render(tokens, options, {"fence_preview": "internal"})
    )

    # The public recorder saw exactly the three public paths, in order, and the
    # internal preview calls never went through the public highlighter.
    assert recorded_modes == ["full", "fragment", "fallback"]
    assert [call[0] for call in recorder.calls] == ["full", "fragment", "fallback"]
    for _, content, lang, attrs in recorder.calls:
        assert content == CODE_BODY
        assert lang == LANGUAGE
        assert attrs == ""

    # Every internal preview is byte-identical and still carries the full tags.
    assert len(internal_outputs) == 4
    assert all(output == internal_outputs[0] for output in internal_outputs)
    internal_code = read_code_element(internal_outputs[0])
    assert internal_code.attrs[FENCE_RETRIEVAL_TAGS_ATTR] == ",".join(TAGS)
    assert internal_code.attrs[FENCE_INFO_ATTR] == RAW_INFO
    assert internal_code.text_content() == CODE_BODY

    # Each public product re-reads with the exact body and only public attributes.
    for output in public_outputs.values():
        code = read_code_element(output)
        assert code.text_content() == CODE_BODY
        assert code.attrs.get("class") == "language-python"
        root = browser_read(output)
        assert FENCE_RETRIEVAL_TAGS_ATTR not in {name for name, _ in root.all_attrs()}
        assert FENCE_INFO_ATTR not in {name for name, _ in root.all_attrs()}

    # The token itself (and the stream) were never rewritten by any product.
    assert token == token_snapshot
    assert tokens == tokens_snapshot
    assert token.info == RAW_INFO
    assert token.content == CODE_BODY
    assert token.attrs == {}
    assert token.meta == {}

    # Reverse order on the SAME token: public products first must not change the
    # internal product, and vice versa. A second renderer configuration shares
    # the identical parsed token objects.
    reverse_recorder = ScriptedHighlighter("fallback")
    md_reverse = MarkdownIt(options_update={"highlight": reverse_recorder})
    reverse_internal = md_reverse.renderer.render(
        tokens, md_reverse.options, {"fence_scope": "internal"}
    )
    reverse_fallback = md_reverse.renderer.render(tokens, md_reverse.options, {})
    reverse_recorder.set_mode("fragment")
    reverse_fragment = md_reverse.renderer.render(tokens, md_reverse.options, {})
    reverse_recorder.set_mode("full")
    reverse_full = md_reverse.renderer.render(tokens, md_reverse.options, {})
    reverse_internal_again = md_reverse.renderer.render(
        tokens, md_reverse.options, {"fence_scope": "internal"}
    )

    assert reverse_internal == internal_outputs[0]
    assert reverse_internal_again == internal_outputs[0]
    assert reverse_fallback == public_outputs["fallback"]
    assert reverse_fragment == public_outputs["fragment"]
    assert reverse_full == public_outputs["full"]
    assert token == token_snapshot


def test_default_renderer_without_highlighter_strips_tags() -> None:
    md = MarkdownIt()  # highlight is None
    tokens = md.parse(MARKDOWN_SOURCE)
    html = md.renderer.render(tokens, md.options, {})
    code = read_code_element(html)
    assert code.text_content() == CODE_BODY
    assert code.attrs == {"class": "language-python"}
    assert FENCE_RETRIEVAL_TAGS_ATTR not in html
    assert FENCE_INFO_ATTR not in html
    assert tokens[0].info == RAW_INFO
