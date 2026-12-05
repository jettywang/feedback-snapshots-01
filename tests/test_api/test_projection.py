"""Public projection of a parsed document (DLP redaction), see ``markdown_it.projection``."""

import pytest

from markdown_it import (
    MarkdownIt,
    SourceRange,
    as_ranges,
    find_source_range,
    project_tokens,
)


def _md(**options):
    md = MarkdownIt("commonmark", {"typographer": True, **options})
    md.enable(["smartquotes", "replacements"])
    return md


def _mark(src, text, occurrence=1):
    return find_source_range(src, text, occurrence)


def test_no_marks_is_the_existing_output():
    src = "公告：市场部与销售部。\n\n> 市场部\n"
    md = _md()
    assert md.render_public(src, []) == md.render(src)
    assert md.render_public(src, None) == md.render(src)


def test_only_selected_occurrence_is_collapsed():
    src = "公告：市场部与销售部，详见 `市场部` 说明。\n\n引用“市场部”时请注明。\n"
    md = _md()
    archive = md.render(src)
    public = md.render_public(src, [_mark(src, "市场部", 1)])
    assert archive == (
        "<p>公告：市场部与销售部，详见 <code>市场部</code> 说明。</p>\n"
        "<p>引用“市场部”时请注明。</p>\n"
    )
    assert "<strong>" not in public
    assert public == (
        "<p>公告：…与销售部，详见 <code>市场部</code> 说明。</p>\n"
        "<p>引用“市场部”时请注明。</p>\n"
    )
    # The archive output is unchanged and the same parse is reusable.
    assert md.render(src) == archive


def test_code_examples_keep_their_display():
    src = (
        "```python\nsecret = \"市场部\"\n```\n\n"
        "    market = \"市场部\"\n\n"
        "行内 `市场部` 与市场部。\n"
    )
    md = _md()
    fence_mark = _mark(src, "市场部", 1)
    indented_mark = _mark(src, "市场部", 2)
    inline_mark = _mark(src, "市场部", 3)
    prose_mark = _mark(src, "市场部", 4)

    # Each code constructor keeps its normal escaping and wrapper; only the
    # selected characters become the placeholder.
    assert "secret = &quot;…&quot;" in md.render_public(src, [fence_mark])
    assert "market = &quot;…&quot;" in md.render_public(src, [indented_mark])
    assert "secret = &quot;市场部&quot;" in md.render_public(src, [prose_mark])
    assert "行内 <code>…</code> 与市场部。" in md.render_public(src, [inline_mark])
    assert "行内 <code>市场部</code> 与…。" in md.render_public(src, [prose_mark])


def test_entity_expansion_is_atomic():
    src = "A&nbsp;市场部 B"
    md = _md()
    assert md.render(src) == "<p>A\xa0市场部 B</p>\n"
    # Selecting the `&nbsp;` source alone still collapses exactly that fragment.
    public = md.render_public(src, [(1, 7)])
    assert public == "<p>A…市场部 B</p>\n"
    # A mark that stops inside the entity does not swallow following text.
    partial = md.render_public(src, [(1, 4)])
    assert partial == "<p>A…市场部 B</p>\n"


def test_typographic_replacement_keeps_surrounding_text():
    src = "他说 (c) 部 与 ... 说明。"
    md = _md()
    archive = md.render(src)
    assert "©" in archive and "…" in archive
    abbr = _mark(src, "(c)")
    public = md.render_public(src, [abbr])
    assert public == "<p>他说 … 部 与 … 说明。</p>\n"


def test_smart_quote_pair_is_one_fragment():
    src = "他问“市场部”在哪儿。"
    md = _md()
    tokens = md.parse_public(src, [(0, len(src))])
    assert tokens  # parse itself must not fail with a full-document mark
    inside = _mark(src, "市场部")
    public = md.render_public(src, [inside])
    assert public == "<p>他问“…”在哪儿。</p>\n"


def test_quotes_crossing_inline_boundaries_still_map_linearly():
    # The ASCII quotes curl across a ``text -> strong -> text`` boundary; the
    # pieces must still be joined without losing their source map.
    src = '他说 "市场部 **很忙**" 了。'
    md = _md()
    assert md.render(src) == "<p>他说 “市场部 <strong>很忙</strong>” 了。</p>\n"
    opening = md.render_public(src, [(3, 4)])
    assert opening == "<p>他说 …市场部 <strong>很忙</strong>” 了。</p>\n"
    closing = md.render_public(src, [(14, 15)])
    assert closing == "<p>他说 “市场部 <strong>很忙</strong>… 了。</p>\n"


def test_marks_on_markup_do_not_expand_to_content():
    src = "**市场部**"
    md = _md()
    assert md.render_public(src, [(0, 2)]) == "<p><strong>市场部</strong></p>\n"
    assert md.render_public(src, [(2, 5)]) == "<p><strong>…</strong></p>\n"


def test_duplicate_names_in_quote_and_code_are_independent():
    src = "> 市场部与销售部，`市场部`\n\n市场部再次出现。\n"
    md = _md()
    first = _mark(src, "市场部", 1)
    public = md.render_public(src, [first])
    assert "<blockquote>" in public
    assert "<p>…与销售部，<code>市场部</code></p>" in public
    assert "市场部再次出现" in public


def test_image_alt_text_tracks_its_label():
    src = "![市场部](https://example.org/市场部)"
    md = _md()
    label = _mark(src, "市场部")
    public = md.render_public(src, [label])
    assert 'src="https://example.org/%E5%B8%82%E5%9C%BA%E9%83%A8"' in public
    # Alt text is presentation, not prose: it is left for the archive rules.
    assert 'alt="市场部"' in public
    assert 'alt="市场部"' in md.render(src)
    # The link destination is not visible prose, so a mark in it is inert.
    dest = find_source_range(src, "https://example.org/市场部")
    assert md.render_public(src, [dest]) == md.render(src)


def test_source_ranges_normalisation():
    assert as_ranges((3, 5)) == [SourceRange(3, 5)]
    assert as_ranges({"start": 1, "end": 3}) == [SourceRange(1, 3)]
    assert as_ranges([(1, 2), SourceRange(4, 6)]) == [
        SourceRange(1, 2),
        SourceRange(4, 6),
    ]
    with pytest.raises(ValueError):
        SourceRange(5, 3)


def test_find_source_range_occurrence():
    src = "市场部 市场部"
    assert find_source_range(src, "市场部", 1) == SourceRange(0, 3)
    assert find_source_range(src, "市场部", 2) == SourceRange(4, 7)
    with pytest.raises(ValueError):
        find_source_range(src, "市场部", 3)


def test_placeholder_is_configurable():
    src = "市场部"
    md = _md()
    assert md.render_public(src, [(0, 3)], placeholder="[已隐藏]") == (
        "<p>[已隐藏]</p>\n"
    )


def test_project_tokens_does_not_mutate_input():
    src = "公告：市场部。"
    md = _md()
    tokens = md.parse(src, {"source_spans": True})
    projected = project_tokens(tokens, [(3, 6)])
    assert md.renderer.render(tokens, md.options, {}) == md.render(src)
    assert "…" in md.renderer.render(projected, md.options, {})


def test_strikethrough_and_unmatched_markers_keep_their_spans():
    src = "a ~~b~~ c ~~未闭合"
    md = _md().enable("strikethrough")
    # Trailing literal markers must not make source recording fail.
    public = md.render_public(src, [find_source_range(src, "未闭合")])
    assert "<p>a <s>b</s> c ~~…</p>\n" == public


@pytest.mark.parametrize(
    "src",
    [
        'a*`**~~[x](u)&nbsp;**<b>  ',
        '\\*\xa0`<b>**-<b>**-',
        '**&nbsp;**[x](u)_\\*![a](u)a',
        '**a**\na**',
        '~~~~~x~~~~~ ~~~ab~~~',
        '![a](u)**-_|&nbsp;&nbsp;**![a](u)',
    ],
)
def test_marker_recovery_never_breaks_projection(src):
    # These inputs exercise unusual literal-marker recovery paths; a mark
    # anywhere in the source must still render and keep the archive equal.
    md = _md().enable(["strikethrough", "table", "linkify"])
    archive = md.render(src)
    assert md.render_public(src, []) == archive
    for start in range(0, len(src), 3):
        public = md.render_public(src, [(start, min(start + 3, len(src)))])
        assert isinstance(public, str)


def test_multiple_marks_collapse_to_one_fragment_each():
    src = "市场部与销售部"
    md = _md()
    marks = [find_source_range(src, "市场部"), find_source_range(src, "销售部")]
    assert md.render_public(src, marks) == "<p>…与…</p>\n"
