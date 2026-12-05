# ruff: noqa: RUF001
"""Acceptance workflow for incremental archive preview.

The same short archive drives two kinds of edit plus an undo.  Every step is
compared against an independent full re-read with identical settings:

* the final token tree must match ``md.parse`` exactly (including line maps);
* rendered HTML and resolved link targets must match ``md.render``;
* the invalidation report must only cover blocks the edit can actually
  affect, while unaffected blocks keep their stable review identifiers.

Two deliberately weak engines are checked as controls so the suite also
demonstrates what an unacceptable implementation looks like.
"""

from __future__ import annotations

from markdown_it import MarkdownIt
from markdown_it.incremental import IncrementalMarkdown, InvalidationReport
from markdown_it.incremental.document import Block
from markdown_it.utils import EnvType

from .naive_engines import FullRebroadcastEngine, LineOnlyEngine

ARCHIVE = """# 归档标题

重复文本第一段，见 [站点][home]。

重复文本第一段，见 [站点][home]。

- 外层第一项
    - 嵌套项 A
    - 嵌套项 B
- 外层第二项

末段引用 ![图][pic]，再次出现重复文本第一段。

[home]: https://example.com/old "旧地址"
[pic]: https://img.example.com/p.png
"""

NEW_DEFINITION = '[home]: https://example.com/new "新地址"'


def _line_index(source: str, prefix: str) -> int:
    return next(
        i for i, line in enumerate(source.split("\n")) if line.startswith(prefix)
    )


def _full_signature(md: MarkdownIt, source: str) -> tuple[object, ...]:
    tokens = md.parse(source, {})
    return IncrementalMarkdown._token_signature(tokens)


def _assert_matches_full_reread(doc: IncrementalMarkdown, md: MarkdownIt) -> None:
    source = doc.source
    assert _full_signature(md, source) == IncrementalMarkdown._token_signature(
        doc.tokens()
    )
    assert md.render(source) == doc.render()
    full_env: EnvType = {}
    md.parse(source, full_env)
    assert full_env.get("references", {}) == doc.env.get("references", {})


def _anchor_ids(doc: IncrementalMarkdown) -> dict[int, tuple[str, str]]:
    return {b.block_id: (b.opener_type, b.text) for b in doc.blocks}


def test_reference_definition_edit_only_rebuilds_dependent_blocks() -> None:
    md = MarkdownIt("commonmark")
    doc = IncrementalMarkdown.from_source(md, ARCHIVE)
    initial = _anchor_ids(doc)
    def_line = _line_index(ARCHIVE, "[home]:")

    report = doc.apply_edit(def_line, def_line + 1, NEW_DEFINITION)

    assert isinstance(report, InvalidationReport)
    assert report.ref_defs_changed == frozenset({"HOME"})
    # Only the two paragraphs referencing [home] are rebuilt; heading, list,
    # image paragraph and the definition blocks keep their identifiers.
    assert report.rebuilt_block_ids == frozenset({1, 2})
    assert report.reused_block_ids == frozenset({0, 3, 4})
    assert report.new_block_ids == frozenset()
    assert report.retired_block_ids == frozenset()
    # The reparsed span is confined to the edited definition line's block.
    assert report.reparsed_lines == (def_line, def_line + 1)

    assert _anchor_ids(doc) == initial
    assert all(doc.is_live(block_id) for block_id in initial)
    _assert_matches_full_reread(doc, md)

    targets = [link.get("href", link.get("src")) for link in doc.links()]
    assert targets == [
        "https://example.com/new",
        "https://example.com/new",
        "https://img.example.com/p.png",
    ]
    titles = [link.get("title") for link in doc.links()]
    assert titles == ["新地址", "新地址", None]


def test_structural_list_edit_shifts_block_boundaries_but_keeps_anchors() -> None:
    md = MarkdownIt("commonmark")
    doc = IncrementalMarkdown.from_source(md, ARCHIVE)
    initial = _anchor_ids(doc)
    item_line = _line_index(ARCHIVE, "- 外层第二项")

    report = doc.apply_edit(item_line, item_line + 1, "\n外层第二项现在是独立段落")

    # The list block is split: old list id retires, a smaller list and a new
    # paragraph take its place.
    assert report.retired_block_ids == frozenset({3})
    assert report.new_block_ids == frozenset({5, 6})
    assert report.ref_defs_changed == frozenset()
    # Heading and the two repeated paragraphs keep their cached output.  The
    # trailing paragraph keeps its identifier but is rebuilt because its source
    # map shifts down with the inserted blank line.
    assert report.reused_block_ids == frozenset({0, 1, 2})
    assert report.rebuilt_block_ids == frozenset({4})

    surviving = {0, 1, 2, 4}
    assert all(doc.is_live(block_id) for block_id in surviving)
    assert not doc.is_live(3)
    # No surviving identifier is reused for a different block, and each anchor
    # still points at the same source text as before.
    current = _anchor_ids(doc)
    for block_id in surviving:
        assert current[block_id] == initial[block_id]

    _assert_matches_full_reread(doc, md)

    # The trailing paragraph moved down by the inserted blank line but kept
    # identifier 4 and its resolved image link.
    trailing = doc.block(4)
    assert trailing.start_line == item_line + 3

    def _is_png(link: dict[str, str | int | float]) -> bool:
        src = link.get("src")
        return isinstance(src, str) and src.endswith("p.png")

    image_links = [link for link in doc.links() if _is_png(link)]
    assert len(image_links) == 1
    assert image_links[0]["src"] == "https://img.example.com/p.png"


def test_undo_restores_identifiers_and_matches_full_reread() -> None:
    md = MarkdownIt("commonmark")
    doc = IncrementalMarkdown.from_source(md, ARCHIVE)
    initial = _anchor_ids(doc)
    item_line = _line_index(ARCHIVE, "- 外层第二项")

    doc.apply_edit(item_line, item_line + 1, "\n外层第二项现在是独立段落")
    assert not doc.is_live(3)
    undo_report = doc.undo()

    assert _anchor_ids(doc) == initial
    assert all(doc.is_live(block_id) for block_id in initial)
    assert undo_report.rebuilt_block_ids == frozenset()
    assert undo_report.reused_block_ids == frozenset(initial)
    _assert_matches_full_reread(doc, md)
    assert doc.source == ARCHIVE


def test_sequential_edits_and_undo_all_stay_consistent() -> None:
    md = MarkdownIt("commonmark")
    doc = IncrementalMarkdown.from_source(md, ARCHIVE)
    anchors_before = _anchor_ids(doc)

    def_line = _line_index(ARCHIVE, "[home]:")
    doc.apply_edit(def_line, def_line + 1, NEW_DEFINITION)
    _assert_matches_full_reread(doc, md)

    item_line = _line_index(doc.source, "- 外层第二项")
    struct_report = doc.apply_edit(
        item_line, item_line + 1, "\n外层第二项现在是独立段落"
    )
    _assert_matches_full_reread(doc, md)

    doc.undo()
    _assert_matches_full_reread(doc, md)
    doc.undo()
    _assert_matches_full_reread(doc, md)

    assert doc.source == ARCHIVE
    assert _anchor_ids(doc) == anchors_before
    assert struct_report.retired_block_ids == frozenset({3})


def test_repeated_text_blocks_align_by_position() -> None:
    md = MarkdownIt("commonmark")
    doc = IncrementalMarkdown.from_source(md, ARCHIVE)
    # Editing the first repeated paragraph must not swap identity with the
    # identical second one.
    line = _line_index(ARCHIVE, "重复文本第一段")
    report = doc.apply_edit(line, line + 1, "重复文本第一段已修改，见 [站点][home]。")
    assert report.new_block_ids == frozenset({5})
    assert report.retired_block_ids == frozenset({1})
    # The untouched identical paragraph keeps its original identifier.
    assert doc.block(2).text.startswith("重复文本第一段，见")
    _assert_matches_full_reread(doc, md)


def test_full_rebroadcast_engine_is_rejected_for_anchor_churn() -> None:
    md = MarkdownIt("commonmark")
    doc = FullRebroadcastEngine.from_source(md, ARCHIVE)
    original_ids = {b.block_id for b in doc.blocks}
    def_line = _line_index(ARCHIVE, "[home]:")
    report = doc.apply_edit(def_line, def_line + 1, NEW_DEFINITION)

    # Output stays correct ...
    assert md.render(doc.source) == doc.render()
    # ... but every identifier is re-emitted, so review anchors break.
    assert report.full_reparse is True
    assert report.reused_block_ids == frozenset()
    assert original_ids.isdisjoint({b.block_id for b in doc.blocks})


def test_line_only_engine_is_rejected_for_stale_preview() -> None:
    md = MarkdownIt("commonmark")
    doc = LineOnlyEngine.from_source(md, ARCHIVE)
    def_line = _line_index(ARCHIVE, "[home]:")
    doc.apply_edit(def_line, def_line + 1, NEW_DEFINITION)

    # The line-only engine keeps the old render cache, so its link targets
    # diverge from an independent full re-read of the edited source.
    full_render = md.render(doc.source)
    assert doc.render() != full_render
    assert "https://example.com/old" in doc.render()
    assert "https://example.com/new" in full_render


def test_plain_parse_render_api_is_unchanged() -> None:
    md = MarkdownIt("commonmark")
    tokens = md.parse(ARCHIVE, {})
    assert any(t.type == "bullet_list_open" for t in tokens)
    assert md.render(ARCHIVE) == MarkdownIt("commonmark").render(ARCHIVE)
    # The incremental layer is opt-in and does not mutate shared state.
    doc = IncrementalMarkdown.from_source(MarkdownIt("commonmark"), ARCHIVE)
    assert isinstance(doc.blocks[0], Block)
