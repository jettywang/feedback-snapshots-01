"""Integration validation for content review over ``hidden`` tokens.

``hidden=True`` is set in exactly one place: ``markTightParagraphs`` in
``markdown_it/rules_block/list.py``, on the ``paragraph_open`` /
``paragraph_close`` wrappers of tight (compact) list items. The marker only
suppresses the ``<p>`` wrapper in ``RendererHTML.renderToken``; the body text
lives in the sibling ``inline`` token and is still published.

A review integration must therefore distinguish:

- whether a *container* emits a wrapper tag (``hidden`` -> ``renderToken``
  returns ``""``),
- whether the *body* inside it is visible (the ``inline`` children render
  regardless of the container's marker),
- and which render callback actually produced the published string (a custom
  rule added via ``add_render_rule`` changes content, so review must select
  text from the render path, not from raw ``token.content``).
"""

from __future__ import annotations

from dataclasses import dataclass

from markdown_it import MarkdownIt
from markdown_it.common.utils import escapeHtml
from markdown_it.token import Token

TIGHT_LIST = "- 紧凑项一\n- 紧凑项二（演示说明）\n"
# A different bullet marker keeps this a separate list when both lists are
# combined into one document; identical markers would merge into a single
# (fully loose) list.
LOOSE_LIST = "* 松散项一\n\n* 松散项二\n"
DEMO_NOTE = "（演示说明）"


def drop_demo_note_plugin(md: MarkdownIt) -> None:
    """One legitimate custom rule: strip the demo note from ``text`` output."""

    def render_text(self, tokens, idx, options, env):
        return escapeHtml(tokens[idx].content.replace(DEMO_NOTE, "", 1))

    md.add_render_rule("text", render_text)


@dataclass
class ReviewEntry:
    """One body of text selected for review, with its provenance."""

    published: str  # fragment exactly as it enters the public artifact
    source_lines: tuple[int, int] | None  # 0-based [begin, end) from token.map
    container: str  # type of the enclosing container token
    container_hidden: bool  # the container carries the tight-list marker
    container_emits_tag: bool  # the container emits a wrapper tag in the output


def review_entries(md: MarkdownIt, src: str) -> list[ReviewEntry]:
    """Select the text that actually reaches the published artifact.

    Walks the normal token stream. For every ``inline`` body, the children are
    rendered with the *active* renderer (so custom render rules apply) and the
    provenance records where the body came from and whether its container
    wrapper is emitted.
    """
    tokens = md.parse(src)
    env: dict = {}
    entries: list[ReviewEntry] = []
    stack: list[tuple[Token, bool]] = []
    for idx, token in enumerate(tokens):
        if token.nesting == 1:
            emits = bool(md.renderer.renderToken(tokens, idx, md.options, env))
            stack.append((token, emits))
        elif token.nesting == -1:
            if stack:
                stack.pop()
        elif token.type == "inline" and token.children:
            container, emits = stack[-1]
            entries.append(
                ReviewEntry(
                    published=md.renderer.renderInline(
                        token.children, md.options, env
                    ),
                    source_lines=tuple(token.map) if token.map else None,
                    container=container.type,
                    container_hidden=container.hidden,
                    container_emits_tag=emits,
                )
            )
    return entries


def naive_hidden_means_invisible(md: MarkdownIt, src: str) -> list[str]:
    """The flawed review heuristic: skip everything inside a hidden container."""
    selected: list[str] = []
    skipping = False
    for token in md.parse(src):
        if token.hidden:
            skipping = token.nesting != -1
            continue
        if skipping:
            continue
        if token.type == "inline":
            selected.append(token.content)
    return selected


def test_hidden_marker_is_set_only_on_tight_list_paragraph_wrappers():
    md = MarkdownIt("commonmark")
    tight = md.parse(TIGHT_LIST)
    loose = md.parse(LOOSE_LIST)

    assert [(t.type, t.tag) for t in tight if t.hidden] == [
        ("paragraph_open", "p"),
        ("paragraph_close", "p"),
        ("paragraph_open", "p"),
        ("paragraph_close", "p"),
    ]
    assert not any(t.hidden for t in loose)
    # The body carrier itself is never marked.
    assert all(not t.hidden for t in tight if t.type == "inline")


def test_hidden_marker_originates_from_the_list_rule():
    # Without the list rule (which calls markTightParagraphs for tight lists)
    # no token is ever marked hidden.
    md = MarkdownIt("commonmark").disable("list")
    tokens = md.parse(TIGHT_LIST)
    assert tokens
    assert not any(t.hidden for t in tokens)


def test_container_wrapper_suppressed_but_body_still_published():
    md = MarkdownIt("commonmark")
    tokens = md.parse(TIGHT_LIST)
    idx = next(i for i, t in enumerate(tokens) if t.hidden)

    # The container emits no wrapper tag ...
    assert md.renderer.renderToken(tokens, idx, md.options, {}) == ""
    # ... yet the body still reaches the public artifact.
    html = md.render(TIGHT_LIST)
    assert "<p>" not in html
    assert "紧凑项一" in html
    assert f"紧凑项二{DEMO_NOTE}" in html

    loose_html = md.render(LOOSE_LIST)
    assert "<p>松散项一</p>" in loose_html


def test_custom_render_rule_removes_exactly_one_demo_note():
    md = MarkdownIt("commonmark").use(drop_demo_note_plugin)
    src = TIGHT_LIST + "\n" + LOOSE_LIST

    assert src.count(DEMO_NOTE) == 1  # the note exists exactly once
    html = md.render(src)
    assert DEMO_NOTE not in html  # ... and never reaches the public artifact
    assert "紧凑项二" in html  # the rest of the body still does

    # Raw token content still holds the note: the change happened in the
    # ``text`` render callback, not in the token stream.
    tokens = md.parse(TIGHT_LIST)
    inline = next(t for t in tokens if DEMO_NOTE in t.content)
    assert inline.type == "inline"


def test_review_selection_matches_the_published_artifact():
    src = TIGHT_LIST + "\n" + LOOSE_LIST
    md = MarkdownIt("commonmark").use(drop_demo_note_plugin)

    entries = review_entries(md, src)
    html = md.render(src)

    # Every selected fragment is verifiably part of the public artifact.
    assert entries
    for entry in entries:
        assert entry.published in html

    # Tight-list bodies: container marked hidden, emits no tag, body visible.
    tight = [e for e in entries if e.container_hidden]
    assert [e.published for e in tight] == ["紧凑项一", "紧凑项二"]
    assert all(e.container == "paragraph_open" for e in tight)
    assert all(not e.container_emits_tag for e in tight)

    # Loose-list bodies: container visible, emits its ``<p>`` wrapper.
    loose = [e for e in entries if not e.container_hidden]
    assert [e.published for e in loose] == ["松散项一", "松散项二"]
    assert all(e.container_emits_tag for e in loose)

    # The demo note is not offered as published text, but its origin stays
    # inspectable: the entry for source line 2 (0-based line 1) is the body
    # the note was stripped from.
    assert all(DEMO_NOTE not in e.published for e in entries)
    note_origin = next(e for e in entries if e.source_lines == (1, 2))
    assert note_origin.published == "紧凑项二"
    assert note_origin.container_hidden


def test_naive_hidden_means_invisible_loses_published_text():
    md = MarkdownIt("commonmark")
    html = md.render(TIGHT_LIST)

    # The flawed heuristic queues nothing for the tight list ...
    assert naive_hidden_means_invisible(md, TIGHT_LIST) == []
    # ... while both bodies are in fact published.
    assert "紧凑项一" in html
    assert "紧凑项二" in html

    # The corrected selection sees exactly the published bodies.
    assert [e.published for e in review_entries(md, TIGHT_LIST)] == [
        "紧凑项一",
        f"紧凑项二{DEMO_NOTE}",
    ]
