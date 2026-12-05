"""The plain-prose custom block example, entered from a paragraph boundary and
from a nested block, across edit/restricted modes and mode round trips.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType
from typing import Protocol, cast

import pytest

from markdown_it import MarkdownIt
from markdown_it.rules_block import StateBlock
from markdown_it.rules_block.blockquote import blockquote

_EXAMPLE = (
    Path(__file__).resolve().parents[2] / "examples" / "custom_block_registration.py"
)
_spec = importlib.util.spec_from_file_location("custom_block_registration", _EXAMPLE)
assert _spec is not None and _spec.loader is not None


class _NoticeExample(Protocol):
    def notice_block(
        self, state: StateBlock, startLine: int, endLine: int, silent: bool
    ) -> bool: ...
    def make_sessions(self) -> tuple[MarkdownIt, MarkdownIt]: ...
    def main(self) -> None: ...


_module: ModuleType = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_module)
example = cast("_NoticeExample", _module)

PARAGRAPH_ENTRY = "::: remember the milk\nplain paragraph"
NESTED_ENTRY = "> ::: nested notice\n> following quote line"


@pytest.fixture
def sessions() -> tuple[MarkdownIt, MarkdownIt]:
    return example.make_sessions()


def test_diagnostics_report_both_entry_chains(
    sessions: tuple[MarkdownIt, MarkdownIt],
) -> None:
    editor, external = sessions
    expected_contexts = ["paragraph", "blockquote"]
    assert editor.block.ruler.getRule("notice") == {
        "name": "notice",
        "enabled": True,
        "contexts": expected_contexts,
    }
    assert external.block.ruler.getRule("notice") == {
        "name": "notice",
        "enabled": False,
        "contexts": expected_contexts,
    }


def test_notice_is_registered_in_every_relevant_chain(
    sessions: tuple[MarkdownIt, MarkdownIt],
) -> None:
    editor, _ = sessions
    ruler = editor.block.ruler
    rule = example.notice_block
    assert rule in ruler.getRules("")
    assert rule in ruler.getRules("paragraph")
    assert rule in ruler.getRules("blockquote")


def test_paragraph_entry_edit_mode_keeps_segments(
    sessions: tuple[MarkdownIt, MarkdownIt],
) -> None:
    editor, _ = sessions
    assert editor.render(PARAGRAPH_ENTRY) == (
        '<div class="notice">remember the milk</div>\n<p>plain paragraph</p>\n'
    )


def test_paragraph_entry_restricted_mode_is_continuous(
    sessions: tuple[MarkdownIt, MarkdownIt],
) -> None:
    _, external = sessions
    assert external.render(PARAGRAPH_ENTRY) == (
        "<p>::: remember the milk\nplain paragraph</p>\n"
    )


def test_nested_entry_edit_mode_keeps_segments(
    sessions: tuple[MarkdownIt, MarkdownIt],
) -> None:
    editor, _ = sessions
    assert editor.render(NESTED_ENTRY) == (
        "<blockquote>\n"
        '<div class="notice">nested notice</div>\n'
        "<p>following quote line</p>\n"
        "</blockquote>\n"
    )


def test_nested_entry_restricted_mode_is_continuous(
    sessions: tuple[MarkdownIt, MarkdownIt],
) -> None:
    _, external = sessions
    assert external.render(NESTED_ENTRY) == (
        "<blockquote>\n<p>::: nested notice\nfollowing quote line</p>\n</blockquote>\n"
    )


def test_nested_block_still_runs_when_notice_disabled(
    sessions: tuple[MarkdownIt, MarkdownIt],
) -> None:
    _, external = sessions
    # the nested block (blockquote) and the paragraph rule are unaffected
    assert blockquote in external.block.ruler.getRules("")
    types = [token.type for token in external.parse(NESTED_ENTRY)]
    assert "blockquote_open" in types
    assert "notice_block" not in types


def test_two_round_trips_restore_registration_and_behaviour(
    sessions: tuple[MarkdownIt, MarkdownIt],
) -> None:
    _, external = sessions
    before = external.block.ruler.getRule("notice")

    for _ in range(2):
        with external.reset_rules():
            external.enable("notice")
            assert external.block.ruler.getRule("notice")["enabled"] is True
            assert "notice_block" in [t.type for t in external.parse(PARAGRAPH_ENTRY)]
        # back in restricted mode: registration retained, rule disabled
        assert external.block.ruler.getRule("notice") == before
        assert "notice_block" not in [t.type for t in external.parse(PARAGRAPH_ENTRY)]


def test_alternating_sessions_keep_their_own_interpretation(
    sessions: tuple[MarkdownIt, MarkdownIt],
) -> None:
    editor, external = sessions
    for _ in range(2):
        assert "notice_block" not in [t.type for t in external.parse(PARAGRAPH_ENTRY)]
        assert "notice_block" in [t.type for t in editor.parse(PARAGRAPH_ENTRY)]


def test_example_main_runs() -> None:
    example.main()
