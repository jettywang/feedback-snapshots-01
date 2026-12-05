"""Diagnostics for where a registered rule is active, and the guarantee that
the main tokenizing chain and the named terminator chains share one decision.
"""

from __future__ import annotations

import pytest

from markdown_it import MarkdownIt
from markdown_it.rules_block.html_block import html_block


def test_get_rule_reports_contexts_and_state() -> None:
    ruler = MarkdownIt().block.ruler

    info = ruler.getRule("html_block")
    assert info == {
        "name": "html_block",
        "enabled": True,
        # registered as a paragraph/blockquote terminator, not for the list chain
        "contexts": ["paragraph", "reference", "blockquote"],
    }

    # a rule with an empty `alt` only ever runs in the default chain
    assert ruler.getRule("code") == {
        "name": "code",
        "enabled": True,
        "contexts": [],
    }


def test_get_rule_unknown_raises() -> None:
    with pytest.raises(KeyError):
        MarkdownIt().block.ruler.getRule("does_not_exist")


def test_get_rules_info_mirrors_chain_order_and_skips_nothing() -> None:
    md = MarkdownIt()
    ruler = md.block.ruler
    assert [info["name"] for info in ruler.getRulesInfo()] == ruler.get_all_rules()
    md.disable("html_block")
    infos = {info["name"]: info for info in ruler.getRulesInfo()}
    assert infos["html_block"]["enabled"] is False
    assert infos["html_block"]["contexts"] == [
        "paragraph",
        "reference",
        "blockquote",
    ]
    assert infos["paragraph"]["enabled"] is True


def test_rule_info_returns_independent_context_copy() -> None:
    ruler = MarkdownIt().block.ruler
    info = ruler.getRule("html_block")
    info["contexts"].append("mutated")
    assert "mutated" not in ruler.getRule("html_block")["contexts"]


def test_disabled_rule_leaves_both_main_and_terminator_chains() -> None:
    """The console-only rule and its terminator use share one disable decision."""
    enabled = MarkdownIt().block.ruler
    disabled = MarkdownIt().disable("html_block").block.ruler

    assert html_block in enabled.getRules("")
    assert html_block in enabled.getRules("paragraph")
    assert html_block in enabled.getRules("blockquote")

    assert html_block not in disabled.getRules("")
    assert html_block not in disabled.getRules("paragraph")
    assert html_block not in disabled.getRules("blockquote")


def test_disabled_terminator_no_longer_splits_a_paragraph() -> None:
    """A block-level HTML tag splits the paragraph only while html_block is on."""
    src = "<div>\ncontinuation"

    enabled_types = [t.type for t in MarkdownIt().parse(src)]
    assert "html_block" in enabled_types
    assert enabled_types.count("paragraph_open") == 0

    disabled = MarkdownIt().disable("html_block")
    disabled_types = [t.type for t in disabled.parse(src)]
    assert "html_block" not in disabled_types
    assert disabled_types.count("paragraph_open") == 1


def test_enable_restore_keeps_registered_contexts() -> None:
    """Toggling only flips `enabled`; the named chains survive a disable/enable."""
    md = MarkdownIt()
    original = md.block.ruler.getRule("html_block")

    md.disable("html_block")
    assert md.block.ruler.getRule("html_block")["enabled"] is False
    md.enable("html_block")
    assert md.block.ruler.getRule("html_block") == original


def test_two_sessions_keep_independent_interpretations() -> None:
    editor = MarkdownIt()
    external = MarkdownIt().disable("html_block")
    src = "<div>\ncontinuation"

    for _ in range(2):
        external_types = [t.type for t in external.parse(src)]
        editor_types = [t.type for t in editor.parse(src)]
        assert "html_block" not in external_types
        assert "html_block" in editor_types
