"""Registering a custom block rule in plain prose, then exercising it.

The ``notice`` rule below turns a line such as ``::: remember the milk`` into
a ``<div class="notice">``. It is registered once, in plain prose (no subclass),
with two named chains so it can be reached from two entry points:

* the default chain -- the main block tokenizing pass, entered at a paragraph
  boundary (top level);
* the ``paragraph`` and ``blockquote`` chains -- entered from a nested block,
  where paragraph/blockquote rules ask "does this line terminate me?".

Two independent parser instances model the two deployment contexts:

* ``editor``  -- editorial console, where the rule stays enabled;
* ``external`` -- external submission ("restricted") mode, where the same rule
  is disabled.

A single ``enabled`` flag backs every chain, so disabling the rule removes it
from the main pass and from every terminator chain at once. ``enable``/``disable``
only flip that flag; the registered chains are retained, which is why a temporary
toggle restores the original registration afterwards.

Run it directly to print the demo:

    python examples/custom_block_registration.py
"""

from __future__ import annotations

from collections.abc import Sequence

from markdown_it import MarkdownIt
from markdown_it.common.utils import escapeHtml
from markdown_it.renderer import RendererHTML
from markdown_it.rules_block import StateBlock
from markdown_it.token import Token
from markdown_it.utils import EnvType, OptionsDict

MARKER = "::: "


def notice_block(state: StateBlock, startLine: int, endLine: int, silent: bool) -> bool:
    """Block rule: a single line beginning with ``::: `` becomes a notice.

    Returning ``True`` in *silent* mode (without emitting tokens) is what lets
    nested paragraph/blockquote rules treat this line as a boundary.
    """
    pos = state.bMarks[startLine] + state.tShift[startLine]
    maximum = state.eMarks[startLine]
    if not state.src[pos:maximum].startswith(MARKER):
        return False
    if silent:
        return True

    content = state.src[pos + len(MARKER) : maximum].strip()
    token = state.push("notice_block", "div", 0)
    token.content = content
    token.map = [startLine, startLine + 1]
    state.line = startLine + 1
    return True


def render_notice(
    self: RendererHTML,
    tokens: Sequence[Token],
    idx: int,
    options: OptionsDict,
    env: EnvType,
) -> str:
    del self, options, env
    return f'<div class="notice">{escapeHtml(tokens[idx].content)}</div>\n'


def notice_plugin(md: MarkdownIt) -> None:
    """Register the rule for both entry points and add its renderer."""
    md.block.ruler.before(
        "paragraph",
        "notice",
        notice_block,
        {"alt": ["paragraph", "blockquote"]},
    )
    md.add_render_rule("notice_block", render_notice)


def make_sessions() -> tuple[MarkdownIt, MarkdownIt]:
    """Return independent editorial and external-submission parser sessions."""
    editor = MarkdownIt().use(notice_plugin)
    external = MarkdownIt().use(notice_plugin).disable("notice")
    return editor, external


def banner(title: str) -> None:
    print(f"\n=== {title} ===")


def main() -> None:
    editor, external = make_sessions()

    banner("Where is the rule active?")
    print("editor  :", editor.block.ruler.getRule("notice"))
    print("external:", external.block.ruler.getRule("notice"))

    paragraph_entry = "::: remember the milk\nplain paragraph"
    nested_entry = "> ::: nested notice\n> following quote line"

    banner("Paragraph entry (top level)")
    for mode, md in (("edit", editor), ("restricted", external)):
        print(f"-- {mode} mode --")
        print(md.render(paragraph_entry), end="")

    banner("Nested block entry (inside a blockquote)")
    for mode, md in (("edit", editor), ("restricted", external)):
        print(f"-- {mode} mode --")
        print(md.render(nested_entry), end="")

    banner("Two mode round trips on the external session")
    for trip in (1, 2):
        before = external.block.ruler.getRule("notice")
        with external.reset_rules():
            external.enable("notice")
            inside = external.render(paragraph_entry).replace("\n", " | ")
        after = external.block.ruler.getRule("notice")
        print(f"trip {trip}:")
        print("  temporarily enabled output:", inside)
        print("  registration before/after identical:", before == after, after)

    banner("Alternating the two sessions keeps each interpretation")
    for call in range(2):
        print(
            f"call {call + 1} external ->",
            external.render(paragraph_entry).replace("\n", " | "),
        )
        print(
            f"call {call + 1} editor   ->",
            editor.render(paragraph_entry).replace("\n", " | "),
        )


if __name__ == "__main__":
    main()
