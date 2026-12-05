# Keyboard-link budget for notifications

Form notifications rendered from Markdown often carry a **keyboard link quota**:
only a fixed number of links may remain reachable in the sequential Tab order.
Counting `link_open` tokens and cutting the token stream is not a valid way to
enforce that quota, because Markdown source tokens are not the same thing as the
focusable nodes in the rendered DOM:

- A local render extension can turn some links into ordinary text, so a source
  link token never becomes an interactive element.
- Another extension can keep a decorative anchor in the DOM while removing it
  from keyboard focus (`tabindex="-1"`, `inert` or `hidden`).
- Nested lists and hard/soft line breaks define the reading order that the token
  stream preserves; link-shaped text inside inline code or fences is code, not
  a candidate.

`markdown_it.keyboard_link_budget` provides the reusable output convention that
resolves this mismatch. The quota is always computed from the **real observable
focus order of a rendered DOM probe**, then enforced on the candidates that are
actually focusable.

## The convention

1. **Source reading order.** Parse the notification and walk the token stream in
   document order. The flat block stream already encodes nested-list ordering;
   the inline children encode line breaks. Code spans are leaf `code_inline`
   tokens and fenced blocks are `fence` tokens, so code text is never collected
   as a link candidate.
2. **Stable source references.** Every Markdown link candidate gets a stable
   `link-N` id (reading order) and an injected `data-kb-ref="link-N"` marker on
   its opening token. Custom link rules should propagate the same marker on any
   anchor HTML they produce.
3. **Measure the composed output.** Render a probe through the caller's ordered
   local link-render rules with enforcement disabled. A stdlib HTML/DOM oracle
   (`parse_fragment`, `focus_order`, `is_keyboard_focusable`) classifies nodes
   with browser-style tab semantics, including positive/negative `tabindex`.
4. **Allocate by real focus rank.** Candidates already reduced to text by an
   extension and anchors that stay in the DOM but are non-focusable consume no
   quota. Only focusable candidates past `limit` are marked `textify`.
5. **Enforce while preserving semantics.** The final render keeps the visible
   label HTML (including inline formatting) for over-quota candidates but drops
   the anchor. Text, code examples and non-focusable decorative links keep
   their own semantics.

Because the decision is derived from the composed DOM, swapping the registration
order of independent local rules does not change the retained source positions
or focus sequence.

## Usage

```python
from markdown_it import MarkdownIt
from markdown_it.common.utils import escapeHtml
from markdown_it.keyboard_link_budget import (
    LinkBudgetConvention,
    LinkRenderContext,
)
from collections.abc import Callable


class TextifyDraftRule:
    """A local render rule that downgrades draft links to plain text."""

    name = "textify-draft"

    def render_link(
        self, ctx: LinkRenderContext, next_render: Callable[[], str]
    ) -> str:
        if ctx.candidate.href.startswith("https://draft.example/"):
            return escapeHtml(ctx.candidate.label)
        return next_render()


class DecorativeRule:
    """A local render rule that keeps a decorative link out of tab order."""

    name = "decorative"

    def render_link(
        self, ctx: LinkRenderContext, next_render: Callable[[], str]
    ) -> str:
        if ctx.candidate.href.startswith("https://assets.example/"):
            return (
                f'<a href="{escapeHtml(ctx.candidate.href)}" '
                f'class="decorative" tabindex="-1" '
                f'data-kb-ref="{ctx.ref}">{escapeHtml(ctx.candidate.label)}</a>'
            )
        return next_render()


md = MarkdownIt("commonmark")
convention = LinkBudgetConvention(
    limit=2,
    extensions=[TextifyDraftRule(), DecorativeRule()],
)

# Full page render (block structure: nested lists, fences, ...).
page = convention.render(md, notification_markdown, channel="page")

# Independent inline-flow render of the same notification.
inline = LinkBudgetConvention(limit=2, extensions=[...]).render(
    MarkdownIt("commonmark"), notification_markdown, channel="inline"
)

print(page.focus_refs)        # refs in the final keyboard tab order
print(page.plan.kept_refs)   # focusable candidates that received quota slots
print(page.plan.textify_refs)  # over-quota candidates reduced to label text
print(page.summary())        # JSON-safe DOM/focus/source-position snapshot
```

Each channel and each rule-order comparison should use a fresh `MarkdownIt`
instance so parser/renderer state cannot leak between runs.

## What the regression suite locks

`tests/test_keyboard_link_budget.py` stages the acceptance scenario: one
notification with three normally-focusable candidates, one candidate that a
local rule renders as text, and one decorative link rendered with
`tabindex="-1"`; nested lists and a hard-broken line establish reading order;
inline code and a fence contain link-shaped text. It verifies, for both the
page and inline channels and for both registration orders of the local rules:

- the actual DOM keeps exactly the expected anchors (two focusable plus the
  non-focusable decorative one);
- the real focus order is the two quota-winning source positions;
- over-quota and extension-downgraded candidates keep their visible text;
- code examples remain `<code>` and never consume quota;
- retained source line/list-path positions match across channels and orders;
- a `TokenCountBudgetStub` that only counts link tokens fails the shared
  contract, proving the regression suite detects the token-count surrogate.

The golden HTML for the page render is stored under
`tests/test_keyboard_link_budget/flagship_page_order_a.html`.
