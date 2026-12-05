"""Regression spec for the keyboard-link quota output convention.

This file is the executable form of the task's acceptance scenario:

* one notification Markdown document is rendered through two independent
  channels -- the full page renderer (``render``, with nested lists and
  hard breaks) and the inline renderer (``renderInline``);
* the cast is three normally-focusable candidates (``link-1`` ticket,
  ``link-4`` nested approval, ``link-5`` post-break receipt), one candidate
  that a local extension downgrades to plain text (``link-2`` draft), and
  one decorative anchor that stays in the DOM but is not keyboard-focusable
  (``link-3`` assets bell, ``tabindex="-1"``);
* the two ordered local render rules are registered in both orders and the
  actual DOM, real focus order and retained source positions are compared;
* a naive surrogate that only trims by link-token count is executed and the
  shared contract check proves the regression suite catches it.

The production convention lives in ``markdown_it.keyboard_link_budget``.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
import json
import re
from typing import Any

import pytest

from markdown_it import MarkdownIt
from markdown_it.common.utils import escapeHtml
from markdown_it.keyboard_link_budget import (
    MARKER_ATTR,
    BudgetDecision,
    BudgetPlan,
    BudgetRenderer,
    BudgetRenderResult,
    Channel,
    DomNode,
    FocusedNodeInfo,
    FocusPolicy,
    LinkBudgetConvention,
    LinkExtension,
    LinkRenderContext,
    SourcePosition,
    canonical_dom,
    collect_link_candidates,
    focus_order,
    is_keyboard_focusable,
    parse_fragment,
    render_notification,
    tab_index,
)

LIMIT = 2

URL_TICKET = "https://notify.example/ticket/1001"
URL_DRAFT = "https://draft.example/notice/2002"
URL_DECOR = "https://assets.example/decor/bell-3"
URL_APPROVE = "https://notify.example/approve/2004"
URL_RECEIPT = "https://notify.example/receipt/2005"
URL_CODE_SPAN = "https://code.example/span"
URL_CODE_FENCE = "https://code.example/fence"

NOTIFICATION_MD = r"""表单通知：请在截止前处理以下事项。

[打开工单](https://notify.example/ticket/1001) 查看详情。

- 第一步，草稿说明会被本地规则转成文字：[草稿预览](https://draft.example/notice/2002)
  - 装饰入口（不参与键盘交互）：[铃铛装饰](https://assets.example/decor/bell-3)
  - 嵌套审批：[提交审批](https://notify.example/approve/2004)
- 换行后的回执：[确认回执](https://notify.example/receipt/2005)\
  换行后的说明文字不应改变阅读次序。

代码示例中的链接不算候选：`[内联代码链接](https://code.example/span)`

```markdown
[围栏代码链接](https://code.example/fence)
```
"""


def source_line(href: str, source: str = NOTIFICATION_MD) -> int:
    """Return the 1-based source line containing ``href``."""
    for line_number, line in enumerate(source.splitlines(), start=1):
        if href in line:
            return line_number
    raise AssertionError(f"href not found in source: {href}")


# ---------------------------------------------------------------------------
# The two local rendering extensions from the scenario
# ---------------------------------------------------------------------------


class TextifyDraftExtension:
    """Local render rule: certain links are downgraded to ordinary text."""

    name = "textify-draft-host"

    def render_link(
        self, ctx: LinkRenderContext, next_render: Callable[[], str]
    ) -> str:
        if ctx.candidate.href.startswith("https://draft.example/"):
            return escapeHtml(ctx.candidate.label)
        return next_render()


class DecorativeAssetsExtension:
    """Local render rule: a decorative link remains in the DOM but is not focusable."""

    name = "decorative-assets-link"

    def render_link(
        self, ctx: LinkRenderContext, next_render: Callable[[], str]
    ) -> str:
        if ctx.candidate.href.startswith("https://assets.example/"):
            return (
                f'<a href="{escapeHtml(ctx.candidate.href)}" class="kb-decorative" '
                f'tabindex="-1" aria-hidden="true" data-kb-decorative="true" '
                f'{MARKER_ATTR}="{ctx.ref}">{escapeHtml(ctx.candidate.label)}</a>'
            )
        return next_render()


EXT_ORDER_TEXTIFY_FIRST: list[LinkExtension] = [
    TextifyDraftExtension(),
    DecorativeAssetsExtension(),
]
EXT_ORDER_DECOR_FIRST: list[LinkExtension] = [
    DecorativeAssetsExtension(),
    TextifyDraftExtension(),
]


def fresh_md() -> MarkdownIt:
    """A fresh parser/renderer so channels and orders never share state."""
    return MarkdownIt("commonmark")


def render_flagship(
    extensions: Sequence[LinkExtension] = EXT_ORDER_TEXTIFY_FIRST,
    *,
    channel: Channel = "page",
    limit: int = LIMIT,
) -> BudgetRenderResult:
    convention = LinkBudgetConvention(limit=limit, extensions=extensions)
    return convention.render(fresh_md(), NOTIFICATION_MD, channel=channel)


def assert_flagship_contract(
    result: BudgetRenderResult, *, channel: Channel = "page"
) -> None:
    """Shared acceptance contract for the mandated notification scenario.

    This is the regression oracle: the correct convention satisfies every
    assertion; the token-count stub in
    :class:`TokenCountBudgetStub` fails it.
    """
    dom = result.dom

    # --- Real keyboard focus order (actual DOM oracle) ---------------------
    assert result.focus_refs == ["link-1", "link-4"], result.focus_refs
    assert [node.get_attr(MARKER_ATTR) for node in focus_order(dom)] == [
        "link-1",
        "link-4",
    ]

    # --- Quota allocation follows observed focus order, not token order ----
    assert result.plan.limit == LIMIT
    assert result.plan.focus_refs == ["link-1", "link-4", "link-5"]
    assert result.plan.kept_refs == ["link-1", "link-4"]
    assert result.plan.textify_refs == ["link-5"]
    assert result.plan.decorative_refs == ["link-3"]
    assert result.plan.extension_text_refs == ["link-2"]

    # --- Three focusable candidates + one decorative cast resolve correctly -
    ticket = dom.find_by_attr(MARKER_ATTR, "link-1")
    assert ticket is not None and ticket.tag == "a"
    assert ticket.get_attr("href") == URL_TICKET
    assert is_keyboard_focusable(ticket)

    approval = dom.find_by_attr(MARKER_ATTR, "link-4")
    assert approval is not None and approval.tag == "a"
    assert approval.get_attr("href") == URL_APPROVE
    assert is_keyboard_focusable(approval)

    decorative = dom.find_by_attr(MARKER_ATTR, "link-3")
    assert decorative is not None and decorative.tag == "a"
    assert decorative.get_attr("href") == URL_DECOR
    assert decorative.get_attr("tabindex") == "-1"
    assert not is_keyboard_focusable(decorative)
    # The decorative link is still present in the DOM with its link semantics.
    assert decorative.text_content() == "铃铛装饰"

    # The extension-textified candidate and the quota-overflow candidate have
    # no anchor node, but their visible text is retained.
    assert dom.find_by_attr(MARKER_ATTR, "link-2") is None
    assert dom.find_by_attr(MARKER_ATTR, "link-5") is None
    assert "草稿预览" in result.html
    assert "确认回执" in result.html
    assert URL_DRAFT not in result.html
    assert URL_RECEIPT not in result.html
    assert URL_TICKET in result.html
    assert URL_APPROVE in result.html
    assert URL_DECOR in result.html

    # Exactly three anchors survive: two keyboard-focusable + one decorative.
    anchors = [element for element in dom.iter_elements() if element.tag == "a"]
    assert len(anchors) == 3, [
        (a.get_attr("href"), a.get_attr("tabindex")) for a in anchors
    ]

    # --- Code examples keep code semantics and never consume quota ----------
    assert f"<code>[内联代码链接]({URL_CODE_SPAN})</code>" in result.html
    assert f"[围栏代码链接]({URL_CODE_FENCE})" in result.html
    assert not re.search(r"<a\b[^>]*code\.example", result.html)
    if channel == "page":
        assert (
            f'<pre><code class="language-markdown">[围栏代码链接]({URL_CODE_FENCE})\n'
            "</code></pre>" in result.html
        )
        tags = {element.tag for element in dom.iter_elements()}
        assert {"ul", "li"} <= tags
        assert len([e for e in dom.iter_elements() if e.tag == "li"]) == 4
    else:
        tags = {element.tag for element in dom.iter_elements()}
        assert "ul" not in tags and "li" not in tags

    # --- Retained source positions survive the render -----------------------
    positions: dict[str, SourcePosition] = {
        ref: position
        for ref, position in result.source_positions().items()
        if position is not None
    }
    assert set(positions) == {f"link-{index}" for index in range(1, 6)}
    assert positions["link-1"].line == source_line(URL_TICKET)
    assert positions["link-2"].line == source_line(URL_DRAFT)
    assert positions["link-3"].line == source_line(URL_DECOR)
    assert positions["link-4"].line == source_line(URL_APPROVE)
    assert positions["link-5"].line == source_line(URL_RECEIPT)
    if channel == "page":
        assert positions["link-1"].list_path == ()
        assert positions["link-2"].list_path == (1,)
        assert positions["link-3"].list_path == (1, 1)
        assert positions["link-4"].list_path == (1, 2)
        assert positions["link-5"].list_path == (2,)
    else:
        # The inline entry path is a single inline flow: list markers are
        # literal text there, so no block list path is recorded; source lines
        # still locate every candidate in the shared notification.
        assert all(position.list_path == () for position in positions.values())


# ---------------------------------------------------------------------------
# Acceptance tests
# ---------------------------------------------------------------------------


def test_flagship_page_render_satisfies_contract():
    result = render_flagship(EXT_ORDER_TEXTIFY_FIRST, channel="page")
    assert_flagship_contract(result, channel="page")


def test_rule_registration_order_swap_compares_dom_focus_and_positions():
    first = render_flagship(EXT_ORDER_TEXTIFY_FIRST, channel="page")
    swapped = render_flagship(EXT_ORDER_DECOR_FIRST, channel="page")

    # Actual DOM is identical because the ordered rules target disjoint
    # candidates and the budget is measured from the composed output.
    assert first.html == swapped.html
    assert canonical_dom(first.dom) == canonical_dom(swapped.dom)

    # Real focus order and quota allocation are invariant to rule order.
    assert first.focus_refs == swapped.focus_refs == ["link-1", "link-4"]
    assert first.plan.focus_refs == swapped.plan.focus_refs
    assert first.plan.kept_refs == swapped.plan.kept_refs
    assert first.plan.textify_refs == swapped.plan.textify_refs
    assert first.plan.decorative_refs == swapped.plan.decorative_refs
    assert first.plan.extension_text_refs == swapped.plan.extension_text_refs
    assert first.summary()["decisions"] == swapped.summary()["decisions"]

    # Retained source positions are the same under both registrations.
    first_positions = {
        ref: (pos.line, pos.list_path)
        for ref, pos in first.source_positions().items()
        if pos is not None
    }
    swapped_positions = {
        ref: (pos.line, pos.list_path)
        for ref, pos in swapped.source_positions().items()
        if pos is not None
    }
    assert first_positions == swapped_positions

    assert_flagship_contract(first, channel="page")
    assert_flagship_contract(swapped, channel="page")


def test_same_notification_through_independent_inline_and_page_renders():
    page = render_flagship(EXT_ORDER_TEXTIFY_FIRST, channel="page")
    inline = render_flagship(EXT_ORDER_TEXTIFY_FIRST, channel="inline")

    # Each channel is an independent pipeline and must satisfy the contract.
    assert_flagship_contract(page, channel="page")
    assert_flagship_contract(inline, channel="inline")

    # The quota decision is channel-independent for the same notification:
    # the same candidates occupy the same real focus ranks.
    assert (
        page.plan.focus_refs
        == inline.plan.focus_refs
        == [
            "link-1",
            "link-4",
            "link-5",
        ]
    )
    assert page.focus_refs == inline.focus_refs == ["link-1", "link-4"]
    assert page.plan.kept_refs == inline.plan.kept_refs
    assert page.plan.textify_refs == inline.plan.textify_refs
    assert page.plan.decorative_refs == inline.plan.decorative_refs
    assert page.plan.extension_text_refs == inline.plan.extension_text_refs

    # Source lines (raw-text localization) agree even though the inline path
    # has no block list structure; page additionally records list paths.
    page_lines = {
        ref: pos.line for ref, pos in page.source_positions().items() if pos is not None
    }
    inline_lines = {
        ref: pos.line
        for ref, pos in inline.source_positions().items()
        if pos is not None
    }
    assert page_lines == inline_lines
    inline_link_four = inline.source_positions()["link-4"]
    assert inline_link_four is not None
    assert inline_link_four.list_path == ()


def test_inline_channel_order_swap_is_likewise_stable():
    first = render_flagship(EXT_ORDER_TEXTIFY_FIRST, channel="inline")
    swapped = render_flagship(EXT_ORDER_DECOR_FIRST, channel="inline")
    assert first.html == swapped.html
    assert first.focus_refs == swapped.focus_refs
    assert_flagship_contract(first, channel="inline")
    assert_flagship_contract(swapped, channel="inline")


def test_flagship_page_html_has_regression_golden(file_regression):
    result = render_flagship(EXT_ORDER_TEXTIFY_FIRST, channel="page")
    file_regression.check(
        result.html, basename="flagship_page_order_a", extension=".html"
    )


# ---------------------------------------------------------------------------
# The token-count surrogate must be detected by the regression suite
# ---------------------------------------------------------------------------


class TokenCountBudgetStub:
    """Naive surrogate that spends quota by counting link tokens in order.

    It performs the same two local render rules and the same enforcement
    renderer, but its plan keeps the first ``limit`` source link tokens and
    textifies every later token -- without observing what the extensions do
    to each candidate's final focusability.
    """

    def __init__(self, limit: int) -> None:
        self.limit = limit

    def render(
        self,
        source: str,
        extensions: Sequence[LinkExtension],
        *,
        channel: Channel = "page",
    ) -> BudgetRenderResult:
        md = fresh_md()
        env: dict[str, Any] = {}
        if channel == "page":
            tokens = list(md.parse(source, env))
        else:
            tokens = list(md.parseInline(source, env))
        candidates = collect_link_candidates(tokens, source)

        naive_kept = [candidate.ref for candidate in candidates[: self.limit]]
        naive_textify = frozenset(
            candidate.ref for candidate in candidates[self.limit :]
        )

        renderer = BudgetRenderer(
            md,
            extensions=extensions,
            textify_refs=naive_textify,
            candidates_by_ref={candidate.ref: candidate for candidate in candidates},
        )
        existing_rules = getattr(md.renderer, "rules", None)
        if isinstance(existing_rules, dict):
            renderer.rules.update(existing_rules)
        html = renderer.render(tokens, md.options, env)
        dom = parse_fragment(html)
        focus_nodes = [
            FocusedNodeInfo(
                ref=node.get_attr(MARKER_ATTR),
                tag=node.tag,
                href=node.get_attr("href"),
                tabindex=tab_index(node),
            )
            for node in focus_order(dom)
        ]

        decisions = {
            candidate.ref: BudgetDecision(
                ref=candidate.ref,
                action="render" if candidate.ref in naive_kept else "textify",
                focusable=True,
                observed="focusable",
            )
            for candidate in candidates
        }
        plan = BudgetPlan(
            limit=self.limit,
            candidate_refs=[candidate.ref for candidate in candidates],
            focus_refs=naive_kept,
            decisions=decisions,
            kept_refs=naive_kept,
            textify_refs=[candidate.ref for candidate in candidates[self.limit :]],
            decorative_refs=[],
            extension_text_refs=[],
        )
        return BudgetRenderResult(
            channel=channel,
            source=source,
            limit=self.limit,
            extension_names=tuple(
                getattr(rule, "name", rule.__class__.__name__) for rule in extensions
            ),
            candidates=candidates,
            plan=plan,
            probe_html=html,
            html=html,
            probe_dom=dom,
            dom=dom,
            probe_focus_nodes=focus_nodes,
            focus_nodes=focus_nodes,
        )


def test_token_count_stub_is_caught_by_flagship_contract():
    stub_result = TokenCountBudgetStub(LIMIT).render(
        NOTIFICATION_MD, EXT_ORDER_TEXTIFY_FIRST
    )
    with pytest.raises(AssertionError):
        assert_flagship_contract(stub_result, channel="page")


def test_token_count_stub_misses_later_legitimate_link_and_decor():
    # This is the benchmark counterexample: a token-only quota keeps the first
    # two source tokens (the ticket and the draft that an extension turns into
    # text), then cuts the decorative link and the later approvals/receipts.
    stub_result = TokenCountBudgetStub(LIMIT).render(
        NOTIFICATION_MD, EXT_ORDER_TEXTIFY_FIRST
    )

    assert stub_result.focus_refs == ["link-1"]
    assert stub_result.dom.find_by_attr(MARKER_ATTR, "link-4") is None
    assert stub_result.dom.find_by_attr(MARKER_ATTR, "link-5") is None
    # The non-focusable decorative link is destroyed along with the token cut.
    assert stub_result.dom.find_by_attr(MARKER_ATTR, "link-3") is None
    assert URL_DECOR not in stub_result.html
    # Text is still retained, which is why text-only comparisons would pass.
    assert "提交审批" in stub_result.html
    assert "铃铛装饰" in stub_result.html


def test_correct_convention_is_not_a_token_count_trimmer():
    correct = render_flagship(EXT_ORDER_TEXTIFY_FIRST)
    stub = TokenCountBudgetStub(LIMIT).render(NOTIFICATION_MD, EXT_ORDER_TEXTIFY_FIRST)
    # Same source, same rules, same quota -- opposite retention for link-4.
    assert correct.plan.kept_refs == ["link-1", "link-4"]
    assert stub.plan.kept_refs == ["link-1", "link-2"]
    assert correct.html != stub.html


# ---------------------------------------------------------------------------
# Quota boundaries and semantic preservation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("limit", "expected_focus_refs", "expected_textify"),
    [
        (0, [], ["link-1", "link-4", "link-5"]),
        (1, ["link-1"], ["link-4", "link-5"]),
        (2, ["link-1", "link-4"], ["link-5"]),
        (3, ["link-1", "link-4", "link-5"], []),
        (5, ["link-1", "link-4", "link-5"], []),
    ],
)
def test_quota_boundaries_follow_real_focus_order(
    limit: int, expected_focus_refs: list[str], expected_textify: list[str]
) -> None:
    result = render_flagship(EXT_ORDER_TEXTIFY_FIRST, limit=limit)
    assert result.focus_refs == expected_focus_refs
    assert result.plan.textify_refs == expected_textify
    # The extension-textified candidate and the decorative link never count.
    assert result.plan.extension_text_refs == ["link-2"]
    assert result.plan.decorative_refs == ["link-3"]
    # The decorative anchor survives at every quota level.
    decor = result.dom.find_by_attr(MARKER_ATTR, "link-3")
    assert decor is not None and decor.get_attr("tabindex") == "-1"
    # Code stays code at every quota level.
    assert f"<code>[内联代码链接]({URL_CODE_SPAN})</code>" in result.html


def test_negative_limit_rejected() -> None:
    with pytest.raises(ValueError):
        LinkBudgetConvention(limit=-1)
    with pytest.raises(ValueError):
        render_flagship(limit=-1)


def test_render_notification_convenience_and_json_summary() -> None:
    result = render_notification(
        NOTIFICATION_MD,
        limit=LIMIT,
        extensions=EXT_ORDER_TEXTIFY_FIRST,
        channel="page",
    )
    assert result.focus_refs == ["link-1", "link-4"]
    summary = result.summary()

    json.dumps(summary, ensure_ascii=False)
    assert summary["anchor_count"] == 3


# ---------------------------------------------------------------------------
# Reading order: nested lists and line breaks, independent of the cast
# ---------------------------------------------------------------------------


READING_ORDER_MD = """\
- 外层第一个 [甲](https://example.test/a)
  - 内层第一个 [乙](https://example.test/b)
  - 内层第二个 [丙](https://example.test/c)
- 外层第二个 [丁](https://example.test/d)\\
  续行
  [戊](https://example.test/e)
"""


def test_nested_list_and_break_reading_order() -> None:
    md = fresh_md()
    convention = LinkBudgetConvention(limit=10)
    result = convention.render(md, READING_ORDER_MD, channel="page")

    refs = [candidate.ref for candidate in result.candidates]
    assert refs == ["link-1", "link-2", "link-3", "link-4", "link-5"]
    positions: dict[str, SourcePosition] = {
        ref: position
        for ref, position in result.source_positions().items()
        if position is not None
    }
    assert positions["link-1"].list_path == (1,)
    assert positions["link-2"].list_path == (1, 1)
    assert positions["link-3"].list_path == (1, 2)
    assert positions["link-4"].list_path == (2,)
    # The link after the hard-broken continuation line belongs to item (2).
    assert positions["link-5"].list_path == (2,)
    assert positions["link-5"].line == source_line(
        "https://example.test/e", READING_ORDER_MD
    )
    # With a generous quota the real focus order equals reading order.
    assert result.focus_refs == refs


def test_code_only_notification_yields_no_link_candidates() -> None:
    source = (
        "运行 `[not-a-link](https://code.example/span)` 即可；\n\n"
        "```python\n"
        "url = '[not-a-link](https://code.example/fence)'\n"
        "```\n"
    )
    result = render_notification(source, limit=1, channel="page")
    assert result.candidates == []
    assert result.focus_refs == []
    assert result.plan.kept_refs == []
    assert "<code>[not-a-link](https://code.example/span)</code>" in result.html
    assert "code.example/fence" in result.html
    assert not re.search(r"<a\b", result.html)


# ---------------------------------------------------------------------------
# DOM focus oracle semantics
# ---------------------------------------------------------------------------


def test_focus_order_applies_tabindex_rules():
    dom = parse_fragment(
        "<div>"
        '<a href="#a" data-kb-ref="a" tabindex="2">a</a>'
        '<a href="#b" data-kb-ref="b">b</a>'
        '<a href="#c" data-kb-ref="c" tabindex="1">c</a>'
        '<a href="#d" data-kb-ref="d" tabindex="-1">d</a>'
        '<button type="button">btn</button>'
        '<input type="hidden" name="x" value="1">'
        '<input type="text" name="y">'
        "</div>"
    )
    order = focus_order(dom)
    refs_or_tags = [
        node.get_attr(MARKER_ATTR) if node.get_attr(MARKER_ATTR) else node.tag
        for node in order
    ]
    # Positive tabindex: c (1) before a (2); natural order: b, button, input.
    assert refs_or_tags == ["c", "a", "b", "button", "input"]
    hidden_input = dom.find_by_attr("name", "x")
    assert hidden_input is not None and not is_keyboard_focusable(hidden_input)


@pytest.mark.parametrize(
    "html,expected_focusable",
    [
        ('<a href="/x">ok</a>', True),
        ('<a href="/x" tabindex="0">ok</a>', True),
        ('<a href="/x" tabindex="-1">decor</a>', False),
        ('<a href="/x" inert>decor</a>', False),
        ('<a href="/x" hidden>decor</a>', False),
        ('<a aria-hidden="true" href="/x">still-tabable-by-browsers</a>', True),
        ("<a>without-href</a>", False),
        ('<span tabindex="0">custom</span>', True),
        ('<span tabindex="-1">custom</span>', False),
        ("<button disabled>off</button>", False),
    ],
)
def test_focusability_predicate(html: str, expected_focusable: bool) -> None:
    node = parse_fragment(html)
    element = node.children[0]
    assert isinstance(element, DomNode)
    assert is_keyboard_focusable(element) is expected_focusable


def test_custom_focus_policy_can_exclude_marker() -> None:
    dom = parse_fragment('<a href="/x" data-kb-decorative="true" data-kb-ref="d">d</a>')
    decorative = dom.find_by_attr(MARKER_ATTR, "d")
    assert decorative is not None and is_keyboard_focusable(decorative)
    policy = FocusPolicy(extra_exclude=lambda node: node.has_attr("data-kb-decorative"))
    assert not focus_order(dom, policy)


# ---------------------------------------------------------------------------
# Compatibility with native markdown-it render rules
# ---------------------------------------------------------------------------


def test_native_add_render_rule_composes_with_budget_chain():
    md = fresh_md()

    def add_native_marker(self, tokens, idx, options, env):
        tokens[idx].attrSet("data-native-rule", "yes")
        return self.renderToken(tokens, idx, options, env)

    md.add_render_rule("link_open", add_native_marker)
    result = LinkBudgetConvention(limit=10).render(
        md, "[原生规则链接](https://example.test/native)", channel="page"
    )
    assert 'data-native-rule="yes"' in result.html
    assert f'{MARKER_ATTR}="link-1"' in result.html
    assert result.focus_refs == ["link-1"]
