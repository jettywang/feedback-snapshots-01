"""Keyboard-link budget convention for Markdown notification output.

Form notifications rendered from Markdown often have a hard quota on the
number of links a keyboard user can tab through.  The tempting implementation
counts ``link_open`` tokens and truncates the stream, but Markdown source
tokens are not the same thing as the interactive nodes that reach the browser
tab order:

* A local render extension can downgrade a link pair to ordinary text, so a
  source link token never becomes a focusable element.
* A second extension can leave a decorative anchor in the DOM while marking
  it ``tabindex="-1"`` (or ``inert`` / ``hidden``), so the node exists but
  never participates in keyboard focus.
* Nested lists and hard/soft line breaks reorder the reading sequence that
  the token stream already preserves, and code spans/fences contain
  link-shaped text that must keep its code semantics.

This module provides the reusable output convention that resolves those
mismatches.  The quota is always computed from the **real observable focus
order of a rendered DOM probe**, never from raw token counts:

1. Parse the notification once and walk the token stream in source reading
   order (block stream order already follows nested lists; inline children
   order follows line breaks).  Every Markdown link candidate receives a
   stable ``link-N`` source reference and is stamped with
   ``data-kb-ref="link-N"`` on its opening token.
2. Render a probe through the caller's ordered local link-render extensions
   with budget enforcement switched off.  A dependency-free HTML/DOM oracle
   classifies every rendered node with browser-style tab semantics and lists
   the focusable candidates in actual Tab order.
3. Assign quota ranks along that real focus order.  Candidates that an
   extension already turned into text, and anchors that remain in the DOM but
   are non-focusable, consume no quota.  Only focusable candidates past the
   limit are marked ``textify``: the final render keeps their visible label
   HTML but drops the anchor.
4. Render the final output with the same ordered extension chain plus the
   enforcement set.  Because the decision is derived from the composed output,
   swapping the registration order of disjoint local rules cannot change the
   retained source positions or focus sequence.

The convention is intentionally renderer-facing but does not depend on a
browser: :class:`DomNode` is a small stdlib ``html.parser`` tree and
:func:`focus_order` implements the static parts of the HTML tab-order rules
(``tabindex`` sorting plus the native focusable elements).  Tests use it as
the "actual DOM / focus order" oracle.

The public entry point is :class:`LinkBudgetConvention`;
:func:`render_notification` is a one-call convenience wrapper.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from html.parser import HTMLParser
from typing import Any, Literal, Protocol

from .common.utils import escapeHtml
from .renderer import RendererHTML
from .token import Token
from .utils import EnvType, OptionsDict

__all__ = [
    "MARKER_ATTR",
    "Channel",
    "DomNode",
    "FocusPolicy",
    "FocusedNodeInfo",
    "SourcePosition",
    "LinkCandidate",
    "LinkRenderContext",
    "LinkExtension",
    "BudgetRenderer",
    "BudgetDecision",
    "BudgetPlan",
    "BudgetRenderResult",
    "LinkBudgetConvention",
    "collect_link_candidates",
    "inline_plain_text",
    "parse_fragment",
    "canonical_dom",
    "tab_index",
    "is_keyboard_focusable",
    "focus_order",
    "render_budget",
    "render_notification",
]

MARKER_ATTR = "data-kb-ref"
"""Attribute used to correlate a rendered link node with its source candidate."""

Channel = Literal["page", "inline"]
"""``page`` renders the full block document; ``inline`` renders one inline flow."""

_VOID_TAGS = frozenset(
    {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    }
)
_FOCUSABLE_FORM_TAGS = frozenset({"button", "select", "textarea"})
_NON_FOCUSABLE_INPUT_TYPES = frozenset({"hidden"})


# ---------------------------------------------------------------------------
# Minimal DOM + real focus-order oracle
# ---------------------------------------------------------------------------


class DomNode:
    """A single element or the synthetic fragment root of a parsed HTML string."""

    __slots__ = ("tag", "attrs", "children")

    def __init__(
        self,
        tag: str,
        attrs: list[tuple[str, str]] | None = None,
        children: list[DomNode | str] | None = None,
    ) -> None:
        self.tag = tag
        self.attrs: list[tuple[str, str]] = attrs or []
        self.children: list[DomNode | str] = children or []

    def get_attr(self, name: str) -> str | None:
        """Return the value of ``name`` (``""`` for boolean attributes)."""
        for key, value in self.attrs:
            if key == name:
                return value
        return None

    def has_attr(self, name: str) -> bool:
        return any(key == name for key, _ in self.attrs)

    def iter_elements(self) -> list[DomNode]:
        """Return every descendant element in pre-order document order."""
        result: list[DomNode] = []
        for child in self.children:
            if isinstance(child, DomNode):
                result.append(child)
                result.extend(child.iter_elements())
        return result

    def find_by_attr(self, name: str, value: str) -> DomNode | None:
        """Find the first element carrying ``name=value`` in document order."""
        for element in self.iter_elements():
            if element.get_attr(name) == value:
                return element
        return None

    def text_content(self) -> str:
        """Concatenate all descendant text nodes."""
        parts: list[str] = []
        for child in self.children:
            if isinstance(child, str):
                parts.append(child)
            else:
                parts.append(child.text_content())
        return "".join(parts)

    def __repr__(self) -> str:  # pragma: no cover - debugging helper
        return f"DomNode(tag={self.tag!r}, attrs={self.attrs!r})"


class _FragmentParser(HTMLParser):
    """Build a :class:`DomNode` tree from an HTML fragment."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.root = DomNode("#fragment")
        self._stack: list[DomNode] = [self.root]

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        node = DomNode(tag, [(key, value or "") for key, value in attrs])
        self._stack[-1].children.append(node)
        if tag not in _VOID_TAGS:
            self._stack.append(node)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        node = DomNode(tag, [(key, value or "") for key, value in attrs])
        self._stack[-1].children.append(node)

    def handle_endtag(self, tag: str) -> None:
        for index in range(len(self._stack) - 1, 0, -1):
            if self._stack[index].tag == tag:
                del self._stack[index:]
                break

    def handle_data(self, data: str) -> None:
        if data:
            self._stack[-1].children.append(data)


def parse_fragment(html: str) -> DomNode:
    """Parse an HTML fragment into a :class:`DomNode` tree.

    The parser is stdlib-only and forgiving of the implicit closures that
    fragment rendering can produce.
    """
    parser = _FragmentParser()
    parser.feed(html)
    parser.close()
    return parser.root


def canonical_dom(root: DomNode) -> str:
    """Serialize a DOM tree to a canonical, attribute-sorted string.

    Attribute order is not semantically meaningful, so two renders that differ
    only in attribute insertion order compare equal through this helper while
    still preserving element order, text and nesting.
    """
    parts: list[str] = []

    def walk(node: DomNode | str) -> None:
        if isinstance(node, str):
            parts.append(escapeHtml(node))
            return
        attr_text = "".join(
            f' {key}="{escapeHtml(value)}"'
            for key, value in sorted(node.attrs, key=lambda item: item[0])
        )
        parts.append(f"<{node.tag}{attr_text}>")
        for child in node.children:
            walk(child)
        if node.tag not in _VOID_TAGS:
            parts.append(f"</{node.tag}>")

    walk(root)
    return "".join(parts)


def tab_index(node: DomNode) -> int | None:
    """Return the parsed ``tabindex`` value, or ``None`` when absent/invalid."""
    raw = node.get_attr("tabindex")
    if raw is None:
        return None
    try:
        return int(raw.strip())
    except ValueError:
        return None


def default_is_keyboard_focusable(node: DomNode) -> bool:
    """Static browser tab-order predicate for a parsed HTML node.

    This covers the observable rules relevant to notification links:
    anchors/areas with ``href``, native form controls and explicit
    ``tabindex``/``contenteditable``.  ``tabindex="-1"`` keeps the node in the
    DOM and reachable by script/mouse but removes it from sequential keyboard
    focus; ``disabled``/``hidden``/``inert`` remove it entirely.  Note that
    ``aria-hidden`` alone does not remove an element from the tab order in
    browsers, so it is intentionally not treated as a focus exclusion here;
    extensions that want a non-keyboard decorative link use
    ``tabindex="-1"`` (or ``inert``).
    """
    if node.tag in {"script", "style", "template", "head"}:
        return False
    if node.has_attr("disabled") or node.has_attr("hidden") or node.has_attr("inert"):
        return False

    tabindex_value = tab_index(node)
    if tabindex_value is not None:
        return tabindex_value >= 0

    if node.tag in {"a", "area"} and node.get_attr("href") is not None:
        return True
    if node.tag in _FOCUSABLE_FORM_TAGS:
        return True
    if node.tag == "input":
        input_type = (node.get_attr("type") or "text").strip().lower()
        return input_type not in _NON_FOCUSABLE_INPUT_TYPES
    contenteditable = node.get_attr("contenteditable")
    if contenteditable is not None and contenteditable.strip().lower() in {"", "true"}:
        return True
    return False


class FocusPolicy:
    """Configurable focusability oracle.

    Subclass or pass ``extra_exclude`` to encode project-specific conventions
    (for example a ``data-kb-decorative`` marker).  The default predicate is
    :func:`default_is_keyboard_focusable`.
    """

    def __init__(
        self,
        *,
        extra_exclude: Callable[[DomNode], bool] | None = None,
    ) -> None:
        self._extra_exclude = extra_exclude

    def is_focusable(self, node: DomNode) -> bool:
        if self._extra_exclude is not None and self._extra_exclude(node):
            return False
        return default_is_keyboard_focusable(node)


def is_keyboard_focusable(node: DomNode, policy: FocusPolicy | None = None) -> bool:
    """Return whether ``node`` belongs to the sequential keyboard tab order."""
    return (policy or FocusPolicy()).is_focusable(node)


def focus_order(root: DomNode, policy: FocusPolicy | None = None) -> list[DomNode]:
    """Return focusable elements in real keyboard focus order.

    Positive ``tabindex`` values win over the natural order and are sorted
    ascending (document order ties); ``tabindex="0"`` and naturally focusable
    elements follow in pre-order document order; negative ``tabindex`` nodes
    are excluded.  For ordinary notification links (no explicit tabindex) this
    is exactly the reading/DOM order.
    """
    oracle = policy or FocusPolicy()
    indexed: list[tuple[int, int, int, DomNode]] = []
    for document_index, element in enumerate(root.iter_elements()):
        if not oracle.is_focusable(element):
            continue
        tabindex_value = tab_index(element)
        if tabindex_value is not None and tabindex_value > 0:
            group = 0
            order_key = tabindex_value
        else:
            group = 1
            order_key = 0
        indexed.append((group, order_key, document_index, element))
    indexed.sort(key=lambda item: (item[0], item[1], item[2]))
    return [item[3] for item in indexed]


# ---------------------------------------------------------------------------
# Source reading-order candidates
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SourcePosition:
    """Where a link candidate lives in the source notification."""

    line: int | None
    """1-based source line where the enclosing inline block starts."""

    end_line: int | None
    """Exclusive-ish end line from the block source map (0-based map + 1)."""

    list_path: tuple[int, ...]
    """1-based item ordinals from the outermost list inward, e.g. ``(1, 2)``."""

    block_index: int
    """Index of the enclosing block token in the parsed stream."""

    ordinal: int
    """1-based candidate ordinal in whole-document reading order."""


@dataclass
class LinkCandidate:
    """A Markdown link candidate identified before/after rendering."""

    ref: str
    """Stable convention id, ``link-1``, ``link-2``, ... in reading order."""

    ordinal: int
    href: str
    label: str
    position: SourcePosition | None = None


def inline_plain_text(tokens: Sequence[Token] | None) -> str:
    """Extract visible plain text from inline tokens (labels, alt text)."""
    parts: list[str] = []
    for token in tokens or []:
        if token.type in {"text", "code_inline"}:
            parts.append(token.content)
        elif token.type in {"softbreak", "hardbreak"}:
            parts.append("\n")
        elif token.type == "image" and token.children or token.children:
            parts.append(inline_plain_text(token.children))
    return "".join(parts)


def _find_link_close(children: Sequence[Token], open_index: int) -> int | None:
    depth = 0
    for index in range(open_index, len(children)):
        token = children[index]
        if token.type == "link_open":
            depth += 1
        elif token.type == "link_close":
            depth -= 1
            if depth == 0:
                return index
    return None


def locate_candidate_lines(
    source: str, candidates: Sequence[LinkCandidate]
) -> dict[str, int]:
    """Map each candidate ref to its 1-based source line by href occurrence.

    Candidates are visited in reading order and the search cursor only moves
    forward, so repeated or similar links are assigned to successive source
    occurrences.  This gives accurate lines even for the inline-only render
    path, whose single inline token has no block source map.
    """
    source_lines = source.splitlines()
    lines_by_ref: dict[str, int] = {}
    cursor = 0
    for candidate in candidates:
        if not candidate.href:
            continue
        for line_index in range(cursor, len(source_lines)):
            if candidate.href in source_lines[line_index]:
                lines_by_ref[candidate.ref] = line_index + 1
                # Keep the cursor on this line so another candidate on the same
                # wrapped line can be located too.
                cursor = line_index
                break
    return lines_by_ref


def collect_link_candidates(
    tokens: Sequence[Token], source: str | None = None
) -> list[LinkCandidate]:
    """Walk a parsed token stream in reading order and stamp stable refs.

    The walk follows the flat block stream (which already encodes nested list
    open/close ordering) and each inline container's children (which encode
    line breaks).  Code spans are leaf ``code_inline`` tokens and fenced code
    is a ``fence`` block, so link-shaped text inside code is never collected.

    As a side effect each ``link_open`` token receives the
    ``data-kb-ref`` attribute that later correlates rendered DOM nodes.

    When ``source`` is provided, candidate source lines are refined against the
    raw source text (see :func:`locate_candidate_lines`).
    """
    candidates: list[LinkCandidate] = []
    list_frames: list[dict[str, int]] = []
    list_path: list[int] = []
    ordinal = 0

    for block_index, token in enumerate(tokens):
        if token.type in {"bullet_list_open", "ordered_list_open"}:
            list_frames.append({"items": 0})
            continue
        if token.type == "list_item_open":
            if list_frames:
                list_frames[-1]["items"] += 1
                list_path.append(list_frames[-1]["items"])
            else:  # pragma: no cover - defensive for hand-built token streams
                list_path.append(1)
            continue
        if token.type == "list_item_close":
            if list_path:
                list_path.pop()
            continue
        if token.type in {"bullet_list_close", "ordered_list_close"}:
            if list_frames:
                list_frames.pop()
            continue

        if token.type != "inline" or not token.children:
            continue

        line = token.map[0] + 1 if token.map else None
        end_line = token.map[1] + 1 if token.map else None
        children = token.children
        index = 0
        while index < len(children):
            child = children[index]
            if child.type != "link_open":
                index += 1
                continue
            close_index = _find_link_close(children, index)
            inner = children[index + 1 : close_index] if close_index is not None else []
            ordinal += 1
            ref = f"link-{ordinal}"
            child.attrSet(MARKER_ATTR, ref)
            href = str(child.attrGet("href") or "")
            position = SourcePosition(
                line=line,
                end_line=end_line,
                list_path=tuple(list_path),
                block_index=block_index,
                ordinal=ordinal,
            )
            candidates.append(
                LinkCandidate(
                    ref=ref,
                    ordinal=ordinal,
                    href=href,
                    label=inline_plain_text(inner),
                    position=position,
                )
            )
            index = close_index + 1 if close_index is not None else index + 1

    if source is not None:
        lines_by_ref = locate_candidate_lines(source, candidates)
        for candidate in candidates:
            located_line = lines_by_ref.get(candidate.ref)
            if located_line is None:
                continue
            if candidate.position is not None:
                candidate.position = replace(candidate.position, line=located_line)
            else:  # pragma: no cover - every candidate gets a position above
                candidate.position = SourcePosition(
                    line=located_line,
                    end_line=None,
                    list_path=(),
                    block_index=-1,
                    ordinal=candidate.ordinal,
                )

    return candidates


# ---------------------------------------------------------------------------
# Ordered local link-render extension chain + budget renderer
# ---------------------------------------------------------------------------


@dataclass
class LinkRenderContext:
    """Everything a local link render rule needs to render one candidate."""

    ref: str
    candidate: LinkCandidate
    tokens: Sequence[Token]
    open_index: int
    close_index: int | None
    inner: list[Token]
    options: OptionsDict
    env: EnvType
    renderer: BudgetRenderer
    default_render: Callable[[], str]

    def default_html(self) -> str:
        """Render the pair with markdown-it's normal rule/token dispatch."""
        return self.default_render()

    def inner_html(self) -> str:
        """Render only the link label children (formatting preserved)."""
        return self.renderer.render_inline_children(self.inner, self.options, self.env)


class LinkExtension(Protocol):
    """A local rendering rule for link candidates.

    Rules compose as an ordered chain: call ``next_render()`` to defer to the
    next registered rule (or the default anchor rendering).  A rule may return
    any HTML for the whole link pair, including plain text or a
    non-focusable decorative anchor.  Custom anchor HTML should propagate
    ``data-kb-ref`` from :attr:`LinkRenderContext.ref` so the DOM oracle can
    correlate it with the source candidate.
    """

    name: str

    def render_link(
        self, ctx: LinkRenderContext, next_render: Callable[[], str]
    ) -> str:
        """Return the HTML for one link pair, or ``next_render()`` to defer."""
        ...


class BudgetRenderer(RendererHTML):
    """Renderer that is link-pair aware and applies the budget enforcement.

    Non-link tokens keep the standard :class:`RendererHTML` dispatch, so all
    built-in rules (code, fences, images, breaks, ...) and render rules
    registered through ``MarkdownIt.add_render_rule`` keep working.
    """

    def __init__(
        self,
        parser: Any = None,
        *,
        extensions: Sequence[LinkExtension] = (),
        textify_refs: frozenset[str] = frozenset(),
        candidates_by_ref: Mapping[str, LinkCandidate] | None = None,
    ) -> None:
        super().__init__(parser)
        self.extensions: tuple[LinkExtension, ...] = tuple(extensions)
        self.textify_refs: frozenset[str] = frozenset(textify_refs)
        self.candidates_by_ref: dict[str, LinkCandidate] = dict(candidates_by_ref or {})

    def render_inline_children(
        self,
        tokens: Sequence[Token],
        options: OptionsDict,
        env: EnvType,
    ) -> str:
        return self.renderInline(tokens, options, env)

    def _dispatch_token(
        self,
        tokens: Sequence[Token],
        index: int,
        options: OptionsDict,
        env: EnvType,
    ) -> str:
        rule = self.rules.get(tokens[index].type)
        if rule is not None:
            return str(rule(tokens, index, options, env))
        return self.renderToken(tokens, index, options, env)

    def renderInline(
        self,
        tokens: Sequence[Token],
        options: OptionsDict,
        env: EnvType,
    ) -> str:
        output: list[str] = []
        index = 0
        while index < len(tokens):
            token = tokens[index]
            if token.type != "link_open":
                output.append(self._dispatch_token(tokens, index, options, env))
                index += 1
                continue

            close_index = _find_link_close(tokens, index)
            output.append(
                self._render_link_pair(tokens, index, close_index, options, env)
            )
            index = close_index + 1 if close_index is not None else index + 1
        return "".join(output)

    def _render_link_pair(
        self,
        tokens: Sequence[Token],
        open_index: int,
        close_index: int | None,
        options: OptionsDict,
        env: EnvType,
    ) -> str:
        open_token = tokens[open_index]
        ref = str(open_token.attrGet(MARKER_ATTR) or f"link-{open_index + 1}")
        inner = (
            list(tokens[open_index + 1 : close_index])
            if close_index is not None
            else []
        )

        # Budget enforcement has the final word for overflow candidates: keep
        # the visible label (with its inline formatting) but no anchor.
        if ref in self.textify_refs:
            return self.renderInline(inner, options, env)

        candidate = self.candidates_by_ref.get(ref)
        if candidate is None:
            candidate = LinkCandidate(
                ref=ref,
                ordinal=0,
                href=str(open_token.attrGet("href") or ""),
                label=inline_plain_text(inner),
            )

        def default_render() -> str:
            opening = self._dispatch_token(tokens, open_index, options, env)
            label_html = self.renderInline(inner, options, env)
            closing = (
                self._dispatch_token(tokens, close_index, options, env)
                if close_index is not None
                else ""
            )
            return opening + label_html + closing

        ctx = LinkRenderContext(
            ref=ref,
            candidate=candidate,
            tokens=tokens,
            open_index=open_index,
            close_index=close_index,
            inner=inner,
            options=options,
            env=env,
            renderer=self,
            default_render=default_render,
        )

        def invoke(rule_index: int) -> str:
            if rule_index >= len(self.extensions):
                return default_render()
            extension = self.extensions[rule_index]

            def next_render() -> str:
                return invoke(rule_index + 1)

            return extension.render_link(ctx, next_render)

        return invoke(0)


# ---------------------------------------------------------------------------
# Plan + result model
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BudgetDecision:
    """The convention's decision for one source link candidate."""

    ref: str
    action: Literal["render", "textify"]
    """``render`` leaves the composed extension output; ``textify`` keeps text."""

    focusable: bool
    """Whether the probe DOM rendered this candidate as keyboard-focusable."""

    observed: Literal["focusable", "non_focusable", "plain_text"]
    """How the candidate appeared in the probe DOM."""

    rank: int | None = None
    """Quota rank (1-based in real focus order) when the slot is kept."""

    focus_rank: int | None = None
    """Position (1-based) of the candidate in the probe's real focus order."""


@dataclass
class BudgetPlan:
    """The measured quota allocation for one notification render."""

    limit: int
    candidate_refs: list[str]
    focus_refs: list[str]
    """Candidate refs in the probe's real keyboard focus order."""

    decisions: dict[str, BudgetDecision]
    kept_refs: list[str]
    """Focusable refs that received a quota slot (real focus order)."""

    textify_refs: list[str]
    """Focusable refs beyond the quota, reduced to their label text."""

    decorative_refs: list[str]
    """Refs whose anchor stays in the DOM but is not keyboard-focusable."""

    extension_text_refs: list[str]
    """Refs that a local extension already reduced to ordinary text."""

    def decision_for(self, ref: str) -> BudgetDecision:
        return self.decisions[ref]


@dataclass(frozen=True)
class FocusedNodeInfo:
    """Observable focus node from a rendered DOM."""

    ref: str | None
    tag: str
    href: str | None
    tabindex: int | None


@dataclass
class BudgetRenderResult:
    """Complete evidence bundle for one independent notification render."""

    channel: Channel
    source: str
    limit: int
    extension_names: tuple[str, ...]
    candidates: list[LinkCandidate]
    plan: BudgetPlan
    probe_html: str
    html: str
    probe_dom: DomNode
    dom: DomNode
    probe_focus_nodes: list[FocusedNodeInfo]
    focus_nodes: list[FocusedNodeInfo]

    @property
    def focus_refs(self) -> list[str]:
        """Refs of the final DOM's keyboard focus order (markered links)."""
        return [node.ref for node in self.focus_nodes if node.ref is not None]

    @property
    def kept_refs(self) -> list[str]:
        return self.plan.kept_refs

    @property
    def textified_refs(self) -> list[str]:
        return self.plan.textify_refs

    def source_positions(self) -> dict[str, SourcePosition | None]:
        return {candidate.ref: candidate.position for candidate in self.candidates}

    def summary(self) -> dict[str, Any]:
        """JSON-safe comparison snapshot used by regression reports/tests."""
        return {
            "channel": self.channel,
            "limit": self.limit,
            "extensions": list(self.extension_names),
            "candidate_refs": [c.ref for c in self.candidates],
            "source_positions": {
                c.ref: (
                    {
                        "line": c.position.line,
                        "list_path": list(c.position.list_path),
                        "ordinal": c.position.ordinal,
                    }
                    if c.position is not None
                    else None
                )
                for c in self.candidates
            },
            "probe_focus_refs": [n.ref for n in self.probe_focus_nodes if n.ref],
            "final_focus_refs": self.focus_refs,
            "kept_refs": list(self.plan.kept_refs),
            "textify_refs": list(self.plan.textify_refs),
            "decorative_refs": list(self.plan.decorative_refs),
            "extension_text_refs": list(self.plan.extension_text_refs),
            "decisions": {
                ref: {
                    "action": decision.action,
                    "focusable": decision.focusable,
                    "observed": decision.observed,
                    "rank": decision.rank,
                    "focus_rank": decision.focus_rank,
                }
                for ref, decision in self.plan.decisions.items()
            },
            "anchor_count": len(
                [element for element in self.dom.iter_elements() if element.tag == "a"]
            ),
        }


# ---------------------------------------------------------------------------
# Convention entry point
# ---------------------------------------------------------------------------


def _build_renderer(
    md: Any,
    *,
    extensions: Sequence[LinkExtension],
    textify_refs: frozenset[str],
    candidates_by_ref: Mapping[str, LinkCandidate],
) -> BudgetRenderer:
    renderer = BudgetRenderer(
        md,
        extensions=extensions,
        textify_refs=textify_refs,
        candidates_by_ref=candidates_by_ref,
    )
    # Preserve render rules already registered on the caller's MarkdownIt
    # (for example via md.add_render_rule) alongside the budget chain.
    existing_rules = getattr(getattr(md, "renderer", None), "rules", None)
    if isinstance(existing_rules, Mapping):
        renderer.rules.update(existing_rules)
    return renderer


def render_budget(
    md: Any,
    source: str,
    *,
    limit: int,
    extensions: Sequence[LinkExtension] = (),
    channel: Channel = "page",
    policy: FocusPolicy | None = None,
) -> BudgetRenderResult:
    """Render ``source`` through ``md`` with the keyboard-link quota convention.

    :param md: a configured :class:`markdown_it.MarkdownIt` instance.  Each call
        should use an independent instance when comparing channels or rule
        orders so parser/renderer state cannot leak between runs.
    :param source: the notification Markdown source.
    :param limit: maximum number of keyboard-focusable links allowed.
    :param extensions: ordered local link render rules (registration order is
        significant to the chain composition but the quota decision is derived
        from the composed DOM, so disjoint rules yield identical budgets).
    :param channel: ``"page"`` for full block rendering (lists/structure) or
        ``"inline"`` for the single inline-flow rendering path.
    :param policy: optional custom focusability oracle.
    """
    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 0:
        raise ValueError("limit must be a non-negative integer")
    if channel not in {"page", "inline"}:
        raise ValueError(f"unknown channel: {channel!r}")

    oracle = policy or FocusPolicy()
    extension_tuple = tuple(extensions)
    extension_names = tuple(
        getattr(rule, "name", rule.__class__.__name__) for rule in extension_tuple
    )

    def parse(tokens_env: EnvType) -> list[Token]:
        if channel == "page":
            return list(md.parse(source, tokens_env))
        return list(md.parseInline(source, tokens_env))

    # Pass 1: probe the real composed output with no budget enforcement.
    probe_env: EnvType = {}
    probe_tokens = parse(probe_env)
    candidates = collect_link_candidates(probe_tokens, source)
    candidates_by_ref = {candidate.ref: candidate for candidate in candidates}
    probe_renderer = _build_renderer(
        md,
        extensions=extension_tuple,
        textify_refs=frozenset(),
        candidates_by_ref=candidates_by_ref,
    )
    probe_html = probe_renderer.render(probe_tokens, md.options, probe_env)
    probe_dom = parse_fragment(probe_html)
    probe_focus = focus_order(probe_dom, oracle)
    probe_focus_nodes = [
        FocusedNodeInfo(
            ref=node.get_attr(MARKER_ATTR),
            tag=node.tag,
            href=node.get_attr("href"),
            tabindex=tab_index(node),
        )
        for node in probe_focus
    ]
    focus_refs = [info.ref for info in probe_focus_nodes if info.ref is not None]

    kept_refs = list(focus_refs[:limit])
    textify_refs = list(focus_refs[limit:])
    kept_set = set(kept_refs)
    textify_set = set(textify_refs)

    decisions: dict[str, BudgetDecision] = {}
    decorative_refs: list[str] = []
    extension_text_refs: list[str] = []

    for focus_rank, ref in enumerate(focus_refs, start=1):
        if ref in kept_set:
            decisions[ref] = BudgetDecision(
                ref=ref,
                action="render",
                focusable=True,
                observed="focusable",
                rank=focus_rank,
                focus_rank=focus_rank,
            )
        else:
            decisions[ref] = BudgetDecision(
                ref=ref,
                action="textify",
                focusable=True,
                observed="focusable",
                rank=None,
                focus_rank=focus_rank,
            )

    for candidate in candidates:
        ref = candidate.ref
        if ref in decisions:
            continue
        node = probe_dom.find_by_attr(MARKER_ATTR, ref)
        if node is None:
            observed: Literal["focusable", "non_focusable", "plain_text"] = "plain_text"
            extension_text_refs.append(ref)
            focusable = False
        elif oracle.is_focusable(node):
            # Marker exists on a focusable node but was absent from focus_order
            # correlation (should not happen); treat it as a focus candidate.
            observed = "focusable"
            focusable = True
        else:
            observed = "non_focusable"
            decorative_refs.append(ref)
            focusable = False
        decisions[ref] = BudgetDecision(
            ref=ref,
            action="render",
            focusable=focusable,
            observed=observed,
        )

    plan = BudgetPlan(
        limit=limit,
        candidate_refs=[candidate.ref for candidate in candidates],
        focus_refs=focus_refs,
        decisions=decisions,
        kept_refs=kept_refs,
        textify_refs=textify_refs,
        decorative_refs=decorative_refs,
        extension_text_refs=extension_text_refs,
    )

    # Pass 2: fresh parse + stamps, then render with enforcement applied.
    final_env: EnvType = {}
    final_tokens = parse(final_env)
    final_candidates = collect_link_candidates(final_tokens, source)
    final_by_ref = {candidate.ref: candidate for candidate in final_candidates}
    final_renderer = _build_renderer(
        md,
        extensions=extension_tuple,
        textify_refs=frozenset(textify_set),
        candidates_by_ref=final_by_ref,
    )
    html = final_renderer.render(final_tokens, md.options, final_env)
    dom = parse_fragment(html)
    final_focus = focus_order(dom, oracle)
    focus_nodes = [
        FocusedNodeInfo(
            ref=node.get_attr(MARKER_ATTR),
            tag=node.tag,
            href=node.get_attr("href"),
            tabindex=tab_index(node),
        )
        for node in final_focus
    ]

    return BudgetRenderResult(
        channel=channel,
        source=source,
        limit=limit,
        extension_names=extension_names,
        candidates=final_candidates,
        plan=plan,
        probe_html=probe_html,
        html=html,
        probe_dom=probe_dom,
        dom=dom,
        probe_focus_nodes=probe_focus_nodes,
        focus_nodes=focus_nodes,
    )


class LinkBudgetConvention:
    """Reusable, configurable keyboard-link quota convention.

    Hold one configured convention (quota + ordered local rules + focus
    policy) and call :meth:`render` against independent ``MarkdownIt``
    instances for each channel or rule-order comparison.
    """

    def __init__(
        self,
        *,
        limit: int,
        extensions: Sequence[LinkExtension] = (),
        focus_policy: FocusPolicy | None = None,
    ) -> None:
        if not isinstance(limit, int) or isinstance(limit, bool) or limit < 0:
            raise ValueError("limit must be a non-negative integer")
        self.limit = limit
        self.extensions: tuple[LinkExtension, ...] = tuple(extensions)
        self.focus_policy = focus_policy

    def render(
        self,
        md: Any,
        source: str,
        *,
        channel: Channel = "page",
    ) -> BudgetRenderResult:
        return render_budget(
            md,
            source,
            limit=self.limit,
            extensions=self.extensions,
            channel=channel,
            policy=self.focus_policy,
        )


def render_notification(
    source: str,
    *,
    limit: int = 2,
    extensions: Sequence[LinkExtension] = (),
    channel: Channel = "page",
    config: str = "commonmark",
    options_update: Mapping[str, Any] | None = None,
    focus_policy: FocusPolicy | None = None,
) -> BudgetRenderResult:
    """One-call wrapper: build a fresh ``MarkdownIt`` and apply the convention."""
    from .main import MarkdownIt

    md = MarkdownIt(
        config, options_update=dict(options_update) if options_update else None
    )
    return LinkBudgetConvention(
        limit=limit,
        extensions=extensions,
        focus_policy=focus_policy,
    ).render(md, source, channel=channel)
