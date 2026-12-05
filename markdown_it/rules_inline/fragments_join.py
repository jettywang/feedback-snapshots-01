from __future__ import annotations

from .. import _sourcemap
from .state_inline import StateInline


def fragments_join(state: StateInline) -> None:
    """
    Clean up tokens after emphasis and strikethrough postprocessing:
    merge adjacent text nodes into one and re-calculate all token levels

    This is necessary because initially emphasis delimiter markers (``*, _, ~``)
    are treated as their own separate text tokens. Then emphasis rule either
    leaves them as text (needed to merge with adjacent text) or turns them
    into opening/closing tags (which messes up levels inside).
    """
    level = 0
    maximum = len(state.tokens)

    curr = last = 0
    while curr < maximum:
        # re-calculate levels after emphasis/strikethrough turns some text nodes
        # into opening/closing tags
        if state.tokens[curr].nesting < 0:
            level -= 1  # closing tag
        state.tokens[curr].level = level
        if state.tokens[curr].nesting > 0:
            level += 1  # opening tag

        if (
            state.tokens[curr].type == "text"
            and curr + 1 < maximum
            and state.tokens[curr + 1].type == "text"
        ):
            # Collapse a run of adjacent text nodes in a single join, instead
            # of pairwise `a + b` concatenation. The pairwise form is O(L*k)
            # in the size of the run because each step rebuilds the growing
            # prefix; "".join is O(L).
            parts = [state.tokens[curr].content]
            groups = [state.tokens[curr].meta.pop(_sourcemap.TOKEN_SPANS_KEY, None)]
            merged = state.tokens[curr]
            curr += 1
            while curr < maximum and state.tokens[curr].type == "text":
                parts.append(state.tokens[curr].content)
                groups.append(
                    state.tokens[curr].meta.pop(_sourcemap.TOKEN_SPANS_KEY, None)
                )
                merged = state.tokens[curr]
                curr += 1
            merged.content = "".join(parts)
            merged.level = level
            kept: list[_sourcemap.Span] = []
            position = 0
            for part, group in zip(parts, groups):
                item = _sourcemap.span_list(group)
                if item and part:
                    kept.extend(_sourcemap.shift_spans(item, position))
                position += len(part)
            kept = _sourcemap.normalise_spans(kept, len(merged.content))
            if kept:
                merged.meta[_sourcemap.TOKEN_SPANS_KEY] = kept
            state.tokens[last] = merged
            last += 1
            continue

        if curr != last:
            state.tokens[last] = state.tokens[curr]
        last += 1
        curr += 1

    if curr != last:
        del state.tokens[last:]
