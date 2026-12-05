"""Parse inlines, optionally carrying each block's source mapping."""

from __future__ import annotations

from typing import TYPE_CHECKING

from .. import _sourcemap
from ..rules_inline.state_inline import StateInline
from .state_core import StateCore

if TYPE_CHECKING:
    from ..token import Token


class _BlockInlineState:
    """State factory applying a block's source offset list to its inline tokens."""

    def __init__(self, offsets: list[int] | None) -> None:
        self.offsets = offsets

    def __call__(
        self, src: str, md: object, env: object, out: list[Token]
    ) -> StateInline:
        state = StateInline(src, md, env, out)  # type: ignore[arg-type]
        state.set_source_spans(self.offsets)
        return state


def inline(state: StateCore) -> None:
    """Parse inlines"""
    trace = _sourcemap.source_spans_enabled(state.md, state.env)
    for token in state.tokens:
        if token.type == "inline":
            if token.children is None:
                token.children = []
            if trace:
                offsets = token.meta.pop(_sourcemap.OFFSETS_META_KEY, None)
                factory = _BlockInlineState(offsets)
                state.md.inline.parse(
                    token.content,
                    state.md,
                    state.env,
                    token.children,
                    state_factory=factory,
                )
            else:
                state.md.inline.parse(
                    token.content, state.md, state.env, token.children
                )
