"""Shared helper for recording block-content source offsets on inline tokens.

Block rules slice their content out of ``state.src`` with :meth:`getLines` (or
with ``src[a:b]``) and then let the inline parser re-tokenize it.  To let a later
projection map the inline text back to the author's document, we record the
document offset of every character of that content in the ``inline`` token's
``meta``.  The data is only produced when source-span recording is requested.
"""

from __future__ import annotations

from .. import _sourcemap
from ..token import Token
from .state_block import StateBlock


def recording(state: StateBlock) -> bool:
    """Return whether block rules should record content offsets."""
    return _sourcemap.source_spans_enabled(state.md, state.env)


def record_offsets(
    state: StateBlock, token: Token, raw: str, content: str, offsets: list[int]
) -> None:
    """Store ``content``'s document offsets on ``token`` after a trim.

    ``raw`` is the pre-trim slice and ``offsets`` its per-character document
    offsets.  ``content`` must be ``raw`` trimmed by the CommonMark whitespace
    set (the way :func:`markdown_it.common.utils.mdTrim` does).
    """
    if not recording(state) or not content or not offsets:
        return
    lead = _sourcemap.trim_offset(raw, content, _sourcemap.MD_TRIM_CHARS)
    token.meta[_sourcemap.OFFSETS_META_KEY] = offsets[lead : lead + len(content)]
