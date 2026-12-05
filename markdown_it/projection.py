"""Project a parsed document onto a public copy with selected source ranges collapsed.

A DLP workflow keeps two renders of one announcement: an internal archive that
is typeset normally, and an externally published copy in which a security
editor's selected fields are removed.  The editor's selection is expressed in
*original document* character offsets, while the text that finally reaches the
renderer has already been rewritten by the typographer (entities expanded,
quotes curled, punctuation replaced) and merged by the text-join core rule.

Searching for the visible string in the final output is therefore wrong: the
same department name can occur in prose, in a quote and in inline code, and the
surrounding characters no longer match the source.  This module instead uses
the per-character source map recorded at parse time (see
:mod:`markdown_it._sourcemap`, enabled with ``env={"source_spans": True}``) and
maps each selected source range back through that map.  A rewritten fragment
(``&nbsp;`` -> a space, ``(c)`` -> ``©``, a quote pair) is atomic, so a selection
that only touches one side of it never expands beyond what the editor selected.

Typical use::

    md = MarkdownIt("commonmark", {"typographer": True})
    archive = md.render(src)                         # unchanged
    public = md.render_public(src, [(start, end)])    # one field collapsed

``render_public`` with no marks returns exactly what ``render`` returns.  Marks
may also be obtained from a literal occurrence with :func:`find_source_range`,
which is useful when the editor's UI hands over a selected snippet instead of
raw offsets.

Code spans and fenced/indented code keep their normal display rules: their text
is still escaped and wrapped by the usual renderer, only the selected characters
are replaced by the placeholder.  A public projection never mutates the token
objects it was given, so the archive may be rendered from the same parse.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from . import _sourcemap
from .token import Token
from .utils import EnvType

#: Default text substituted for each collapsed range.
DEFAULT_PLACEHOLDER = "…"


@dataclass(frozen=True, slots=True)
class SourceRange:
    """A half-open character range ``[start, end)`` in the original document."""

    start: int
    end: int

    def __post_init__(self) -> None:
        if self.start < 0 or self.end < self.start:
            raise ValueError(f"invalid source range: [{self.start}, {self.end})")

    @property
    def length(self) -> int:
        return self.end - self.start

    def intersect(self, other: tuple[int, int] | SourceRange) -> bool:
        other_start, other_end = (
            (other.start, other.end) if isinstance(other, SourceRange) else other
        )
        return max(self.start, other_start) < min(self.end, other_end)


def as_ranges(marks: Any) -> list[SourceRange]:
    """Normalise the accepted mark forms to a list of :class:`SourceRange`.

    Accepted inputs are a single ``(start, end)`` pair, a :class:`SourceRange`,
    a mapping with ``start``/``end`` keys, or any iterable of those.
    """
    if marks is None:
        return []
    if isinstance(marks, SourceRange):
        return [marks]
    if isinstance(marks, dict):
        return [SourceRange(int(marks["start"]), int(marks["end"]))]
    if isinstance(marks, tuple) and len(marks) == 2 and all(
        isinstance(v, int) for v in marks
    ):
        return [SourceRange(int(marks[0]), int(marks[1]))]
    ranges: list[SourceRange] = []
    for mark in marks:
        if isinstance(mark, SourceRange):
            ranges.append(mark)
        elif isinstance(mark, dict):
            ranges.append(SourceRange(int(mark["start"]), int(mark["end"])))
        else:
            start, end = mark
            ranges.append(SourceRange(int(start), int(end)))
    return ranges


def find_source_range(
    src: str, text: str, occurrence: int = 1, *, start: int = 0, end: int | None = None
) -> SourceRange:
    """Locate the ``occurrence``-th literal ``text`` in ``src``.

    ``occurrence`` is 1-based.  An :class:`ValueError` is raised when the text
    does not occur that many times, so a test cannot silently mark nothing.
    """
    if occurrence < 1:
        raise ValueError("occurrence must be >= 1")
    limit = len(src) if end is None else end
    index = src.find(text, start, limit)
    seen = 0
    while index >= 0:
        seen += 1
        if seen == occurrence:
            return SourceRange(index, index + len(text))
        index = src.find(text, index + len(text), limit)
    raise ValueError(f"text not found (occurrence {occurrence}): {text!r}")


def _clone_tokens(tokens: Sequence[Token]) -> list[Token]:
    cloned: list[Token] = []
    for token in tokens:
        copy = token.copy()
        if token.children is not None:
            copy.children = _clone_tokens(token.children)
        cloned.append(copy)
    return cloned


def _redact_with_offsets(
    token: Token, ranges: list[SourceRange], placeholder: str
) -> bool:
    """Redact ``content`` using its per-character document offset list."""
    offsets = token.meta.get(_sourcemap.OFFSETS_META_KEY)
    if not offsets:
        return False
    content = token.content
    out: list[str] = []
    changed = False
    i = 0
    while i < len(content):
        offset = offsets[i] if i < len(offsets) else -1
        if any(r.start <= offset < r.end for r in ranges):
            while i < len(content):
                offset = offsets[i] if i < len(offsets) else -1
                if not any(r.start <= offset < r.end for r in ranges):
                    break
                i += 1
            out.append(placeholder)
            changed = True
        else:
            out.append(content[i])
            i += 1
    if changed:
        token.content = "".join(out)
        token.meta.pop(_sourcemap.OFFSETS_META_KEY, None)
    return changed


def _redact_token_content(
    token: Token, ranges: list[SourceRange], placeholder: str
) -> bool:
    if not token.content:
        # Emphasis markers that became tags leave empty text tokens behind.
        return False
    if token.type in ("code_inline", "code_block", "fence"):
        return _redact_with_offsets(token, ranges, placeholder)
    spans = _sourcemap.span_list(token.meta.get(_sourcemap.TOKEN_SPANS_KEY))
    if not spans:
        return _redact_with_offsets(token, ranges, placeholder)
    content, changed = _sourcemap.redact_content(
        token.content,
        spans,
        [(r.start, r.end) for r in ranges],
        placeholder,
    )
    if changed:
        token.content = content
        # Content length has changed; the span map is no longer meaningful for
        # this token (it has been projected already).
        token.meta.pop(_sourcemap.TOKEN_SPANS_KEY, None)
    return changed


def _apply_marks(
    tokens: Sequence[Token], ranges: list[SourceRange], placeholder: str
) -> bool:
    changed = False
    for token in tokens:
        if token.content == "":
            # Literal marker tokens that became tags keep stale metadata.
            token.meta.pop(_sourcemap.TOKEN_SPANS_KEY, None)
        if token.type in (
            "text",
            "text_special",
            "code_inline",
            "code_block",
            "fence",
            "html_inline",
            "html_block",
        ):
            changed = _redact_token_content(token, ranges, placeholder) or changed
        if token.children and token.type not in ("image",):
            # Image alt text is presentation, not prose; leave it alone.
            changed = _apply_marks(token.children, ranges, placeholder) or changed
    return changed


def project_tokens(
    tokens: Sequence[Token],
    marks: Any,
    placeholder: str = DEFAULT_PLACEHOLDER,
) -> list[Token]:
    """Return a copy of ``tokens`` with the marked source ranges collapsed.

    The original tokens are not modified; the input parse can still be rendered
    as the archive copy.  ``marks`` accepts the forms documented on
    :func:`as_ranges`.
    """
    ranges = as_ranges(marks)
    cloned = _clone_tokens(tokens)
    if not ranges:
        return cloned
    _apply_marks(cloned, ranges, placeholder)
    return cloned


def parse_public(
    md: Any,
    src: str,
    marks: Any,
    placeholder: str = DEFAULT_PLACEHOLDER,
    env: EnvType | None = None,
) -> list[Token]:
    """Parse ``src`` with source spans and return the projected public tokens."""
    env = {} if env is None else env
    env = dict(env)
    env[_sourcemap.SOURCE_SPANS_ENV_KEY] = True
    tokens = md.parse(src, env)
    return project_tokens(tokens, marks, placeholder)


def render_public(
    md: Any,
    src: str,
    marks: Any,
    placeholder: str = DEFAULT_PLACEHOLDER,
    env: EnvType | None = None,
) -> Any:
    """Render ``src`` as the public copy with the marked ranges collapsed."""
    env = {} if env is None else env
    env = dict(env)
    env[_sourcemap.SOURCE_SPANS_ENV_KEY] = True
    tokens = md.parse(src, env)
    projected = project_tokens(tokens, marks, placeholder)
    return md.renderer.render(projected, md.options, env)
