"""Map characters of a token's (possibly rewritten) content to the author's source.

The typographer rules (entities, replacements, smart quotes) and the text-join
rule all change or merge the characters of inline text after it was tokenized.
For an inward-redaction (DLP) projection we still need to know which character
of the final text came from which byte of the *original* document, and doing
that by searching for the visible string would be wrong: the same word can
occur more than once, and the surrounding text has changed.

This module keeps a piecewise-linear mapping instead.  Each :class:`Span`
claims that ``out_len`` characters of the final content starting at
``out_start`` came from ``src_len`` characters of the source starting at
``src_start``.  When the lengths are equal the mapping is one-to-one; when they
differ (``&nbsp;`` -> a single space, ``(c)`` -> ``©``, a quote pair, ...) the
span is atomic: either the whole visible fragment was selected or none of it
was.  Redacting one side of an atomic span therefore never grows beyond the
fragment that the editor actually selected.

Spans are only recorded when source tracking is requested (``env`` key
``"source_spans"`` or the ``source_spans`` parser option).  Ordinary parsing
never creates or reads them.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

#: Environment / option key that requests source-span recording.
SOURCE_SPANS_ENV_KEY = "source_spans"

#: CommonMark's whitespace set, as the characters :func:`str.strip` should remove.
MD_TRIM_CHARS = "".join(
    chr(c)
    for c in sorted(
        {0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x20, 0xA0, 0x1680, 0x202F, 0x205F, 0x3000}
        | set(range(0x2000, 0x200B))
        | {0x2028, 0x2029}
    )
)

#: Token metadata key holding the span list of a token's ``content``.
TOKEN_SPANS_KEY = "src_spans"

#: Block-token metadata key holding per-character document offsets for inline.
OFFSETS_META_KEY = "src_content_offsets"


def source_spans_enabled(md: Any, env: Any) -> bool:
    """Return whether the current parse should record source spans."""
    if env is not None:
        try:
            if env.get(SOURCE_SPANS_ENV_KEY):
                return True
        except AttributeError:  # pragma: no cover - env is a MutableMapping
            pass
    try:
        return bool(md.options.get(SOURCE_SPANS_ENV_KEY, False))
    except AttributeError:  # pragma: no cover - defensive for duck-typed md
        return False


@dataclass(frozen=True, slots=True)
class Span:
    """One piece of a source mapping, in output and source coordinates."""

    out_start: int
    out_len: int
    src_start: int
    src_len: int


def span_list(value: Any) -> list[Span]:
    """Normalise a span value stored in token metadata back to :class:`Span`."""
    if not value:
        return []
    spans: list[Span] = []
    for item in value:
        if isinstance(item, Span):
            spans.append(item)
            continue
        start, length, src_start, src_len = item
        spans.append(Span(int(start), int(length), int(src_start), int(src_len)))
    return spans


def place_span(out_start: int, out_len: int, src_start: int, src_end: int) -> Span:
    """Build a span from a half-open source interval and an output length."""
    return Span(out_start, out_len, src_start, max(1, src_end - src_start))


def shift_spans(spans: list[Span], delta: int) -> list[Span]:
    return [Span(s.out_start + delta, s.out_len, s.src_start, s.src_len) for s in spans]


def normalise_spans(spans: list[Span], content_len: int) -> list[Span]:
    """Make a span list fit exactly within ``content_len`` output characters.

    Marker-recovery paths can leave pieces whose lengths do not add up to the
    content they describe.  Pieces that are empty, negative, or entirely out of
    range are dropped; any remaining overflow is trimmed from the last piece.
    Pieces are *not* otherwise clamped, because a shortened piece (a two
    character quote rendered as one) is legitimately atomic and must keep its
    whole source interval.
    """
    if content_len <= 0:
        return []
    cleaned = [
        span
        for span in spans
        if span.out_len > 0 and span.src_len > 0 and span.out_start < content_len
    ]
    if not cleaned:
        return []
    cleaned.sort(key=lambda span: span.out_start)
    total = sum(span.out_len for span in cleaned)
    if total > content_len:
        excess = total - content_len
        while cleaned and excess > 0:
            last = cleaned[-1]
            if last.out_len <= excess:
                excess -= last.out_len
                cleaned.pop()
            else:
                cleaned[-1] = Span(
                    last.out_start, last.out_len - excess, last.src_start, last.src_len
                )
                excess = 0
    return cleaned


def total_out_len(spans: list[Span]) -> int:
    if not spans:
        return 0
    return max(s.out_start + s.out_len for s in spans)


def slice_spans(spans: list[Span], lo: int, hi: int) -> list[Span]:
    """Restrict a mapping to output characters ``[lo, hi)``.

    The returned spans are rebased so that the first output character of the
    window has offset ``0``.
    """
    if hi <= lo:
        return []
    result: list[Span] = []
    for span in spans:
        span_lo = span.out_start
        span_hi = span.out_start + span.out_len
        if span_hi <= lo or span_lo >= hi:
            continue
        if span.out_len == 0:
            continue
        start = max(span_lo, lo)
        end = min(span_hi, hi)
        out_len = end - start
        if span.out_len == span.src_len:
            src_start = span.src_start + (start - span_lo)
            src_len = out_len
        else:
            # Atomic fragment: keep the whole source piece for any sub-run.
            src_start = span.src_start
            src_len = max(span.src_len, 1)
        result.append(Span(start - lo, out_len, src_start, src_len))
    return result


def trim_offset(raw: str, trimmed: str, chars: str) -> int:
    """Leading offset removed by a trim of ``raw`` down to ``trimmed``."""
    if not trimmed:
        return 0
    lead = len(raw) - len(raw.lstrip(chars))
    # Guard against a mismatch (should not happen for a plain strip).
    if raw[lead : lead + len(trimmed)] != trimmed:
        index = raw.find(trimmed)
        return index if index >= 0 else 0
    return lead


def map_output_range(spans: list[Span], lo: int, hi: int) -> list[tuple[int, int]]:
    """Source intervals ``[start, end)`` touched by output range ``[lo, hi)``."""
    if hi <= lo:
        return []
    result: list[tuple[int, int]] = []
    for span in spans:
        span_lo = span.out_start
        span_hi = span.out_start + span.out_len
        overlap_lo = max(span_lo, lo)
        overlap_hi = min(span_hi, hi)
        if overlap_hi <= overlap_lo or span.src_len <= 0:
            continue
        if span.out_len == span.src_len:
            start = span.src_start + (overlap_lo - span_lo)
            end = span.src_start + (overlap_hi - span_lo)
            if end > start:
                result.append((start, end))
        else:
            result.append((span.src_start, span.src_start + span.src_len))
    return result


def _merge_intervals(intervals: list[tuple[int, int]]) -> list[tuple[int, int]]:
    if not intervals:
        return []
    ordered = sorted(intervals)
    merged = [ordered[0]]
    for start, end in ordered[1:]:
        last_start, last_end = merged[-1]
        if start <= last_end:
            merged[-1] = (last_start, max(last_end, end))
        else:
            merged.append((start, end))
    return merged


def redaction_runs(
    spans: list[Span], marked: list[tuple[int, int]]
) -> list[tuple[int, int]]:
    """Output ranges of ``content`` that intersect any marked source range.

    A span whose source covers a longer run than its output (emphasis markers
    left literal on both sides of a word) is still one-to-one when the two
    lengths happen to be equal, but here we simply treat any fully-selected
    span as selected and a partially-selected non-1:1 span atomically.
    """
    if not spans or not marked:
        return []
    marked = _merge_intervals([(max(0, a), max(0, b)) for a, b in marked if b > a])
    covered: list[tuple[int, int]] = []
    for span in spans:
        span_lo = span.out_start
        span_hi = span.out_start + span.out_len
        src_lo = span.src_start
        src_hi = span.src_start + span.src_len
        for mark_start, mark_end in marked:
            overlap_lo = max(src_lo, mark_start)
            overlap_hi = min(src_hi, mark_end)
            if overlap_hi <= overlap_lo:
                continue
            if span.src_len == span.out_len:
                covered.append(
                    (
                        span_lo + (overlap_lo - src_lo),
                        span_lo + (overlap_hi - src_lo),
                    )
                )
            else:
                covered.append((span_lo, span_hi))
                break
    return _merge_intervals(covered)


def redact_content(
    content: str,
    spans: list[Span],
    marked: list[tuple[int, int]],
    placeholder: str,
) -> tuple[str, bool]:
    """Replace each redacted run in ``content`` with one ``placeholder``."""
    runs = redaction_runs(spans, marked)
    if not runs:
        return content, False
    out: list[str] = []
    last = 0
    for lo, hi in runs:
        if lo > last:
            out.append(content[last:lo])
        out.append(placeholder)
        last = hi
    if last < len(content):
        out.append(content[last:])
    return "".join(out), True


def sub_with_spans(
    content: str, spans: list[Span], pattern: Any, repl: Any
) -> tuple[str, list[Span]]:
    """``pattern.sub`` that also rewrites the span mapping.

    Used by the typographer's regular-expression replacements.  A replacement
    is treated as one atomic source fragment; replaced text therefore never
    maps outside the characters the expression consumed.
    """
    out: list[str] = []
    new_spans: list[Span] = []
    out_len = 0
    last = 0
    for match in pattern.finditer(content):
        if match.start() > last:
            piece = content[last : match.start()]
            out.append(piece)
            new_spans.extend(
                shift_spans(slice_spans(spans, last, match.start()), out_len)
            )
            out_len += len(piece)
        replacement = repl(match) if callable(repl) else match.expand(repl)
        src_ranges = map_output_range(spans, match.start(), match.end())
        out.append(replacement)
        if src_ranges and replacement:
            src_start = min(a for a, _ in src_ranges)
            src_end = max(b for _, b in src_ranges)
            new_spans.append(
                Span(out_len, len(replacement), src_start, max(1, src_end - src_start))
            )
            out_len += len(replacement)
        last = match.end()
    if last < len(content):
        piece = content[last:]
        out.append(piece)
        new_spans.extend(shift_spans(slice_spans(spans, last, len(content)), out_len))
    return "".join(out), new_spans


def replace_char_with_spans(
    content: str, spans: list[Span], index: int, replacement: str
) -> tuple[str, list[Span]]:
    """Replace one character at ``index`` with ``replacement``."""
    if not spans:
        return content[:index] + replacement + content[index + 1 :], spans
    new_content = content[:index] + replacement + content[index + 1 :]
    # Take the spans *before* changing the content length: slicing by the new
    # length would include stray characters when ``replacement`` is longer.
    head = slice_spans(spans, 0, index)
    src_ranges = map_output_range(spans, index, index + 1)
    at = total_out_len(head)
    if src_ranges and replacement:
        src_start = min(a for a, _ in src_ranges)
        src_end = max(b for _, b in src_ranges)
        head.append(
            Span(at, len(replacement), src_start, max(1, src_end - src_start))
        )
        at += len(replacement)
    tail = slice_spans(spans, index + 1, len(content))
    head.extend(shift_spans(tail, at))
    return new_content, head


def _token_spans(token: Any) -> list[Span]:
    return span_list(token.meta.get(TOKEN_SPANS_KEY))


def _set_token_spans(token: Any, spans: list[Span]) -> None:
    if spans:
        token.meta[TOKEN_SPANS_KEY] = spans
    else:
        token.meta.pop(TOKEN_SPANS_KEY, None)


def sub_text(token: Any, pattern: Any, repl: Any) -> str:
    """``re.sub`` on a text token, carrying its source spans along."""
    spans = _token_spans(token)
    if not spans:
        return pattern.sub(repl, token.content)
    content, new_spans = sub_with_spans(token.content, spans, pattern, repl)
    _set_token_spans(token, new_spans)
    return content
