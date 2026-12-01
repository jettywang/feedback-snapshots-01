"""Line-accurate index of the raw RFC 822 headers in a metadata file.

``packaging.metadata.parse_email`` preserves header values and routes repeated
single-use fields into its ``unparsed`` mapping, but it does not report physical
line numbers. This module is a small, dependency-free companion that records
where each header occurrence lives in the source text so every review conclusion
can be traced back to the exact raw header line(s).

It only understands the header block: lines before the first blank separator
line. Folded continuation lines (starting with whitespace) are attached to the
preceding header.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class HeaderOccurrence:
    name: str
    """Lower-cased header name (RFC 822 header names are case-insensitive)."""

    original_name: str
    """Header name exactly as written in the file, e.g. ``License-Expression``."""

    ordinal: int
    """1-based occurrence of this header name within the message."""

    line_start: int
    """1-based physical line where the header starts."""

    line_end: int
    """1-based physical line where the header ends (including folds)."""

    raw_block: str
    """Exact header text (first line plus folded continuation lines), no newline."""

    raw_line: str
    """First physical line of the header exactly as stored."""


def index_headers(text: str) -> list[HeaderOccurrence]:
    """Return every header occurrence in *text* in file order."""
    lines = text.splitlines()
    occurrences: list[HeaderOccurrence] = []
    counters: dict[str, int] = {}

    index = 0
    while index < len(lines):
        line = lines[index]

        # The header block ends at the blank line separating headers from body.
        if line == "":
            break

        # A continuation line with no preceding header is not a valid header;
        # skip it rather than mis-attributing it.
        if line[0] in " \t":
            index += 1
            continue

        if ":" not in line:
            # Not a header line (e.g. stray content before any header). The
            # email parser would surface this differently; the drill metadata is
            # well-formed, so stop the header walk here.
            break

        original_name, _separator, _value = line.partition(":")
        name = original_name.strip().lower()

        block_lines = [line]
        following = index + 1
        while following < len(lines) and lines[following][:1] in (" ", "\t"):
            block_lines.append(lines[following])
            following += 1

        counters[name] = counters.get(name, 0) + 1
        occurrences.append(
            HeaderOccurrence(
                name=name,
                original_name=original_name.strip(),
                ordinal=counters[name],
                line_start=index + 1,
                # ``following`` is the 0-based index of the first non-fold line;
                # the last consumed line has 0-based index ``following - 1``, so
                # its 1-based line number equals ``following``.
                line_end=following,
                raw_block="\n".join(block_lines),
                raw_line=line,
            )
        )
        index = following

    return occurrences


def render_numbered_header_block(text: str, *, only_names: set[str] | None = None) -> str:
    """Render the header block with 1-based line numbers and optional name filter.

    When *only_names* is given, matching header start lines are prefixed with
    ``>``; otherwise every line uses a neutral marker.
    """
    occurrences = index_headers(text)
    max_line = max((occ.line_end for occ in occurrences), default=0)
    lines = text.splitlines()
    highlight_lines = {
        occ.line_start
        for occ in occurrences
        if only_names is not None and occ.name in only_names
    }

    output: list[str] = []
    for line_number in range(1, max_line + 1):
        marker = ">" if line_number in highlight_lines else " "
        output.append(f"{marker} {line_number:>4} | {lines[line_number - 1]}")
    return "\n".join(output)
