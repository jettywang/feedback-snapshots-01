# Copyright 2014 Donald Stufft
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Public entry points for rendering package README descriptions.

The per-format ``render`` functions keep their historical contract and return
the final cleaned HTML string (or ``None``).  Release-check callers that need
to distinguish why a document was not deliverable should use
:func:`render_result`, which returns a structured
:class:`~readme_renderer.result.RenderResult` with the parse, render, clean
and deliverable stages.
"""

from typing import Any

from .markdown import render as render_markdown
from .markdown import render_result as render_markdown_result
from .result import (
    OUTCOME_MESSAGES,
    Format,
    Outcome,
    RenderResult,
    StageName,
    StageReport,
    StageStatus,
    has_visible_body,
    unsupported_format_result,
    visible_text,
)
from .rst import render as render_rst
from .rst import render_result as render_rst_result
from .txt import render as render_text
from .txt import render_result as render_text_result

__all__ = [
    "Format",
    "Outcome",
    "OUTCOME_MESSAGES",
    "RenderResult",
    "StageName",
    "StageReport",
    "StageStatus",
    "has_visible_body",
    "render",
    "render_markdown",
    "render_markdown_result",
    "render_result",
    "render_rst",
    "render_rst_result",
    "render_text",
    "render_text_result",
    "visible_text",
]

#: Accepted ``format`` values and common aliases, mapped to the canonical code
#: used by :class:`~readme_renderer.result.Format` and the CLI.
FORMAT_ALIASES: dict[str, str] = {
    "rst": Format.RST.value,
    "rest": Format.RST.value,
    "restructuredtext": Format.RST.value,
    "markdown": Format.MARKDOWN.value,
    "md": Format.MARKDOWN.value,
    "mdown": Format.MARKDOWN.value,
    "txt": Format.TEXT.value,
    "text": Format.TEXT.value,
    "plaintext": Format.TEXT.value,
    "plain": Format.TEXT.value,
}

#: Mapping of package metadata ``Description-Content-Type`` media types to
#: the renderer format.  Parameters (for example ``; variant=GFM``) are
#: ignored for format selection.
CONTENT_TYPE_FORMATS: dict[str, str] = {
    "text/x-rst": Format.RST.value,
    "text/markdown": Format.MARKDOWN.value,
    "text/plain": Format.TEXT.value,
}


def resolve_format(
    format: str | None = None,
    content_type: str | None = None,
) -> str | None:
    """Resolve a canonical renderer format code.

    An explicit ``format`` (``rst``/``md``/``txt`` or a common alias) wins.
    Otherwise ``content_type`` is interpreted as a
    ``Description-Content-Type`` media type.  ``None`` means the format could
    not be resolved.
    """
    if format:
        return FORMAT_ALIASES.get(format.strip().lower(), format.strip().lower())
    if content_type:
        media_type = content_type.split(";", 1)[0].strip().lower()
        return CONTENT_TYPE_FORMATS.get(media_type)
    return None


def render_result(
    raw: str,
    format: str | None = None,
    content_type: str | None = None,
    stream: Any = None,
    variant: str = "GFM",
) -> RenderResult:
    """Render ``raw`` and return the structured :class:`RenderResult`.

    ``format`` is one of ``"rst"``, ``"md"`` or ``"txt"`` (aliases such as
    ``"markdown"`` are accepted).  When omitted, ``content_type`` is used and
    falls back to reStructuredText, matching PyPI's default description
    content type.  An unknown format produces a failed result with
    ``outcome="unsupported_format"`` rather than raising.
    """
    resolved = resolve_format(format=format, content_type=content_type)
    if resolved is None and format is None and content_type is None:
        resolved = Format.RST.value

    if resolved is Format.RST.value:
        return render_rst_result(raw, stream=stream)
    if resolved is Format.MARKDOWN.value:
        return render_markdown_result(raw, variant=variant, stream=stream)
    if resolved is Format.TEXT.value:
        return render_text_result(raw)
    return unsupported_format_result(
        requested_format=resolved if resolved is not None else "<unknown>",
        source=raw,
    )


def render(
    raw: str,
    format: str | None = None,
    content_type: str | None = None,
    stream: Any = None,
    variant: str = "GFM",
) -> str | None:
    """Render a README and return the final deliverable HTML string.

    This is the string-facing release-check entry point: it returns exactly
    :attr:`RenderResult.body` — the cleaned artifact only when it has visible
    body content — or ``None`` for every non-deliverable outcome.  Use
    :func:`render_result` when the calling approval system needs the stage
    statuses and category.

    The per-format :func:`render_rst`, :func:`render_markdown` and
    :func:`render_text` functions retain their original, stage-agnostic
    return values.
    """
    return render_result(
        raw,
        format=format,
        content_type=content_type,
        stream=stream,
        variant=variant,
    ).body
