"""Structured, stage-by-stage results for README release checks.

The historical ``render()`` functions in :mod:`readme_renderer.rst`,
:mod:`readme_renderer.markdown` and :mod:`readme_renderer.txt` return the
final cleaned HTML as a ``str``, or ``None`` when no deliverable could be
produced.  That shape makes an explicitly empty draft, an empty renderer
candidate and content lost during cleaning look alike.

The optional ``render_result()`` entry points return a
:class:`RenderResult` that records the status and artifact of the parse,
render and clean stages plus the final deliverable body.  The
string-returning ``render()`` entry points keep their original behaviour.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum
from html import unescape
from typing import Any

__all__ = [
    "Format",
    "Outcome",
    "StageName",
    "StageStatus",
    "StageReport",
    "RenderResult",
    "OUTCOME_MESSAGES",
    "visible_text",
    "has_visible_body",
    "build_result",
    "unsupported_format_result",
]


class Format(str, Enum):
    """README formats understood by the release check."""

    RST = "rst"
    MARKDOWN = "md"
    TEXT = "txt"


class Outcome(str, Enum):
    """Approval-facing category for one rendering run.

    These codes are the public diagnostics the approval side needs; the
    per-stage :class:`StageReport` objects carry the observable detail.
    """

    OK = "ok"
    EMPTY_SOURCE = "empty_source"
    UNSUPPORTED_FORMAT = "unsupported_format"
    PARSER_UNAVAILABLE = "parser_unavailable"
    RENDER_FAILED = "render_failed"
    EMPTY_RENDER = "empty_render"
    CLEAN_FAILED = "clean_failed"
    NO_VISIBLE_CONTENT = "no_visible_content"


class StageName(str, Enum):
    """Pipeline stages whose execution is reported."""

    PARSE = "parse"
    RENDER = "render"
    CLEAN = "clean"
    DELIVER = "deliver"


class StageStatus(str, Enum):
    """Status of a single pipeline stage."""

    OK = "ok"
    EMPTY = "empty"
    UNAVAILABLE = "unavailable"
    FAILED = "failed"
    REJECTED = "rejected"
    SKIPPED = "skipped"
    NOT_RUN = "not_run"


# Short, category-only public reasons.  Deliberately free of parser internals.
OUTCOME_MESSAGES: dict[Outcome, str] = {
    Outcome.OK: "README rendered and cleaned into a deliverable body.",
    Outcome.EMPTY_SOURCE: "The README source document is empty.",
    Outcome.UNSUPPORTED_FORMAT: "The README format is not supported.",
    Outcome.PARSER_UNAVAILABLE: "The parser for this README format is not available.",
    Outcome.RENDER_FAILED: "Rendering the README failed.",
    Outcome.EMPTY_RENDER: "The renderer produced no HTML candidate.",
    Outcome.CLEAN_FAILED: "The HTML cleaner rejected the rendered output.",
    Outcome.NO_VISIBLE_CONTENT: (
        "The cleaned README contains no visible body content."
    ),
}


@dataclass(frozen=True)
class StageReport:
    """The observable result of one pipeline stage."""

    stage: str
    status: str
    output: str | None = None
    message: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "stage": self.stage,
            "status": self.status,
            "output": self.output,
            "message": self.message,
        }


@dataclass
class RenderResult:
    """Structured outcome of a README rendering run.

    ``body`` is the final deliverable HTML and is only set when the full
    pipeline produced a cleaned artifact with visible body content.  The
    pre-clean candidate remains available as ``render.output`` and the exact
    cleaner return value as ``clean.output``, so a stage that merely held a
    string can never be mistaken for an accepted deliverable.
    """

    format: str
    source: str
    outcome: str
    ok: bool
    body: str | None
    parse: StageReport
    render: StageReport
    clean: StageReport
    deliver: StageReport
    message: str = ""
    diagnostics: tuple[str, ...] = ()

    @property
    def status(self) -> str:
        """Alias for :attr:`outcome`, the overall approval category."""

        return self.outcome

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of the whole run."""

        return {
            "format": self.format,
            "source": self.source,
            "outcome": self.outcome,
            "status": self.outcome,
            "ok": self.ok,
            "body": self.body,
            "message": self.message,
            "parse": self.parse.as_dict(),
            "render": self.render.as_dict(),
            "clean": self.clean.as_dict(),
            "deliver": self.deliver.as_dict(),
            "diagnostics": list(self.diagnostics),
        }

    def __str__(self) -> str:
        return self.body if self.body is not None else ""


_TAG_RE = re.compile(r"<[^>]*>", re.DOTALL)
_WHITESPACE_RE = re.compile(r"\s+")


def visible_text(html: str) -> str:
    """Extract the readable text of an HTML fragment.

    Tags are removed and HTML entities decoded; runs of whitespace are
    collapsed and the result is stripped.  This judges what a reader would
    actually see rather than whether a stage returned a non-empty string.
    """

    text = _TAG_RE.sub("", html)
    text = unescape(text)
    return _WHITESPACE_RE.sub(" ", text).strip()


def has_visible_body(html: str | None) -> bool:
    """Return whether a cleaned HTML fragment has visible body text.

    Comments, scripts, empty elements and whitespace-only markup yield no
    visible body, while a legitimate one-character description such as
    ``Hi`` is accepted.
    """

    if not html:
        return False
    return bool(visible_text(html))


def _deliver_stage(
    outcome: Outcome, body: str | None, clean_output: str | None
) -> StageReport:
    if outcome is Outcome.OK:
        return StageReport(
            StageName.DELIVER,
            StageStatus.OK,
            output=body,
            message="Cleaned artifact accepted as the deliverable body.",
        )
    if outcome is Outcome.NO_VISIBLE_CONTENT:
        return StageReport(
            StageName.DELIVER,
            StageStatus.REJECTED,
            output=clean_output,
            message=OUTCOME_MESSAGES[Outcome.NO_VISIBLE_CONTENT],
        )
    return StageReport(
        StageName.DELIVER,
        StageStatus.REJECTED,
        output=None,
        message=OUTCOME_MESSAGES[outcome],
    )


def build_result(
    *,
    format: str,
    source: str,
    parse: StageReport,
    render: StageReport,
    clean: StageReport,
    diagnostics: Sequence[str] = (),
) -> RenderResult:
    """Derive the overall outcome and deliverable from stage reports.

    The category follows the real execution order: an empty source is the
    root cause even when a formatter still invoked the cleaner; a missing
    parser or a render/clean failure stops the pipeline before delivery; a
    successful clean is only accepted when its artifact has visible body.
    """

    diagnostics_tuple = tuple(diagnostics)

    if parse.status == StageStatus.EMPTY:
        outcome = Outcome.EMPTY_SOURCE
        body: str | None = None
    elif render.status == StageStatus.UNAVAILABLE:
        outcome = Outcome.PARSER_UNAVAILABLE
        body = None
    elif render.status == StageStatus.FAILED:
        outcome = Outcome.RENDER_FAILED
        body = None
    elif render.status == StageStatus.EMPTY:
        outcome = Outcome.EMPTY_RENDER
        body = None
    elif clean.status == StageStatus.FAILED:
        outcome = Outcome.CLEAN_FAILED
        body = None
    elif clean.status == StageStatus.OK:
        if has_visible_body(clean.output):
            outcome = Outcome.OK
            body = clean.output
        else:
            outcome = Outcome.NO_VISIBLE_CONTENT
            body = None
    else:
        # Defensive fallback: no stage reported a stop or a clean success.
        outcome = Outcome.RENDER_FAILED
        body = None

    deliver = _deliver_stage(outcome, body, clean.output)

    return RenderResult(
        format=format,
        source=source,
        outcome=outcome.value,
        ok=outcome is Outcome.OK,
        body=body,
        parse=parse,
        render=render,
        clean=clean,
        deliver=deliver,
        message=OUTCOME_MESSAGES[outcome],
        diagnostics=diagnostics_tuple,
    )


def unsupported_format_result(requested_format: str, source: str) -> RenderResult:
    """Build a structured failure for a format the dispatcher does not know."""

    parse = StageReport(
        StageName.PARSE,
        StageStatus.FAILED,
        message=f"Unsupported README format: {requested_format!r}.",
    )
    render = StageReport(
        StageName.RENDER,
        StageStatus.SKIPPED,
        message="No renderer was dispatched for this format.",
    )
    clean = StageReport(
        StageName.CLEAN,
        StageStatus.SKIPPED,
        message="Cleaning was not reached.",
    )
    outcome = Outcome.UNSUPPORTED_FORMAT
    deliver = StageReport(
        StageName.DELIVER,
        StageStatus.REJECTED,
        message=OUTCOME_MESSAGES[outcome],
    )
    return RenderResult(
        format=requested_format,
        source=source,
        outcome=outcome.value,
        ok=False,
        body=None,
        parse=parse,
        render=render,
        clean=clean,
        deliver=deliver,
        message=OUTCOME_MESSAGES[outcome],
    )
