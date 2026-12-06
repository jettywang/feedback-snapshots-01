"""Stage-by-stage contract tests for the structured render result.

Every case drives the real RST / Markdown / plain-text call paths with the
local documents under ``tests/fixtures/release-check``.  The failure modes
that require a missing optional parser or a rejecting cleaner are rehearsed
with small local doubles that toggle the same availability/error boundaries
the production code already observes.
"""

import io
import json
from pathlib import Path

import nh3
import pytest

from readme_renderer import (
    Format,
    Outcome,
    RenderResult,
    StageStatus,
    has_visible_body,
    render,
    render_result,
    visible_text,
)
from readme_renderer.markdown import render as render_markdown
from readme_renderer.markdown import render_result as render_markdown_result
from readme_renderer import markdown as markdown_module
from readme_renderer.rst import render as render_rst
from readme_renderer.rst import render_result as render_rst_result
from readme_renderer.txt import render as render_txt
from readme_renderer.txt import render_result as render_txt_result

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "release-check"

# filename -> (overall outcome, parse status, render status, clean status, ok)
EXPECTED_MATRIX = {
    "empty.rst": (
        Outcome.EMPTY_SOURCE.value, StageStatus.EMPTY.value,
        StageStatus.EMPTY.value, StageStatus.SKIPPED.value, False,
    ),
    "empty.md": (
        Outcome.EMPTY_SOURCE.value, StageStatus.EMPTY.value,
        StageStatus.EMPTY.value, StageStatus.SKIPPED.value, False,
    ),
    "empty.txt": (
        Outcome.EMPTY_SOURCE.value, StageStatus.EMPTY.value,
        StageStatus.OK.value, StageStatus.OK.value, False,
    ),
    "tiny.rst": (
        Outcome.OK.value, StageStatus.OK.value,
        StageStatus.OK.value, StageStatus.OK.value, True,
    ),
    "tiny.md": (
        Outcome.OK.value, StageStatus.OK.value,
        StageStatus.OK.value, StageStatus.OK.value, True,
    ),
    "tiny.txt": (
        Outcome.OK.value, StageStatus.OK.value,
        StageStatus.OK.value, StageStatus.OK.value, True,
    ),
    "ok.rst": (
        Outcome.OK.value, StageStatus.OK.value,
        StageStatus.OK.value, StageStatus.OK.value, True,
    ),
    "ok.md": (
        Outcome.OK.value, StageStatus.OK.value,
        StageStatus.OK.value, StageStatus.OK.value, True,
    ),
    "ok.txt": (
        Outcome.OK.value, StageStatus.OK.value,
        StageStatus.OK.value, StageStatus.OK.value, True,
    ),
    "no_visible.rst": (
        Outcome.NO_VISIBLE_CONTENT.value, StageStatus.OK.value,
        StageStatus.OK.value, StageStatus.OK.value, False,
    ),
    "no_visible.md": (
        Outcome.NO_VISIBLE_CONTENT.value, StageStatus.OK.value,
        StageStatus.OK.value, StageStatus.OK.value, False,
    ),
    "no_visible.txt": (
        Outcome.NO_VISIBLE_CONTENT.value, StageStatus.OK.value,
        StageStatus.OK.value, StageStatus.OK.value, False,
    ),
    "rst_comment.rst": (
        Outcome.EMPTY_RENDER.value, StageStatus.OK.value,
        StageStatus.EMPTY.value, StageStatus.SKIPPED.value, False,
    ),
}

FORMAT_BY_SUFFIX = {"rst": "rst", "md": "md", "txt": "txt"}
LEGACY_RENDER = {"rst": render_rst, "md": render_markdown, "txt": render_txt}

# Markdown success paths require the optional comrak extra.  When it is not
# installed those documents are covered by the dedicated parser-unavailable
# test (and the CLI subprocess blocker); skip the success-matrix rows here,
# matching tests/test_markdown.py's availability-driven parametrization.
MD_EXTRA_AVAILABLE = bool(markdown_module.variants)
MATRIX_FILES = [
    filename
    for filename in sorted(EXPECTED_MATRIX)
    if not (filename.endswith(".md") and not MD_EXTRA_AVAILABLE)
]


@pytest.mark.parametrize("filename", MATRIX_FILES)
def test_fixture_matrix_statuses_and_verdict(filename):
    path = FIXTURE_DIR / filename
    source = path.read_text(encoding="utf-8")
    content_format = FORMAT_BY_SUFFIX[path.suffix.lstrip(".")]
    stream = io.StringIO() if content_format == "rst" else None

    result = render_result(source, format=content_format, stream=stream)

    expected_outcome, parse_status, render_status, clean_status, expected_ok = (
        EXPECTED_MATRIX[filename]
    )
    assert isinstance(result, RenderResult)
    assert result.format == content_format
    assert result.source == source
    assert result.outcome == expected_outcome
    assert result.ok is expected_ok
    assert result.parse.status == parse_status
    assert result.render.status == render_status
    assert result.clean.status == clean_status
    assert result.deliver.status == (
        StageStatus.OK.value if expected_ok else StageStatus.REJECTED.value
    )
    # The final deliverable is only exposed on acceptance.
    assert (result.body is not None) is expected_ok
    if content_format == "rst":
        # The caller-provided warning stream is the same object the real
        # docutils call writes to (empty for clean documents).
        assert stream is not None


@pytest.mark.parametrize("filename", sorted(EXPECTED_MATRIX))
def test_legacy_string_render_matches_clean_stage_output(filename):
    """The old ``render()`` surface must keep returning exactly what the
    structured pipeline records as the cleaner's output."""
    path = FIXTURE_DIR / filename
    source = path.read_text(encoding="utf-8")
    content_format = FORMAT_BY_SUFFIX[path.suffix.lstrip(".")]

    result = render_result(source, format=content_format)
    if content_format == "rst":
        legacy = render_rst(source, stream=io.StringIO())
    else:
        legacy = LEGACY_RENDER[content_format](source)

    assert legacy == result.clean.output


def test_empty_drafts_are_distinguished_from_later_stage_loss():
    # Zero-byte drafts are root-caused as empty_source even though the plain
    # text path still executes its cleaner.
    for suffix in ("rst", "md", "txt"):
        result = render_result("", format=suffix)
        assert result.outcome == Outcome.EMPTY_SOURCE.value
        assert result.ok is False
        assert result.body is None
        assert result.parse.status == StageStatus.EMPTY.value

    rst_result = render_rst_result("", stream=io.StringIO())
    assert rst_result.render.status == StageStatus.EMPTY.value
    assert rst_result.clean.status == StageStatus.SKIPPED.value
    assert "No content rendered from RST source." in (
        rst_result.diagnostics[0] if rst_result.diagnostics else ""
    )

    txt_result = render_txt_result("")
    assert txt_result.render.output == ""
    assert txt_result.clean.status == StageStatus.OK.value
    assert txt_result.clean.output == ""

    if MD_EXTRA_AVAILABLE:
        md_result = render_markdown_result("")
        assert md_result.render.status == StageStatus.EMPTY.value
        assert md_result.clean.status == StageStatus.SKIPPED.value
    else:
        # Without the optional extra the parser gate is reached first at the
        # stage level; the empty-source root category still wins overall.
        md_result = render_markdown_result("")
        assert md_result.parse.status == StageStatus.EMPTY.value
        assert md_result.render.status == StageStatus.UNAVAILABLE.value
        assert md_result.outcome == Outcome.EMPTY_SOURCE.value


def test_rst_comment_is_empty_render_before_cleaner():
    source = (FIXTURE_DIR / "rst_comment.rst").read_text(encoding="utf-8")
    stream = io.StringIO()
    result = render_rst_result(source, stream=stream)
    assert result.outcome == Outcome.EMPTY_RENDER.value
    assert result.parse.status == StageStatus.OK.value
    assert result.render.status == StageStatus.EMPTY.value
    assert result.clean.status == StageStatus.SKIPPED.value
    assert "No content rendered from RST source." in stream.getvalue()


def test_cleaned_candidates_without_visible_body_are_rejected():
    rst_result = render_result(
        (FIXTURE_DIR / "no_visible.rst").read_text(encoding="utf-8"), format="rst"
    )
    assert rst_result.outcome == Outcome.NO_VISIBLE_CONTENT.value
    # A non-empty candidate existed before and after cleaning; string presence
    # alone must not be accepted.
    assert rst_result.render.output is not None
    assert rst_result.clean.output == (
        '<span class="target" id="user-content-release-check-empty-target"></span>'
    )
    assert rst_result.body is None

    md_source = (FIXTURE_DIR / "no_visible.md").read_text(encoding="utf-8")
    if MD_EXTRA_AVAILABLE:
        md_result = render_result(md_source, format="md")
        assert md_result.outcome == Outcome.NO_VISIBLE_CONTENT.value
        assert "<!--" in (md_result.render.output or "")
        assert md_result.clean.status == StageStatus.OK.value
        assert "<!--" not in (md_result.clean.output or "")
        assert not has_visible_body(md_result.clean.output)
        assert md_result.body is None
        # The legacy string API still returns the (invisible) cleaned string.
        assert render_markdown(md_source) == md_result.clean.output
    else:
        md_result = render_result(md_source, format="md")
        assert md_result.outcome == Outcome.PARSER_UNAVAILABLE.value
        assert render_markdown(md_source) is None

    txt_result = render_result(
        (FIXTURE_DIR / "no_visible.txt").read_text(encoding="utf-8"), format="txt"
    )
    assert txt_result.outcome == Outcome.NO_VISIBLE_CONTENT.value
    assert txt_result.clean.output == "<br><br>"
    assert txt_result.body is None
    assert render_txt("\n\n") == "<br><br>"


@pytest.mark.parametrize("content", ["Hi", "x", "Hello, world!", "  Short  "])
@pytest.mark.parametrize("content_format", ["rst", "md", "txt"])
def test_legitimate_short_nonempty_descriptions_are_accepted(content_format, content):
    if content_format == "md" and not MD_EXTRA_AVAILABLE:
        pytest.skip("comrak md extra is not installed")
    result = render_result(content, format=content_format)
    assert result.outcome == Outcome.OK.value
    assert result.ok is True
    assert result.body is not None
    assert has_visible_body(result.body)
    assert visible_text(result.body).strip()


@pytest.mark.parametrize(
    ("html", "expected"),
    [
        (None, False),
        ("", False),
        ("   \n\t", False),
        ("<br>", False),
        ("<br><br>", False),
        ("<!-- only a comment -->", False),
        ('<span class="target" id="x"></span>', False),
        ("Hi", True),
        ("x", True),
        ("<p>Hi</p>\n", True),
        ("<p>Hello <strong>world</strong></p>", True),
        ("<div>  </div>", False),
    ],
)
def test_visible_body_predicate(html, expected):
    assert has_visible_body(html) is expected


def test_markdown_parser_unavailable_is_structured(monkeypatch):
    # Simulate the optional ``comrak`` extra being absent: the module's
    # availability map is the exact gate the real render path checks.
    monkeypatch.setattr(markdown_module, "variants", {})

    with pytest.warns(UserWarning, match="Markdown renderers are not available"):
        result = render_markdown_result("Hi", variant="GFM")

    assert result.outcome == Outcome.PARSER_UNAVAILABLE.value
    assert result.ok is False
    assert result.parse.status == StageStatus.OK.value
    assert result.render.status == StageStatus.UNAVAILABLE.value
    assert result.clean.status == StageStatus.NOT_RUN.value
    assert result.body is None

    # The historical string surface keeps its None + single-warning contract.
    with pytest.warns(UserWarning, match="Markdown renderers are not available"):
        assert render_markdown("Hi") is None


@pytest.mark.parametrize(
    ("content_format", "filename", "legacy"),
    [
        ("rst", "ok.rst", render_rst),
        pytest.param(
            "md",
            "ok.md",
            render_markdown,
            marks=pytest.mark.skipif(
                not markdown_module.variants,
                reason="comrak md extra is not installed",
            ),
        ),
        ("txt", "ok.txt", render_txt),
    ],
)
def test_cleaner_failure_is_structured_for_each_format(
    monkeypatch, content_format, filename, legacy
):
    def reject_cleaner(*args, **kwargs):
        raise ValueError("simulated cleaner rejection")

    monkeypatch.setattr(nh3, "clean", reject_cleaner)
    source = (FIXTURE_DIR / filename).read_text(encoding="utf-8")
    stream = io.StringIO() if content_format == "rst" else None

    result = render_result(source, format=content_format, stream=stream)

    assert result.outcome == Outcome.CLEAN_FAILED.value
    assert result.ok is False
    assert result.render.status == StageStatus.OK.value
    assert result.render.output is not None
    assert result.clean.status == StageStatus.FAILED.value
    assert result.clean.output is None
    assert result.body is None

    if content_format == "rst":
        assert legacy(source, stream=io.StringIO()) is None
    else:
        assert legacy(source) is None


def test_unknown_format_is_structured_failure_without_raising():
    result = render_result("Hi", format="text/html")
    assert result.outcome == Outcome.UNSUPPORTED_FORMAT.value
    assert result.ok is False
    assert result.parse.status == StageStatus.FAILED.value
    assert result.render.status == StageStatus.SKIPPED.value
    assert result.clean.status == StageStatus.SKIPPED.value
    assert result.body is None
    assert render("Hi", format="text/html") is None


@pytest.mark.parametrize(
    ("kwargs", "expected_format"),
    [
        ({"format": "rst"}, Format.RST.value),
        ({"format": "markdown"}, Format.MARKDOWN.value),
        ({"format": "MD"}, Format.MARKDOWN.value),
        ({"format": "plain"}, Format.TEXT.value),
        ({"content_type": "text/x-rst"}, Format.RST.value),
        ({"content_type": "text/markdown"}, Format.MARKDOWN.value),
        ({"content_type": "text/plain"}, Format.TEXT.value),
        ({}, Format.RST.value),  # PyPI's default description content type
    ],
)
def test_facade_format_resolution(kwargs, expected_format):
    if expected_format == Format.MARKDOWN.value and not MD_EXTRA_AVAILABLE:
        pytest.skip("comrak md extra is not installed")
    result = render_result("Hi", **kwargs)
    assert result.format == expected_format
    assert result.outcome == Outcome.OK.value


def test_result_is_json_serializable_with_stage_contract():
    result = render_result(
        (FIXTURE_DIR / "no_visible.rst").read_text(encoding="utf-8"), format="rst"
    )
    payload = result.as_dict()
    encoded = json.dumps(payload, ensure_ascii=False)
    decoded = json.loads(encoded)

    assert decoded["outcome"] == "no_visible_content"
    assert decoded["ok"] is False
    assert decoded["body"] is None
    assert {stage["stage"] for stage in (
        decoded["parse"], decoded["render"], decoded["clean"], decoded["deliver"]
    )} == {"parse", "render", "clean", "deliver"}
    assert decoded["clean"]["output"].startswith('<span class="target"')
    assert isinstance(decoded["diagnostics"], list)

    # The object also exposes the stable status alias and stringifies to body.
    assert result.status == result.outcome
    assert str(result) == ""
    success = render_result("Hi", format="txt")
    assert str(success) == "Hi"
