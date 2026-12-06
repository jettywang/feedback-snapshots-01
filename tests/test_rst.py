import io
from pathlib import Path

import pytest

from readme_renderer.rst import render


class _WriteOnlyStream:
    """Output end that only implements ``write`` (no ``tell``/``flush``)."""

    def __init__(self) -> None:
        self.chunks: list[str] = []

    def write(self, data: str) -> int:
        self.chunks.append(data)
        return len(data)

    def text(self) -> str:
        return "".join(self.chunks)


class _OrderSpyStream:
    """Recording stream that keeps every external ``write`` in call order."""

    def __init__(self) -> None:
        self.chunks: list[str] = []

    def write(self, data: str) -> int:
        self.chunks.append(data)
        return len(data)

    def text(self) -> str:
        return "".join(self.chunks)


@pytest.mark.parametrize(
    ("rst_filename", "html_filename"),
    [
        (pytest.param(fn, fn.with_suffix(".html"), id=fn.name))
        for fn in Path(__file__).parent.glob("fixtures/test_*.rst")
    ],
)
def test_rst_fixtures(rst_filename, html_filename):
    # Get our Markup
    with open(rst_filename, encoding='utf-8') as f:
        rst_markup = f.read()

    # Get our expected
    with open(html_filename, encoding="utf-8") as f:
        expected = f.read()

    out = render(rst_markup)

    if "<" in expected:
        assert out == expected
    else:
        assert out is None


def test_rst_001():
    assert render('Hello') == '<p>Hello</p>\n'


def test_rst_002():
    assert render('http://mymalicioussite.com/') == (
        '<p><a href="http://mymalicioussite.com/" rel="nofollow">'
        'http://mymalicioussite.com/</a></p>\n'
    )


def test_rst_raw():
    warnings = io.StringIO()
    assert render("""
.. raw:: html
    <script>I am evil</script>

""", stream=warnings) is None

    assert '"raw" directive disabled' in warnings.getvalue()


def test_rst_empty_file():
    warnings = io.StringIO()
    assert render("", stream=warnings) is None

    assert "No content rendered from RST source." in warnings.getvalue()


def test_rst_header_only():
    """A document consisting of only a top-level heading renders that
    heading, rather than being treated as empty."""
    warnings = io.StringIO()
    rendered = render("""
Header
======
""", stream=warnings)

    assert rendered is not None
    assert warnings.getvalue() == ""


def test_header_and_malformed_emits_docutils_warning_only():
    warnings = io.StringIO()
    assert render("""
Header
======

======
""", stream=warnings) is None

    assert len(warnings.getvalue().splitlines()) == 1
    assert "No content rendered from RST source." not in warnings.getvalue()


def test_own_readme():
    """Render the project's README.rst from root."""
    readme = Path(__file__).parent.parent / "README.rst"
    rendered = render(readme.read_text(encoding="utf-8"))
    assert rendered is not None


def test_image_with_scale_and_url_does_not_abort_render():
    """
    Issue #304: an rST image with :scale: and a remote URL must not abort
    the render. docutils tries to read the image to compute scaled size;
    with file_insertion_enabled=False that emits a WARNING/2 which our
    halt_level=2 turns into a fatal SystemMessage. The image should
    render without scale-derived dimensions instead.
    """
    warnings = io.StringIO()
    rendered = render(
        ".. image:: https://example.com/badge.svg\n"
        "    :scale: 50%\n",
        stream=warnings,
    )
    assert rendered is not None
    assert '<img' in rendered
    assert 'https://example.com/badge.svg' in rendered


def test_image_with_scale_and_explicit_dimensions_renders():
    """
    Regression guard for the scale-with-full-dims path, which bypasses
    read_size_with_PIL entirely (image_size short-circuits when both
    width and height are present). Locks in "renders without crashing";
    does not assert how :scale: is applied to the dimensions.
    """
    warnings = io.StringIO()
    rendered = render(
        ".. image:: https://example.com/badge.png\n"
        "    :width: 200px\n"
        "    :height: 100px\n"
        "    :scale: 50%\n",
        stream=warnings,
    )
    assert rendered is not None
    assert '<img' in rendered
    assert 'https://example.com/badge.png' in rendered


def test_rst_shared_stream_attributes_each_call_independently():
    """A stream already holding an earlier package's log must not suppress
    the current empty render's own attribution, and earlier messages stay."""
    log = io.StringIO()
    log.write("[previous-package] historical diagnostic already in log\n")

    warning_source = "Alpha unique heading\n==================\n"
    assert render(warning_source, stream=log) is None
    after_warning = log.getvalue()
    assert "(WARNING/2) Title underline too short." in after_warning
    assert "Alpha unique heading" in after_warning
    # The warning call already has Docutils diagnostics: no fallback for it.
    assert after_warning.count("No content rendered from RST source.") == 0

    # Second package: no body and no Docutils warning in this call.
    assert render("", stream=log) is None
    full_log = log.getvalue()

    assert full_log.startswith(
        "[previous-package] historical diagnostic already in log\n"
    )
    assert full_log.count("No content rendered from RST source.") == 1
    # This call's fallback is appended after the predecessor warning segment.
    assert full_log.index("(WARNING/2)") < full_log.index(
        "No content rendered from RST source."
    )
    assert "[previous-package] historical diagnostic" in full_log


def test_rst_write_only_stream_without_tell_keeps_diagnostics():
    sink = _WriteOnlyStream()
    assert not hasattr(sink, "tell")

    assert render("Alpha unique heading\n==================\n", stream=sink) is None
    assert any("(WARNING/2)" in chunk for chunk in sink.chunks)
    assert any("Alpha unique heading" in chunk for chunk in sink.chunks)
    assert not any("No content rendered from RST source." in chunk
                   for chunk in sink.chunks)

    empty_sink = _WriteOnlyStream()
    assert render("", stream=empty_sink) is None
    assert empty_sink.text() == "No content rendered from RST source."


def test_rst_interleaved_calls_preserve_external_write_order():
    log = _OrderSpyStream()

    log.write("EXT-BEFORE-ALPHA\n")
    assert render("Alpha unique heading\n==================\n", stream=log) is None
    log.write("EXT-BETWEEN-PACKAGES\n")
    assert render("", stream=log) is None
    log.write("EXT-AFTER-BETA\n")

    ordered = log.text()
    assert ordered.index("EXT-BEFORE-ALPHA") < ordered.index("(WARNING/2)")
    assert ordered.index("(WARNING/2)") < ordered.index("EXT-BETWEEN-PACKAGES")
    assert ordered.index("EXT-BETWEEN-PACKAGES") < ordered.index(
        "No content rendered from RST source."
    )
    assert ordered.index("No content rendered from RST source.") < ordered.index(
        "EXT-AFTER-BETA"
    )

    # A successful render is the third distinguishable outcome and writes
    # nothing to the diagnostic stream.
    before_gamma = len(log.chunks)
    rendered = render(
        "Gamma good heading\n==================\n\nBody paragraph.\n",
        stream=log,
    )
    assert rendered is not None
    assert "<h1" in rendered and "Gamma good heading" in rendered
    assert len(log.chunks) == before_gamma


def test_rst_three_outcomes_are_distinguishable():
    warning_log = _WriteOnlyStream()
    assert render("Broken heading\n==========\n", stream=warning_log) is None
    assert any("(WARNING/2)" in chunk for chunk in warning_log.chunks)

    empty_log = _WriteOnlyStream()
    assert render("   \n", stream=empty_log) is None
    assert empty_log.text() == "No content rendered from RST source."

    ok_log = _WriteOnlyStream()
    rendered = render("Fine heading\n============\n\nText.\n", stream=ok_log)
    assert rendered is not None
    assert ok_log.chunks == []
