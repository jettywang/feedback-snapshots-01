import io
import tracemalloc
from pathlib import Path

import pytest

from readme_renderer.__main__ import main
from readme_renderer.diagnostics import MAX_LINE, CompactDiagnostics
from readme_renderer.rst import render

FIXTURE = (
    Path(__file__).parent / "fixtures" / "test_rst_warning_text_title.rst"
)
TITLE = "No content rendered from RST source."


def _write_chunked(stream, text, size=64):
    for offset in range(0, len(text), size):
        stream.write(text[offset:offset + size])
    stream.flush()


class LateFailureLog:
    """Shared log that accepts a few records, then fails late."""

    def __init__(self, fail_after):
        self.records = []
        self._fail_after = fail_after

    def write(self, text):
        if len(self.records) >= self._fail_after:
            raise OSError("shared log unavailable")
        self.records.append(text)
        return len(text)

    def flush(self):
        pass


def test_compact_record_has_format_stage_and_location():
    log = io.StringIO()
    stream = CompactDiagnostics(log, fmt="rst", stage="render")
    _write_chunked(stream, '<string>:4: (WARNING/2) "raw" directive disabled.\n')
    assert log.getvalue() == "rst render <string>:4 WARNING/2\n"


def test_long_warning_body_stays_bounded():
    body = "x" * 200_000
    message = f"<string>:7: (WARNING/2) {body}\n"

    compact_log = io.StringIO()
    compact = CompactDiagnostics(compact_log, fmt="rst", stage="render")
    tracemalloc.start()
    _write_chunked(compact, message)
    compact_peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()

    full_log = io.StringIO()
    tracemalloc.start()
    _write_chunked(full_log, message)
    full_peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()

    # The compact stream keeps bounded state for the location in progress,
    # while the full-text stream grows with the warning body.
    assert compact_peak < len(body) // 10
    assert full_peak >= len(body)
    assert compact_peak < full_peak
    # What actually reaches the shared log is the compact record; the
    # full-text path holds the whole body.
    assert compact_log.getvalue() == "rst render <string>:7 WARNING/2\n"
    assert full_log.getvalue() == message


def test_late_failure_from_shared_log_stays_bounded():
    body = "y" * 100_000
    messages = "".join(
        f"<string>:{line}: (WARNING/2) {body}\n" for line in range(1, 5)
    )
    log = LateFailureLog(fail_after=2)
    stream = CompactDiagnostics(log, fmt="rst", stage="render")

    tracemalloc.start()
    with pytest.raises(OSError, match="shared log unavailable"):
        _write_chunked(stream, messages)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()

    # The records that reached the shared log before it failed are compact.
    assert log.records == [
        "rst render <string>:1 WARNING/2\n",
        "rst render <string>:2 WARNING/2\n",
    ]
    # The failure surfaces instead of being buffered for retry.
    assert peak < len(messages) // 10
    assert len(stream.pending) <= MAX_LINE


def test_tee_keeps_full_text_for_internal_debugging():
    log = io.StringIO()
    debug = io.StringIO()
    stream = CompactDiagnostics(log, fmt="rst", stage="render", tee=debug)
    message = "<string>:2: (WARNING/2) " + "z" * 1000 + "\ncontinued body\n"
    _write_chunked(stream, message)
    assert log.getvalue() == "rst render <string>:2 WARNING/2\n"
    assert debug.getvalue() == message


def test_render_reports_location_through_compact_diagnostics():
    log = io.StringIO()
    stream = CompactDiagnostics(log, fmt="rst", stage="render")
    source = "Title\n=====\n\n.. raw:: html\n    <script>x</script>\n"
    assert render(source, stream=stream) is None
    assert log.getvalue() == "rst render <string>:4 WARNING/2\n"


def test_fallback_message_survives_compaction():
    log = io.StringIO()
    stream = CompactDiagnostics(log, fmt="rst", stage="render")
    assert render("", stream=stream) is None
    stream.flush()
    assert log.getvalue() == f"rst render - {TITLE}\n"


def test_warning_text_title_renders_cleanly():
    source = FIXTURE.read_text(encoding="utf-8")
    assert TITLE in source
    log = io.StringIO()
    stream = CompactDiagnostics(log, fmt="rst", stage="render")
    html = render(source, stream=stream)
    assert html is not None
    assert TITLE in html
    assert log.getvalue() == ""


def test_cli_warning_text_title(capsys):
    main([str(FIXTURE)])
    captured = capsys.readouterr()
    assert TITLE in captured.out
    assert captured.err == ""


def test_cli_malformed_with_title_exit_status_and_location(capsys, tmp_path):
    source = (
        f"{TITLE}\n{'=' * len(TITLE)}\n\n"
        ".. raw:: html\n    <script>x</script>\n"
    )
    readme = tmp_path / "README.rst"
    readme.write_text(source, encoding="utf-8")

    with pytest.raises(SystemExit) as excinfo:
        main([str(readme)])
    assert excinfo.value.code == 1

    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "rst render <string>:4 WARNING/2\n"


def test_cli_full_diagnostics_opt_in(capsys, tmp_path):
    source = (
        f"{TITLE}\n{'=' * len(TITLE)}\n\n"
        ".. raw:: html\n    <script>x</script>\n"
    )
    readme = tmp_path / "README.rst"
    readme.write_text(source, encoding="utf-8")

    with pytest.raises(SystemExit) as excinfo:
        main(["--full-diagnostics", str(readme)])
    assert excinfo.value.code == 1

    captured = capsys.readouterr()
    assert '<string>:4: (WARNING/2) "raw" directive disabled.' in captured.err
