"""CLI exit behaviour must match the structured library verdict for the same
local documents, verified through both ``main()`` and a real
``python -m readme_renderer`` subprocess."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

from readme_renderer import render_result
from readme_renderer.__main__ import main
from readme_renderer import markdown as markdown_module

ROOT = Path(__file__).resolve().parent.parent
FIXTURE_DIR = Path(__file__).parent / "fixtures" / "release-check"
DOCUMENTS = sorted(p for p in FIXTURE_DIR.iterdir() if p.is_file())


def _format_for(path: Path) -> str:
    return path.suffix.lstrip(".")


@pytest.mark.parametrize("document", DOCUMENTS, ids=lambda p: p.name)
def test_main_exit_code_matches_library_verdict(document, capsys):
    source = document.read_text(encoding="utf-8")
    result = render_result(source, format=_format_for(document))

    exit_code = main([str(document)])
    captured = capsys.readouterr()

    assert exit_code == (0 if result.ok else 1)
    if result.ok:
        assert exit_code == 0
        assert captured.out.strip() == (result.body or "").strip()
        assert "readme_renderer:" not in captured.err
    else:
        assert exit_code == 1
        assert captured.out == ""
        assert result.outcome in captured.err
        assert "readme_renderer:" in captured.err


@pytest.mark.parametrize("document", DOCUMENTS, ids=lambda p: p.name)
def test_cli_subprocess_exit_and_diagnostics_match_library(document):
    source = document.read_text(encoding="utf-8")
    result = render_result(source, format=_format_for(document))

    env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
    proc = subprocess.run(
        [sys.executable, "-m", "readme_renderer", str(document)],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
    )

    if result.ok:
        assert proc.returncode == 0, proc.stderr
        assert proc.stdout.strip()
        assert "readme_renderer:" not in proc.stderr
    else:
        assert proc.returncode == 1
        assert proc.stdout == ""
        assert result.outcome in proc.stderr


def test_cli_writes_accepted_body_to_output_file(tmp_path, capsys):
    output = tmp_path / "rendered.html"
    exit_code = main(["-o", str(output), str(FIXTURE_DIR / "tiny.rst")])

    assert exit_code == 0
    assert output.read_text(encoding="utf-8").strip() == "<p>Hi</p>"
    # Nothing is written to stdout when an output file is requested.
    assert capsys.readouterr().out == ""


def test_cli_parser_unavailable_double_matches_library(monkeypatch, capsys):
    monkeypatch.setattr(markdown_module, "variants", {})
    document = FIXTURE_DIR / "tiny.md"

    result = render_result(document.read_text(encoding="utf-8"), format="md")
    assert result.outcome == "parser_unavailable"
    assert result.ok is False

    # The call-time parser warning is routed through the warnings machinery
    # (and reaches stderr in a real process, as the subprocess test checks).
    with pytest.warns(UserWarning, match="Markdown renderers are not available"):
        exit_code = main(["-f", "md", str(document)])
    captured = capsys.readouterr()

    assert exit_code == 1
    assert "parser_unavailable" in captured.err
    assert captured.out == ""


@pytest.mark.parametrize(
    ("format_name", "document_name"),
    [
        ("rst", "ok.rst"),
        pytest.param(
            "md",
            "ok.md",
            marks=pytest.mark.skipif(
                not markdown_module.variants,
                reason="comrak md extra is not installed",
            ),
        ),
        ("txt", "ok.txt"),
    ],
)
def test_cli_cleaner_failure_double_matches_library(
    monkeypatch, capsys, format_name, document_name
):
    import nh3

    def reject_cleaner(*args, **kwargs):
        raise ValueError("simulated cleaner rejection")

    monkeypatch.setattr(nh3, "clean", reject_cleaner)
    document = FIXTURE_DIR / document_name

    result = render_result(document.read_text(encoding="utf-8"), format=format_name)
    assert result.outcome == "clean_failed"
    assert result.ok is False

    exit_code = main(["-f", format_name, str(document)])
    captured = capsys.readouterr()

    assert exit_code == 1
    assert "clean_failed" in captured.err
    assert captured.out == ""


def test_cli_subprocess_with_blocked_comrak_reports_parser_unavailable():
    """A fresh interpreter with the optional md extra blocked exercises the
    real import-time fallback and the real CLI exit path."""
    bootstrap = """
import sys

class _ComrakBlocker:
    def find_spec(self, fullname, path=None, target=None):
        if fullname == "comrak" or fullname.startswith("comrak."):
            raise ImportError("simulated missing optional dependency: " + fullname)
        return None

sys.meta_path.insert(0, _ComrakBlocker())

from readme_renderer.__main__ import main
raise SystemExit(main(["-f", "md", sys.argv[1]]))
"""
    document = FIXTURE_DIR / "tiny.md"
    env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
    proc = subprocess.run(
        [sys.executable, "-c", bootstrap, str(document)],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
    )

    assert proc.returncode == 1
    assert "parser_unavailable" in proc.stderr
    assert "Markdown renderers are not available" in proc.stderr
    assert proc.stdout == ""
