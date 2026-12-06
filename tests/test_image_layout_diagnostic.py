import io
import subprocess
import sys
from pathlib import Path

from readme_renderer.rst import ReadMeHTMLTranslator, render

REPO_ROOT = Path(__file__).resolve().parent.parent
DIAG_SCRIPT = REPO_ROOT / "diagnostics" / "image_layout_trace.py"


def test_scale_only_image_emits_no_dimensions_without_reading_files():
    """The no-active-image-read override neutralizes :scale: sizing."""
    warnings = io.StringIO()
    rendered = render(
        ".. image:: diagnostics/assets/chart-400x200.png\n"
        "    :scale: 50%\n",
        stream=warnings,
    )
    assert rendered == (
        '<img alt="diagnostics/assets/chart-400x200.png" '
        'src="diagnostics/assets/chart-400x200.png">\n'
    )
    assert warnings.getvalue() == ""


def test_explicit_unitless_dimensions_survive_as_attributes():
    rendered = render(
        ".. image:: chart-400x200.png\n"
        "    :width: 200\n"
        "    :height: 100\n"
    )
    assert rendered == (
        '<img alt="chart-400x200.png" height="100" '
        'src="chart-400x200.png" width="200">\n'
    )


def test_unitful_dimensions_and_scale_end_up_as_raw_attributes_only():
    """docutils' scaled style is stripped by nh3; raw node strings remain."""
    rendered = render(
        ".. image:: chart.png\n"
        "    :width: 200px\n"
        "    :height: 100px\n"
        "    :scale: 50%\n"
    )
    assert rendered == (
        '<img alt="chart.png" height="100px" '
        'src="chart.png" width="200px">\n'
    )
    assert "style" not in rendered


def test_read_size_with_pil_override_is_a_noop():
    # The production constraint: the translator hook that would probe the
    # image (PIL / file insertion) is intentionally disabled.
    assert ReadMeHTMLTranslator.read_size_with_PIL(None, None) is None


def test_diagnostic_script_contract_checks_pass():
    proc = subprocess.run(
        [sys.executable, str(DIAG_SCRIPT), "--check", "--no-browser"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "All contract checks passed." in proc.stdout
