import pathlib
import subprocess
import sys
import tempfile
from unittest import mock

import pytest

from readme_renderer.__main__ import main

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


@pytest.fixture(params=["test_CommonMark_001.md", "test_rst_003.rst",
                        "test_GFM_001.md", "test_txt_001.txt"])
def input_file(request):
    path = pathlib.Path("tests/fixtures", request.param)
    # Skip markdown tests if the comrak optional dependency is not installed.
    if path.suffix == ".md":
        pytest.importorskip("comrak")
    return path


@pytest.mark.parametrize("output_file", [False, True])
def test_cli_input_file(input_file, output_file):
    with mock.patch("builtins.print") as print_:
        if output_file:
            with tempfile.TemporaryDirectory() as tmpdir:
                output = pathlib.Path(tmpdir) / "output.html"
                main(["-o", str(output), str(input_file)])
                with output.open() as fp:
                    result = fp.read()
        else:
            main([str(input_file)])

    print_.assert_called_once()
    (result,), kwargs = print_.call_args

    with input_file.with_suffix(".html").open() as fp:
        expected = fp.read()
    assert result.strip() == expected.strip()

    if output_file:
        assert kwargs["file"].name == str(output)


def test_cli_invalid_format():
    with mock.patch("pathlib.Path.open"), \
            pytest.raises(ValueError, match="invalid README format: invalid"):
        main(["no-file.invalid"])


def test_cli_explicit_format(input_file, tmp_path):
    fmt = input_file.suffix.lstrip(".")

    temp_input = tmp_path / "invalid.invalid"
    temp_input.write_text(input_file.read_text())

    with mock.patch("builtins.print") as print_:
        main(["-f", fmt, str(temp_input)])
        (result,), _ = print_.call_args

    with input_file.with_suffix(".html").open() as fp:
        assert result.strip() == fp.read().strip()


@pytest.mark.parametrize("package, contains", [
    ("readme_renderer", "Readme Renderer is a library that will safely render"),
    ("docutils", "Docutils is a modular system for processing documentation"),
])
def test_cli_package(package, contains):
    with mock.patch("builtins.print") as print_:
        main(["-p", package])
        print_.assert_called_once()
        (result,), _ = print_.call_args
    assert contains in result


def test_cli_rst_warning_reports_its_own_diagnostic(capsys, tmp_path):
    readme = tmp_path / "alpha.rst"
    readme.write_text("Alpha unique heading\n==================\n")

    with pytest.raises(SystemExit) as exc_info:
        main([str(readme)])

    assert exc_info.value.code == 1
    captured = capsys.readouterr()
    assert "(WARNING/2) Title underline too short." in captured.err
    assert "Alpha unique heading" in captured.err
    assert "Traceback" not in captured.err
    assert captured.out == ""


def test_cli_rst_empty_reports_missing_diagnostic(capsys, tmp_path):
    readme = tmp_path / "beta.rst"
    readme.write_text("")

    with pytest.raises(SystemExit) as exc_info:
        main([str(readme)])

    assert exc_info.value.code == 1
    captured = capsys.readouterr()
    assert "No content rendered from RST source." in captured.err
    assert "Traceback" not in captured.err
    assert captured.out == ""


def test_cli_rst_success_renders_html_without_diagnostics(capsys, tmp_path):
    readme = tmp_path / "gamma.rst"
    readme.write_text("Gamma good heading\n==================\n\nBody.\n")

    main([str(readme)])

    captured = capsys.readouterr()
    assert "<h1" in captured.out
    assert "Gamma good heading" in captured.out
    assert captured.err == ""


def test_cli_rst_failure_path_works_with_piped_stderr(tmp_path):
    """CI captures stderr through a pipe, which is not seekable. The CLI must
    report the package's own diagnostic and exit non-zero without a traceback
    instead of failing while probing stream position."""
    warning_readme = tmp_path / "alpha.rst"
    warning_readme.write_text("Alpha unique heading\n==================\n")
    empty_readme = tmp_path / "beta.rst"
    empty_readme.write_text("")
    good_readme = tmp_path / "gamma.rst"
    good_readme.write_text("Gamma good heading\n==================\n\nBody.\n")

    warning = subprocess.run(
        [sys.executable, "-m", "readme_renderer", str(warning_readme)],
        cwd=REPO_ROOT, capture_output=True, text=True,
    )
    assert warning.returncode == 1
    assert "(WARNING/2)" in warning.stderr
    assert "Traceback" not in warning.stderr
    assert warning.stdout == ""

    empty = subprocess.run(
        [sys.executable, "-m", "readme_renderer", str(empty_readme)],
        cwd=REPO_ROOT, capture_output=True, text=True,
    )
    assert empty.returncode == 1
    assert "No content rendered from RST source." in empty.stderr
    assert "Traceback" not in empty.stderr

    good = subprocess.run(
        [sys.executable, "-m", "readme_renderer", str(good_readme)],
        cwd=REPO_ROOT, capture_output=True, text=True,
    )
    assert good.returncode == 0
    assert "<h1" in good.stdout
    assert good.stderr == ""
