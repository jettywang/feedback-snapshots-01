import pathlib
from unittest import mock

import pytest

from readme_renderer.__main__ import main
from readme_renderer.output import output_version


@pytest.fixture(params=["test_CommonMark_001.md", "test_rst_003.rst",
                        "test_GFM_001.md", "test_txt_001.txt"])
def input_file(request):
    path = pathlib.Path("tests/fixtures", request.param)
    # Skip markdown tests if the comrak optional dependency is not installed.
    if path.suffix == ".md":
        pytest.importorskip("comrak")
    return path


def _expected(input_file):
    with input_file.with_suffix(".html").open() as fp:
        return fp.read()


def test_cli_input_file_stdout(input_file):
    with mock.patch("builtins.print") as print_:
        main([str(input_file)])

    print_.assert_called_once()
    (result,), _ = print_.call_args
    assert result.strip() == _expected(input_file).strip()


@pytest.mark.parametrize("existing", [False, True])
def test_cli_input_file_output(input_file, tmp_path, existing):
    output = tmp_path / "output.html"
    if existing:
        output.write_text("previous approved preview\n")
    else:
        assert not output.exists()

    main(["-o", str(output), str(input_file)])

    assert output.read_text().strip() == _expected(input_file).strip()
    assert not list(tmp_path.glob(".*.tmp"))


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

    assert result.strip() == _expected(input_file).strip()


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


def test_cli_clean_failure_keeps_previous_preview(tmp_path):
    output = tmp_path / "output.html"
    output.write_text("previous approved preview\n")

    with mock.patch("readme_renderer.txt.clean", return_value=None), \
            pytest.raises(SystemExit) as exit_:
        main(["-o", str(output), "tests/fixtures/test_txt_001.txt"])

    assert exit_.value.code == 1
    assert output.read_text() == "previous approved preview\n"
    assert not list(tmp_path.glob(".*.tmp"))


def test_cli_midwrite_failure_keeps_previous_preview(tmp_path):
    output = tmp_path / "output.html"
    output.write_text("previous approved preview\n")

    def partial_write(fp, data):
        fp.write(data[: len(data) // 2])
        fp.flush()
        raise OSError("simulated disk failure")

    with mock.patch("readme_renderer.output._write_bytes",
                    side_effect=partial_write), \
            pytest.raises(SystemExit) as exit_:
        main(["-o", str(output), "tests/fixtures/test_txt_001.txt"])

    assert exit_.value.code == 1
    assert output.read_text() == "previous approved preview\n"
    assert not list(tmp_path.glob(".*.tmp"))


def test_cli_midwrite_failure_leaves_no_new_artifact(tmp_path):
    output = tmp_path / "output.html"

    def partial_write(fp, data):
        fp.write(data[: len(data) // 2])
        fp.flush()
        raise OSError("simulated disk failure")

    with mock.patch("readme_renderer.output._write_bytes",
                    side_effect=partial_write), \
            pytest.raises(SystemExit) as exit_:
        main(["-o", str(output), "tests/fixtures/test_txt_001.txt"])

    assert exit_.value.code == 1
    assert not output.exists()
    assert not list(tmp_path.glob(".*.tmp"))


@pytest.mark.parametrize("existing", [False, True])
def test_cli_late_candidate_requires_review(tmp_path, existing):
    output = tmp_path / "output.html"
    if existing:
        output.write_text("previous approved preview\n")

    def newer_candidate_published(raw, stream=None, **kwargs):
        output.write_text("newer approved preview\n")
        return "late candidate\n"

    with mock.patch("readme_renderer.txt.render",
                    side_effect=newer_candidate_published), \
            mock.patch("readme_renderer.__main__.render_txt",
                       side_effect=newer_candidate_published), \
            mock.patch("sys.stderr") as stderr_, \
            pytest.raises(SystemExit) as exit_:
        main(["-o", str(output), "tests/fixtures/test_txt_001.txt"])

    assert exit_.value.code == 1
    assert output.read_text() == "newer approved preview\n"
    message = " ".join(str(call) for call in stderr_.write.call_args_list)
    assert "reviewed again" in message
    assert not list(tmp_path.glob(".*.tmp"))


def test_cli_expected_version_allows_a_prepared_candidate(tmp_path):
    output = tmp_path / "output.html"
    output.write_text("previous approved preview\n")
    expected = output_version(output)

    main(["-o", str(output), "--expected-version", str(expected),
          "tests/fixtures/test_txt_001.txt"])

    assert output.read_text().strip() == _expected(
        pathlib.Path("tests/fixtures/test_txt_001.txt")
    ).strip()


def test_cli_stale_expected_version_requires_review(tmp_path):
    output = tmp_path / "output.html"
    output.write_text("previous approved preview\n")
    missing = "sha256:" + "0" * 64

    with mock.patch("sys.stderr") as stderr_, \
            pytest.raises(SystemExit) as exit_:
        main(["-o", str(output), "--expected-version", missing,
              "tests/fixtures/test_txt_001.txt"])

    assert exit_.value.code == 1
    assert output.read_text() == "previous approved preview\n"
    message = " ".join(str(call) for call in stderr_.write.call_args_list)
    assert "reviewed again" in message
    assert not list(tmp_path.glob(".*.tmp"))


def test_cli_expected_version_requires_file_output(tmp_path):
    with pytest.raises(SystemExit) as exit_:
        main(["--expected-version", "absent",
              "tests/fixtures/test_txt_001.txt"])

    assert exit_.value.code == 2


def test_cli_invalid_expected_version_is_rejected(tmp_path):
    output = tmp_path / "output.html"
    output.write_text("previous approved preview\n")

    with pytest.raises(SystemExit) as exit_:
        main(["-o", str(output), "--expected-version", "not-a-version",
              "tests/fixtures/test_txt_001.txt"])

    assert exit_.value.code == 1
    assert output.read_text() == "previous approved preview\n"


def test_cli_output_path_directory_is_clean_error(tmp_path):
    output = tmp_path / "a-directory"
    output.mkdir()

    with pytest.raises(SystemExit) as exit_:
        main(["-o", str(output), "tests/fixtures/test_txt_001.txt"])

    assert exit_.value.code == 1
