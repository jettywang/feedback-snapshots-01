import pathlib
import tempfile
from importlib.metadata import PackageNotFoundError
from unittest import mock

import pytest

from readme_renderer.__main__ import main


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


def _make_dist_info(root, name, version, content_type, description):
    dist_info = root / f"{name.replace('-', '_')}-{version}.dist-info"
    dist_info.mkdir(parents=True)
    metadata = (
        "Metadata-Version: 2.1\n"
        f"Name: {name}\n"
        f"Version: {version}\n"
    )
    if content_type is not None:
        metadata += f"Description-Content-Type: {content_type}\n"
    (dist_info / "METADATA").write_text(metadata + f"\n{description}\n")
    return dist_info


@pytest.fixture
def duplicate_distributions(tmp_path):
    # Skip markdown rendering if the comrak optional dependency is missing.
    pytest.importorskip("comrak")
    first = tmp_path / "first"
    second = tmp_path / "second"
    _make_dist_info(first, "demo-pkg", "1.0",
                    "text/markdown; charset=UTF-8", "# Markdown Heading")
    _make_dist_info(second, "demo-pkg", "2.0", "text/x-rst",
                    "RST Heading\n===========")
    return first, second


def test_cli_package_ambiguous_distributions(duplicate_distributions,
                                             monkeypatch, capsys):
    first, second = duplicate_distributions
    monkeypatch.syspath_prepend(str(second))
    monkeypatch.syspath_prepend(str(first))

    main(["-p", "demo-pkg"])
    captured = capsys.readouterr()

    assert "warning: found 2 distributions named 'demo-pkg'" in captured.err
    assert "pass 'demo-pkg==<version>'" in captured.err
    assert "selected distribution: demo-pkg 1.0" in captured.err
    assert str(first) in captured.err
    assert ("declared Description-Content-Type: text/markdown; charset=UTF-8"
            in captured.err)
    assert "render format: md (from declared metadata)" in captured.err
    assert "<h1" in captured.out
    assert "Markdown Heading" in captured.out


def test_cli_package_search_order(duplicate_distributions,
                                  monkeypatch, capsys):
    first, second = duplicate_distributions
    monkeypatch.syspath_prepend(str(first))
    monkeypatch.syspath_prepend(str(second))

    main(["-p", "demo-pkg"])
    captured = capsys.readouterr()

    assert "selected distribution: demo-pkg 2.0" in captured.err
    assert str(second) in captured.err
    assert "declared Description-Content-Type: text/x-rst" in captured.err
    assert "render format: rst (from declared metadata)" in captured.err
    assert "RST Heading" in captured.out
    assert "Markdown Heading" not in captured.out


def test_cli_package_select_version(duplicate_distributions,
                                    monkeypatch, capsys):
    first, second = duplicate_distributions
    monkeypatch.syspath_prepend(str(first))
    monkeypatch.syspath_prepend(str(second))

    main(["-p", "demo-pkg==1.0"])
    captured = capsys.readouterr()

    assert "warning" not in captured.err
    assert "selected distribution: demo-pkg 1.0" in captured.err
    assert "Markdown Heading" in captured.out


def test_cli_package_format_override(duplicate_distributions,
                                     monkeypatch, capsys):
    first, second = duplicate_distributions
    monkeypatch.syspath_prepend(str(second))

    main(["-p", "-f", "txt", "demo-pkg==2.0"])
    captured = capsys.readouterr()

    assert "selected distribution: demo-pkg 2.0" in captured.err
    assert "declared Description-Content-Type: text/x-rst" in captured.err
    assert ("render format: txt (--format override; preview only, does not "
            "validate the declared Description-Content-Type)" in captured.err)
    # Rendered as plain text, not as the declared reStructuredText.
    assert "RST Heading<br>===========" in captured.out


def test_cli_package_unknown_version(duplicate_distributions,
                                     monkeypatch, capsys):
    first, second = duplicate_distributions
    monkeypatch.syspath_prepend(str(first))

    with pytest.raises(PackageNotFoundError):
        main(["-p", "demo-pkg==9.9"])
