import pathlib
from unittest import mock

import pytest

from readme_renderer.output import (
    OutputConflictError,
    PreparedOutput,
    commit_output,
    normalize_version,
    output_version,
    snapshot_output,
)


@pytest.mark.parametrize("existing", [False, True])
def test_commit_replaces_complete_artifact(tmp_path, existing):
    output = tmp_path / "preview.html"
    if existing:
        output.write_text("old\n")
    prepared = snapshot_output(output)
    commit_output(prepared, "<h1>new</h1>")

    assert output.read_text() == "<h1>new</h1>\n"
    assert not list(tmp_path.glob(".*.tmp"))


def test_commit_preserves_previous_on_version_conflict(tmp_path):
    output = tmp_path / "preview.html"
    output.write_text("old\n")
    prepared = snapshot_output(output)
    output.write_text("newer\n")
    newer_version = output_version(output)

    with pytest.raises(OutputConflictError) as conflict:
        commit_output(prepared, "<h1>late</h1>")

    assert output.read_text() == "newer\n"
    assert conflict.value.expected == prepared.version
    assert conflict.value.actual == newer_version


def test_commit_preserves_previous_on_write_failure(tmp_path):
    output = tmp_path / "preview.html"
    output.write_text("old\n")
    prepared = snapshot_output(output)

    def partial_write(fp, data):
        fp.write(data[:1])
        raise OSError("disk failed")

    with mock.patch("readme_renderer.output._write_bytes",
                    side_effect=partial_write), \
            pytest.raises(Exception, match="disk failed"):
        commit_output(prepared, "<h1>new</h1>")

    assert output.read_text() == "old\n"
    assert not list(tmp_path.glob(".*.tmp"))


def test_commit_new_file_version_conflict_keeps_new_artifact(tmp_path):
    output = tmp_path / "preview.html"
    prepared = snapshot_output(output)
    output.write_text("first published\n")

    with pytest.raises(OutputConflictError):
        commit_output(prepared, "<h1>late</h1>")

    assert output.read_text() == "first published\n"
    assert not list(tmp_path.glob(".*.tmp"))


def test_interleaved_candidates_do_not_roll_back(tmp_path):
    output = tmp_path / "preview.html"
    output.write_text("approved v1\n")

    # Both candidates are prepared against the same approved version before
    # either result is published, then they complete in the opposite order.
    early = snapshot_output(output)
    late = snapshot_output(output)
    commit_output(late, "newer candidate")

    with pytest.raises(OutputConflictError) as conflict:
        commit_output(early, "older candidate")

    assert conflict.value.path == output
    assert conflict.value.expected == early.version
    assert output.read_text() == "newer candidate\n"
    assert not list(tmp_path.glob(".*.tmp"))


def test_interleaved_new_candidates_do_not_publish_twice(tmp_path):
    output = tmp_path / "preview.html"
    early = snapshot_output(output)
    late = snapshot_output(output)
    assert early.version is None and late.version is None

    commit_output(late, "newer candidate")
    with pytest.raises(OutputConflictError):
        commit_output(early, "older candidate")

    assert output.read_text() == "newer candidate\n"


@pytest.mark.parametrize("value, expected", [
    ("absent", None),
    ("none", None),
    ("sha256:" + "a" * 64, "sha256:" + "a" * 64),
    ("A" * 64, "sha256:" + "a" * 64),
])
def test_normalize_version(value, expected):
    assert normalize_version(value) == expected


def test_normalize_version_rejects_garbage():
    with pytest.raises(ValueError, match="expected a sha256"):
        normalize_version("not-a-version")


def test_prepared_output_can_be_supplied_explicitly(tmp_path):
    output = tmp_path / "preview.html"
    output.write_text("old\n")
    prepared = PreparedOutput(output, output_version(pathlib.Path(output)))
    version = commit_output(prepared, "new")
    assert output.read_text() == "new\n"
    assert version == output_version(output)


def test_commit_reports_clean_error_when_directory_is_locked(tmp_path):
    output = tmp_path / "preview.html"
    output.write_text("old\n")
    prepared = snapshot_output(output)

    def fail_lock(directory):
        raise OSError("directory unavailable")

    with mock.patch("readme_renderer.output._directory_lock", fail_lock), \
            pytest.raises(Exception, match="cannot publish"):
        commit_output(prepared, "new")

    assert output.read_text() == "old\n"
    assert not list(tmp_path.glob(".*.tmp"))
