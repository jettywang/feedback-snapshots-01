"""
Unit testing for the offline wheelhouse source policy.
"""

from __future__ import annotations

import csv
import io
import pathlib

import pytest
from pip._internal.models.candidate import InstallationCandidate
from pip._internal.models.link import Link
from pip._internal.utils.urls import path_to_url

from piptools.exceptions import UnapprovedSourceError
from piptools.repositories.source_policy import (
    DISPOSITION_EXCLUDED,
    DISPOSITION_SUMMARIZED,
    DISPOSITION_USED,
    STAGE_EVIDENCE,
    STAGE_HASH,
    STAGE_RESOLUTION,
    AuditRecord,
    SourcePolicy,
)


@pytest.fixture
def wheelhouse(tmp_path: pathlib.Path) -> pathlib.Path:
    approved = tmp_path / "wheelhouse"
    approved.mkdir()
    wheel = approved / "small_fake_a-0.1-py2.py3-none-any.whl"
    wheel.write_bytes(b"approved artifact")
    return approved


@pytest.fixture
def other_dir(tmp_path: pathlib.Path) -> pathlib.Path:
    rejected = tmp_path / "other"
    rejected.mkdir()
    wheel = rejected / "small_fake_a-0.2-py2.py3-none-any.whl"
    wheel.write_bytes(b"rejected artifact")
    return rejected


def _file_link(path: pathlib.Path) -> Link:
    return Link(path_to_url(str(path)))


def test_disabled_policy_allows_everything(wheelhouse, other_dir):
    policy = SourcePolicy()
    assert policy.enabled is False
    assert policy.classify(_file_link(wheelhouse / "x.whl")) == (
        True,
        "source policy disabled",
    )
    remote = Link("https://example.com/x.whl")
    assert policy.classify(remote)[0] is True


def test_allowed_paths_are_normalized_and_absolute(tmp_path, wheelhouse):
    nested = tmp_path / "nested"
    nested.mkdir()
    unnormalized = tmp_path / "nested" / ".." / "nested"
    policy = SourcePolicy([unnormalized])
    assert all(path.is_absolute() for path in policy.allowed_paths)
    assert nested.resolve() in policy.allowed_paths
    assert wheelhouse.resolve() not in policy.allowed_paths


def test_classifies_artifact_inside_allowed_source(wheelhouse):
    policy = SourcePolicy([wheelhouse])
    link = _file_link(wheelhouse / "small_fake_a-0.1-py2.py3-none-any.whl")
    allowed, detail = policy.classify(link)
    assert allowed is True
    assert detail == str(wheelhouse.resolve())


def test_classifies_artifact_outside_allowed_source(wheelhouse, other_dir):
    policy = SourcePolicy([wheelhouse])
    link = _file_link(other_dir / "small_fake_a-0.2-py2.py3-none-any.whl")
    allowed, detail = policy.classify(link)
    assert allowed is False
    assert "no allowed source" in detail


def test_rejects_remote_artifacts(wheelhouse):
    policy = SourcePolicy([wheelhouse])
    link = Link("https://files.example.com/pkg-1.0-py3-none-any.whl")
    allowed, detail = policy.classify(link)
    assert allowed is False
    assert "not a local file artifact" in detail


def test_filter_candidates_records_used_and_excluded(wheelhouse, other_dir):
    policy = SourcePolicy([wheelhouse])
    good = InstallationCandidate(
        "small-fake-a",
        "0.1",
        _file_link(wheelhouse / "small_fake_a-0.1-py2.py3-none-any.whl"),
    )
    bad = InstallationCandidate(
        "small-fake-a",
        "0.2",
        _file_link(other_dir / "small_fake_a-0.2-py2.py3-none-any.whl"),
    )

    admitted = policy.filter_candidates([bad, good])

    assert admitted == [good]
    records = policy.audit_records()
    assert {(record.version, record.disposition) for record in records} == {
        ("0.1", DISPOSITION_USED),
        ("0.2", DISPOSITION_EXCLUDED),
    }
    excluded = next(record for record in records if record.disposition == "excluded")
    assert excluded.stage == STAGE_RESOLUTION
    assert excluded.source == str(other_dir.resolve())


def test_filter_without_policy_is_pass_through(wheelhouse):
    policy = SourcePolicy()
    candidate = InstallationCandidate(
        "small-fake-a",
        "0.1",
        _file_link(wheelhouse / "small_fake_a-0.1-py2.py3-none-any.whl"),
    )
    assert policy.filter_candidates([candidate]) == [candidate]
    assert policy.audit_records() == []


def test_check_link_records_hash_and_evidence_stages(wheelhouse):
    policy = SourcePolicy([wheelhouse])
    link = _file_link(wheelhouse / "small_fake_a-0.1-py2.py3-none-any.whl")
    # Seed identity as the resolution stage would.
    policy.filter_candidates(
        [InstallationCandidate("small-fake-a", "0.1", link)]
    )

    assert policy.check_link(link, STAGE_HASH) is True
    assert policy.check_link(link, STAGE_EVIDENCE) is True

    stages = {record.stage: record for record in policy.audit_records()}
    assert set(stages) == {STAGE_RESOLUTION, STAGE_HASH, STAGE_EVIDENCE}
    assert stages[STAGE_HASH].disposition == DISPOSITION_SUMMARIZED
    assert stages[STAGE_EVIDENCE].disposition == DISPOSITION_SUMMARIZED
    # Identity is backfilled from the resolution stage.
    assert all(record.package == "small-fake-a" for record in stages.values())
    assert all(record.version == "0.1" for record in stages.values())


def test_check_link_raises_and_records_excluded_stage(wheelhouse, other_dir):
    policy = SourcePolicy([wheelhouse])
    link = _file_link(other_dir / "small_fake_a-0.2-py2.py3-none-any.whl")

    with pytest.raises(UnapprovedSourceError, match="hash stage"):
        policy.check_link(link, STAGE_HASH)

    record = policy.audit_records()[0]
    assert record.disposition == DISPOSITION_EXCLUDED
    assert record.stage == STAGE_HASH


def test_install_on_finder_filters_native_resolver(wheelhouse, other_dir):
    policy = SourcePolicy([wheelhouse])
    good = InstallationCandidate(
        "small-fake-a",
        "0.1",
        _file_link(wheelhouse / "small_fake_a-0.1-py2.py3-none-any.whl"),
    )
    bad = InstallationCandidate(
        "small-fake-a",
        "0.2",
        _file_link(other_dir / "small_fake_a-0.2-py2.py3-none-any.whl"),
    )

    class FakeFinder:
        def __init__(self):
            self._all_candidates: dict[str, list] = {}
            self._best_candidates: dict[str, object] = {}

        def find_all_candidates(self, project_name):
            return [bad, good]

    finder = FakeFinder()
    policy.install_on_finder(finder)

    assert finder.find_all_candidates("small-fake-a") == [good]
    dispositions = {
        record.version: record.disposition for record in policy.audit_records()
    }
    assert dispositions == {"0.1": DISPOSITION_USED, "0.2": DISPOSITION_EXCLUDED}


def test_write_audit_csv(tmp_path, wheelhouse, other_dir):
    policy = SourcePolicy([wheelhouse])
    good = InstallationCandidate(
        "small-fake-a",
        "0.1",
        _file_link(wheelhouse / "small_fake_a-0.1-py2.py3-none-any.whl"),
    )
    bad = InstallationCandidate(
        "small-fake-a",
        "0.2",
        _file_link(other_dir / "small_fake_a-0.2-py2.py3-none-any.whl"),
    )
    policy.filter_candidates([good, bad])

    buffer = io.StringIO()
    policy.write_audit_csv(buffer)
    rows = list(csv.DictReader(io.StringIO(buffer.getvalue())))

    assert list(rows[0].keys()) == [
        "package",
        "version",
        "stage",
        "disposition",
        "source",
        "link",
        "detail",
    ]
    assert {row["version"] for row in rows} == {"0.1", "0.2"}
    assert all(isinstance(row, dict) for row in rows)


def test_audit_records_are_sorted(wheelhouse):
    policy = SourcePolicy([wheelhouse])
    links = [
        InstallationCandidate(
            "pkg-z",
            "1.0",
            _file_link(wheelhouse / "z-1.0-py3-none-any.whl"),
        ),
        InstallationCandidate(
            "pkg-a",
            "2.0",
            _file_link(wheelhouse / "a-2.0-py3-none-any.whl"),
        ),
    ]
    for link in links:
        pathlib.Path(link.link.file_path).write_bytes(b"x")
    policy.filter_candidates(links)

    records: list[AuditRecord] = policy.audit_records()
    assert [record.package for record in records] == sorted(
        record.package for record in records
    )
