"""Tests for version-resolution provenance credentials.

The same version string can come from a live git worktree, archive metadata,
or a configured fallback.  The provenance credential records which branch of
the resolution pipeline actually provided the version, links it to the inputs
and the resulting version metadata, and lists sources that were tried but
missed -- without ever crediting a missed source as the used one.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from vcs_versioning import get_version_and_provenance
from vcs_versioning._config import Configuration
from vcs_versioning._get_version_impl import get_version
from vcs_versioning._provenance import ProvenanceAttempt
from vcs_versioning._scm_metadata import (
    read_scm_version_data,
    scm_version_data_from_scm_version,
    write_scm_version_data,
)
from vcs_versioning.test_api import WorkDir

GIT_NODE = "218c25f503d73f5bf30319af5d284c6962feae62"
ARCHIVAL_CONTENTS = (
    f"node: {GIT_NODE}\n"
    "node-date: 2026-12-07T00:00:00+00:00\n"
    "describe-name: 1.0.0\n"
)
UNEXPANDED_ARCHIVAL_CONTENTS = (
    "node: $Format:%H$\n"
    "node-date: $Format:%cI$\n"
    "describe-name: $Format:%(describe:tags=true,match=*[0-9]*)$\n"
)


@pytest.fixture
def git_wd(wd: WorkDir) -> WorkDir:
    wd.setup_git()
    wd.commit_testfile()
    wd.create_tag("1.0.0")
    return wd


@pytest.fixture
def archive_dir(tmp_path: Path) -> Path:
    target = tmp_path / "archive"
    target.mkdir()
    (target / ".git_archival.txt").write_text(ARCHIVAL_CONTENTS, encoding="utf-8")
    return target


@pytest.fixture
def fallback_dir(tmp_path: Path) -> Path:
    target = tmp_path / "fallback"
    target.mkdir()
    return target


class TestGitWorktreeProvenance:
    def test_source_material_and_inputs(self, git_wd: WorkDir) -> None:
        version, provenance = get_version_and_provenance(root=git_wd.cwd)

        assert version == "1.0.0"
        assert provenance.source == "git-worktree"
        assert provenance.material == str(git_wd.cwd)
        node = git_wd("git rev-parse HEAD").strip()
        assert provenance.inputs["node"] == f"g{node}"
        assert provenance.inputs["tag"] == "1.0.0"
        assert provenance.inputs["branch"]
        assert provenance.attempts == ()

    def test_version_metadata_matches_resolution(self, git_wd: WorkDir) -> None:
        _, provenance = get_version_and_provenance(root=git_wd.cwd)

        assert provenance.version.tag == "1.0.0"
        assert provenance.version.distance == 0
        assert provenance.version.dirty is False


class TestArchiveProvenance:
    def test_source_material_and_inputs(self, archive_dir: Path) -> None:
        version, provenance = get_version_and_provenance(root=archive_dir)

        assert version == "1.0.0"
        assert provenance.source == "archive"
        assert provenance.material == str(archive_dir / ".git_archival.txt")
        assert provenance.inputs["describe-name"] == "1.0.0"
        assert provenance.inputs["node"] == GIT_NODE
        assert provenance.attempts == ()


class TestConfigFallbackProvenance:
    def test_source_material_and_inputs(self, fallback_dir: Path) -> None:
        version, provenance = get_version_and_provenance(
            root=fallback_dir, fallback_version="1.0.0"
        )

        assert version == "1.0.0"
        assert provenance.source == "config-fallback"
        assert provenance.inputs == {"fallback_version": "1.0.0"}
        assert provenance.attempts == ()


class TestSameVersionDistinguishableEvidence:
    def test_three_routes_same_version_different_credentials(
        self, git_wd: WorkDir, archive_dir: Path, fallback_dir: Path
    ) -> None:
        git_version, git_prov = get_version_and_provenance(root=git_wd.cwd)
        archive_version, archive_prov = get_version_and_provenance(root=archive_dir)
        fallback_version, fallback_prov = get_version_and_provenance(
            root=fallback_dir, fallback_version="1.0.0"
        )

        # all three routes produce the exact same version string
        assert git_version == archive_version == fallback_version == "1.0.0"

        provenances = [git_prov, archive_prov, fallback_prov]
        # ... but the source branch that provided it differs
        assert [p.source for p in provenances] == [
            "git-worktree",
            "archive",
            "config-fallback",
        ]
        # ... and the material identity plus inputs leave distinguishable evidence
        assert len({p.material for p in provenances}) == 3
        assert len({json.dumps(p.inputs, sort_keys=True) for p in provenances}) == 3

    def test_credentials_serialize_to_json(
        self, git_wd: WorkDir, archive_dir: Path, fallback_dir: Path
    ) -> None:
        for root, kw in [
            (git_wd.cwd, {}),
            (archive_dir, {}),
            (fallback_dir, {"fallback_version": "1.0.0"}),
        ]:
            _, provenance = get_version_and_provenance(root=root, **kw)
            serialized = json.dumps(provenance.to_dict())
            assert json.loads(serialized)["source"] == provenance.source


class TestArchiveAttemptedButIncomplete:
    @pytest.fixture
    def incomplete_archive_dir(self, tmp_path: Path) -> Path:
        target = tmp_path / "archive-incomplete"
        target.mkdir()
        (target / ".git_archival.txt").write_text(
            UNEXPANDED_ARCHIVAL_CONTENTS, encoding="utf-8"
        )
        return target

    def test_missed_archive_is_not_credited_as_source(
        self, incomplete_archive_dir: Path
    ) -> None:
        version, provenance = get_version_and_provenance(
            root=incomplete_archive_dir, fallback_version="1.0.0"
        )

        assert version == "1.0.0"
        # the config fallback truly provided the version ...
        assert provenance.source == "config-fallback"
        assert provenance.inputs == {"fallback_version": "1.0.0"}
        # ... and the archive is recorded as an attempt, not as the used source
        assert provenance.source != "archive"
        assert len(provenance.attempts) == 1
        attempt = provenance.attempts[0]
        assert isinstance(attempt, ProvenanceAttempt)
        assert attempt.source == "archive"
        assert attempt.material == str(incomplete_archive_dir / ".git_archival.txt")
        assert "did not yield a version" in attempt.reason

    def test_attempt_evidence_serializes(self, incomplete_archive_dir: Path) -> None:
        _, provenance = get_version_and_provenance(
            root=incomplete_archive_dir, fallback_version="1.0.0"
        )
        payload = json.loads(json.dumps(provenance.to_dict()))
        assert payload["source"] == "config-fallback"
        assert [a["source"] for a in payload["attempts"]] == ["archive"]


class TestVerify:
    def test_verify_against_artifact_metadata(
        self, git_wd: WorkDir, tmp_path: Path
    ) -> None:
        version, provenance = get_version_and_provenance(root=git_wd.cwd)
        assert version == "1.0.0"

        # the artifact carries the version metadata written at build time
        metadata_dir = tmp_path / "artifact.egg-info"
        write_scm_version_data(metadata_dir, provenance.version)
        artifact_data = read_scm_version_data(metadata_dir)
        assert artifact_data is not None

        assert provenance.verify(artifact_data)
        assert provenance.verify(artifact_data, material=str(git_wd.cwd))

    def test_verify_rejects_wrong_material(
        self, git_wd: WorkDir, archive_dir: Path
    ) -> None:
        _, git_prov = get_version_and_provenance(root=git_wd.cwd)
        _, archive_prov = get_version_and_provenance(root=archive_dir)

        # identical version metadata fields that match still fail when the
        # material identity does not belong to this credential
        assert not git_prov.verify(git_prov.version, material=archive_prov.material)
        assert not archive_prov.verify(archive_prov.version, material=git_prov.material)

    def test_verify_rejects_tampered_version(self, git_wd: WorkDir) -> None:
        _, provenance = get_version_and_provenance(root=git_wd.cwd)

        tampered = scm_version_data_from_scm_version(
            provenance.version.__class__(
                tag="9.9.9",
                distance=provenance.version.distance,
                node=provenance.version.node,
                dirty=provenance.version.dirty,
                branch=provenance.version.branch,
                node_date=provenance.version.node_date,
            )
        )
        assert not provenance.verify(tampered)


class TestDefaultResolutionUnchanged:
    def test_get_version_still_returns_plain_string(self, git_wd: WorkDir) -> None:
        version = get_version(root=git_wd.cwd)
        assert isinstance(version, str)
        assert version == "1.0.0"

    def test_provenance_not_recorded_by_default(self, git_wd: WorkDir) -> None:
        config = Configuration(root=git_wd.cwd)
        workdir = config.discover_workdir()
        assert workdir is not None
        scm_version = workdir.get_scm_version()
        assert scm_version is not None
        assert scm_version.provenance is None

    def test_pretend_version_records_environment_source(
        self, git_wd: WorkDir, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("SETUPTOOLS_SCM_PRETEND_VERSION", "2.0.0")
        version, provenance = get_version_and_provenance(root=git_wd.cwd)
        assert version == "2.0.0"
        assert provenance.source == "pretend-version"
        assert provenance.material == "environment"
        assert provenance.inputs == {"pretend_version": "2.0.0"}
