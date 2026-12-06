"""Tests for the tag-format migration check.

The scenario mirrors the two product lines sharing one Git repository: an old
baseline tag and the new spelling on the same commit, one merge bringing work
from a side branch, and a foreign line's tag nearer to ``HEAD``.  The key
assertion is that the version strings agree while the checks still distinguish
the safe and unsafe cases.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from vcs_versioning import TagConfiguration
from vcs_versioning._run_cmd import has_command

from vcs_versioning_workspace.check_tag_migration import (
    BLOCKED,
    INCOMPLETE,
    MIGRATED,
    SAFE,
    TagFormat,
    assess,
    maintenance,
    resolve,
)

pytestmark = pytest.mark.skipif(
    not has_command("git", warn=False), reason="git executable not found"
)

OLD = TagFormat("old", "old-")
NEW = TagFormat("new", "new-")
FOREIGN = TagFormat("foreign", "foreign-")


def git(repo: Path, *args: str) -> str:
    from vcs_versioning._backends._git import run_git

    return run_git(list(args), repo).stdout.strip()


def commit(repo: Path, name: str, text: str) -> None:
    (repo / name).write_text(f"{name} {text}\n", encoding="utf-8")
    git(repo, "add", name)
    git(repo, "commit", "-q", "-m", text)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    target = tmp_path / "repo"
    target.mkdir()
    git(target, "init", "-q")
    git(target, "config", "user.email", "test@example.com")
    git(target, "config", "user.name", "test")
    return target


@pytest.fixture
def merged_history(repo: Path) -> Path:
    """``old-1.2.3`` and its respelling share a commit; one merge; foreign nearer.

    S - N ----- M - V
     \\       /
      F -----
    """
    trunk = git(repo, "symbolic-ref", "--short", "HEAD")
    commit(repo, "s.txt", "S")
    git(repo, "tag", "old-v1.2.3")
    git(repo, "tag", "new-v1.2.3")
    commit(repo, "n.txt", "N")
    git(repo, "checkout", "-q", "-b", "side", "old-v1.2.3")
    commit(repo, "f.txt", "F")
    git(repo, "checkout", "-q", trunk)
    git(repo, "merge", "-q", "--no-ff", "side", "-m", "merge")
    commit(repo, "v.txt", "V")
    git(repo, "tag", "foreign-v1.2.3")
    return repo


class TestTagOwnership:
    def test_v_prefix_does_not_own_a_sibling_project_tag(self) -> None:
        """``vcs-versioning-v1.2.3`` starts with ``v`` but is not this line's."""
        assert not OLD.belongs("vcs-versioning-v1.2.3")
        assert TagFormat("setuptools-scm", "setuptools-scm-v").belongs(
            "setuptools-scm-v1.2.3"
        )

    def test_bare_v_prefix_rejects_dashed_foreign_namespace(self) -> None:
        """Without the digit check, the bare prefix would swallow both lines."""
        thief = TagFormat("old", "v")
        assert thief.owns("v1.2.3")
        assert not thief.owns("vcs-versioning-v1.2.3")
        assert not thief.owns("setuptools-scm-v1.2.3")

    def test_old_line_does_not_select_a_sibling_tag(self, repo: Path) -> None:
        commit(repo, "one.txt", "one")
        git(repo, "tag", "vcs-versioning-v1.2.3")
        resolved = resolve(repo, TagFormat("old", "v"), match="v*[0-9]*")
        assert resolved.tag == "vcs-versioning-v1.2.3"
        assert resolved.belongs is False

    def test_default_regex_extracts_the_same_base_version(self) -> None:
        assert OLD.strip("old-v1.2.3") == "v1.2.3"
        assert TagConfiguration().regex.pattern


class TestMergedHistory:
    def test_version_strings_are_identical_but_baselines_differ(
        self, merged_history: Path
    ) -> None:
        """The trap: a later new tag formats to the same release version."""
        repo = merged_history
        old = resolve(repo, OLD)
        late = resolve(repo, TagFormat("new", "foreign-"))

        assert old.base_version == late.base_version == "1.2.3"
        # The formatted base versions agree, the distance does not.
        assert old.distance != late.distance
        assert old.commit != late.commit

    def test_safe_when_new_tag_shares_the_old_baseline(
        self, merged_history: Path
    ) -> None:
        assessment = assess(merged_history, OLD, NEW)
        assert assessment.verdict == SAFE
        assert assessment.new.commit == assessment.old.commit
        assert assessment.new.distance == assessment.old.distance
        assert assessment.old.tag == "old-v1.2.3"
        assert assessment.new.tag == "new-v1.2.3"

    def test_blocks_a_new_tag_on_a_later_commit(self, merged_history: Path) -> None:
        assessment = assess(merged_history, OLD, FOREIGN)
        assert assessment.verdict == BLOCKED
        assert "move the baseline" in " ".join(assessment.reasons)

    def test_reports_the_nearer_foreign_tag(self, merged_history: Path) -> None:
        assessment = assess(merged_history, OLD, NEW)
        nearest = assessment.nearest
        assert nearest.tag == "foreign-v1.2.3"
        assert nearest.distance == 0
        assert nearest.belongs is False
        assert any("nearest reachable tag" in reason for reason in assessment.reasons)

    def test_nearer_foreign_tag_does_not_by_itself_block(
        self, merged_history: Path
    ) -> None:
        """The foreign tag is a warning, not a veto, once the baselines agree."""
        assessment = assess(merged_history, OLD, NEW)
        assert assessment.verdict == SAFE
        assert "keep the baseline tag separate" in " ".join(assessment.go_live)


class TestSiblingNamespaceTrap:
    def test_new_prefix_does_not_capture_the_sibling_line(self, repo: Path) -> None:
        """``v`` matches ``vcs-versioning-v1.2.3``; ownership must not.

        A naive prefix check would treat the other line's tag as the old
        baseline, see the same formatted version, and call the switch safe.
        """
        commit(repo, "one.txt", "one")
        git(repo, "tag", "vcs-versioning-v1.2.3")
        git(repo, "tag", "setuptools-scm-v1.2.3")

        old = TagFormat("setuptools-scm", "v")
        new = TagFormat("setuptools-scm", "setuptools-scm-v")
        assessment = assess(repo, old, new, old_match="v*[0-9]*")

        assert assessment.old.tag == "vcs-versioning-v1.2.3"
        assert assessment.old.belongs is False
        assert assessment.verdict == BLOCKED


class TestDistanceAndExactness:
    def test_exact_tag_has_distance_zero(self, repo: Path) -> None:
        commit(repo, "one.txt", "one")
        git(repo, "tag", "old-v1.2.3")
        resolved = resolve(repo, OLD)
        assert resolved.exact is True
        assert resolved.version == "1.2.3"

    def test_distance_counts_commits_since_the_tag(self, repo: Path) -> None:
        commit(repo, "one.txt", "one")
        git(repo, "tag", "old-v1.2.3")
        for i in range(3):
            commit(repo, f"c{i}.txt", f"c{i}")
        resolved = resolve(repo, OLD)
        assert resolved.distance == 3
        assert resolved.version == "1.2.4.dev3"

    def test_no_matching_tag_is_incomplete(self, repo: Path) -> None:
        commit(repo, "one.txt", "one")
        assessment = assess(repo, OLD, NEW)
        assert assessment.verdict == INCOMPLETE

    def test_completed_migration_passes(self, repo: Path) -> None:
        """Once the old tags are gone the release job must keep working."""
        commit(repo, "one.txt", "one")
        git(repo, "tag", "new-v1.2.3")
        assessment = assess(repo, OLD, NEW)
        assert assessment.verdict == MIGRATED

    def test_incomplete_new_line_still_reports_the_old_resolution(
        self, repo: Path
    ) -> None:
        commit(repo, "one.txt", "one")
        git(repo, "tag", "old-v1.2.3")
        assessment = assess(repo, OLD, NEW)
        assert assessment.verdict == INCOMPLETE
        assert assessment.old.found
        assert not assessment.new.found


class TestMaintenanceLine:
    def test_respelling_reproduces_the_shipped_version(
        self, merged_history: Path
    ) -> None:
        git(merged_history, "checkout", "-q", "-b", "maint", "old-v1.2.3")
        commit(merged_history, "m.txt", "M")
        shipped = resolve(merged_history, OLD)
        result = maintenance(
            merged_history, OLD, NEW, shipped_distance=shipped.distance
        )

        assert result.verdict == SAFE
        assert result.new.version == shipped.version == "1.2.4.dev1"
        assert result.new.tag == "new-v1.2.3"
        assert result.new.distance == shipped.distance == 1

    def test_shipped_distance_rebuilds_the_artifact(self, merged_history: Path) -> None:
        """A branch that advanced past its release rebuilds at its own distance."""
        git(merged_history, "checkout", "-q", "-b", "maint", "old-v1.2.3")
        commit(merged_history, "m1.txt", "M1")
        artifact = resolve(merged_history, OLD).version
        commit(merged_history, "m2.txt", "M2")
        at_head = resolve(merged_history, OLD).version
        assert artifact != at_head

        result = maintenance(
            merged_history, OLD, NEW, shipped_distance=1, shipped_version=artifact
        )
        assert result.verdict == SAFE
        assert result.new.version == artifact
        assert result.new.distance == 1

    def test_unpinned_distance_on_an_advanced_branch_is_refused(
        self, merged_history: Path
    ) -> None:
        git(merged_history, "checkout", "-q", "-b", "maint", "old-v1.2.3")
        commit(merged_history, "m1.txt", "M1")
        commit(merged_history, "m2.txt", "M2")
        result = maintenance(merged_history, OLD, NEW)
        assert result.verdict == BLOCKED
        assert any("--shipped-distance" in reason for reason in result.reasons)

    def test_shipped_version_confirms_the_artifact(self, merged_history: Path) -> None:
        git(merged_history, "checkout", "-q", "-b", "maint", "old-v1.2.3")
        commit(merged_history, "m1.txt", "M1")
        result = maintenance(
            merged_history, OLD, NEW, shipped_distance=1, shipped_version="1.2.4.dev9"
        )
        assert result.verdict == BLOCKED
        assert any("1.2.4.dev9" in reason for reason in result.reasons)

    def test_exact_maintenance_commit_is_reproduced(self, merged_history: Path) -> None:
        git(merged_history, "checkout", "-q", "old-v1.2.3")
        shipped = resolve(merged_history, OLD)
        result = maintenance(merged_history, OLD, NEW)
        assert result.verdict == SAFE
        assert result.new.version == shipped.version == "1.2.3"

    def test_maintenance_rejects_a_foreign_old_tag(self, merged_history: Path) -> None:
        git(merged_history, "checkout", "-q", "foreign-v1.2.3")
        result = maintenance(merged_history, TagFormat("old", "neverseen-"), NEW)
        assert result.verdict in {INCOMPLETE, BLOCKED}


class TestCli:
    def test_safe_exit_zero(
        self, merged_history: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from vcs_versioning_workspace.check_tag_migration import main

        code = main(
            [
                "--repo",
                str(merged_history),
                "--old-prefix",
                "old-",
                "--new-prefix",
                "new-",
            ]
        )
        assert code == 0
        out = capsys.readouterr().out
        assert "verdict: SAFE" in out
        assert "go-live checks:" in out

    def test_blocked_exit_nonzero_and_reports_rollback(
        self, merged_history: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from vcs_versioning_workspace.check_tag_migration import main

        code = main(
            [
                "--repo",
                str(merged_history),
                "--old-prefix",
                "old-",
                "--new-prefix",
                "foreign-",
            ]
        )
        assert code == 1
        out = capsys.readouterr().out
        assert "verdict: BLOCKED" in out
        assert "rollback / repair:" in out

    def test_json_matches_the_plain_report(
        self, merged_history: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from vcs_versioning_workspace.check_tag_migration import main

        code = main(
            [
                "--repo",
                str(merged_history),
                "--old-prefix",
                "old-",
                "--new-prefix",
                "new-",
                "--json",
            ]
        )
        assert code == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["verdict"] == "safe"
        assert payload["old_line"]["tag"] == "old-v1.2.3"
        assert payload["new_line"]["commit"] == payload["old_line"]["commit"]
        assert payload["nearest_reachable_tag"]["distance"] == 0
