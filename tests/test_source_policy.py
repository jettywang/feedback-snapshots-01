"""
Integration tests for the offline wheelhouse source policy.

Two local directories hold build artifacts with different approval scopes.
The audit table must make every candidate traceable to whether it was used
for resolution, summarized for hashing/evidence, or excluded.
"""

from __future__ import annotations

import csv
import hashlib
import pathlib
import shutil

import pytest

from .constants import MINIMAL_WHEELS_PATH


@pytest.fixture(params=("backtracking", "legacy"))
def current_resolver(request: pytest.FixtureRequest) -> str:
    return request.param


def _resolver_args(current_resolver: str) -> list[str]:
    if current_resolver == "legacy":
        return ["--resolver", "legacy"]
    return []


def _wheel(name: str) -> pathlib.Path:
    return pathlib.Path(MINIMAL_WHEELS_PATH) / name


def _make_wheelhouses(tmp_path_cwd: pathlib.Path):
    core = tmp_path_cwd / "wheelhouse-core"
    extra = tmp_path_cwd / "wheelhouse-extra"
    core.mkdir()
    extra.mkdir()
    shutil.copy(_wheel("small_fake_a-0.1-py2.py3-none-any.whl"), core)
    shutil.copy(_wheel("small_fake_a-0.2-py2.py3-none-any.whl"), extra)
    return core, extra


def _read_audit(path: pathlib.Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as fp:
        return list(csv.DictReader(fp))


def test_resolution_excludes_candidates_outside_allowed_source(
    runner, tmp_path_cwd, current_resolver
):
    core, extra = _make_wheelhouses(tmp_path_cwd)
    (tmp_path_cwd / "requirements.in").write_text("small-fake-a\n")
    audit = tmp_path_cwd / "audit.csv"

    out = runner.pip_compile(
        [
            *_resolver_args(current_resolver),
            "--no-index",
            "--no-header",
            "--no-annotate",
            "--no-emit-options",
            "--output-file",
            "-",
            "--cache-dir",
            str(tmp_path_cwd / "cache"),
            "--find-links",
            str(core),
            "--find-links",
            str(extra),
            "--allowed-source",
            str(core),
            "--source-audit",
            str(audit),
        ]
    )

    assert "small-fake-a==0.1" in out.stdout
    assert "small-fake-a==0.2" not in out.stdout

    rows = _read_audit(audit)
    by_version = {row["version"]: row for row in rows if row["stage"] == "resolution"}
    assert by_version["0.1"]["disposition"] == "used"
    assert by_version["0.1"]["source"] == str(core.resolve())
    assert by_version["0.2"]["disposition"] == "excluded"
    assert by_version["0.2"]["source"] == str(extra.resolve())
    assert "no allowed source" in by_version["0.2"]["detail"]


def test_allowing_both_sources_picks_highest_version(
    runner, tmp_path_cwd, current_resolver
):
    core, extra = _make_wheelhouses(tmp_path_cwd)
    (tmp_path_cwd / "requirements.in").write_text("small-fake-a\n")
    audit = tmp_path_cwd / "audit.csv"

    out = runner.pip_compile(
        [
            *_resolver_args(current_resolver),
            "--no-index",
            "--no-header",
            "--no-annotate",
            "--no-emit-options",
            "--output-file",
            "-",
            "--cache-dir",
            str(tmp_path_cwd / "cache"),
            "--find-links",
            str(core),
            "--find-links",
            str(extra),
            "--allowed-source",
            str(core),
            "--allowed-source",
            str(extra),
            "--source-audit",
            str(audit),
        ]
    )

    assert "small-fake-a==0.2" in out.stdout
    rows = _read_audit(audit)
    assert all(row["disposition"] == "used" for row in rows)


def test_generate_hashes_records_hash_and_evidence_stages(
    runner, tmp_path_cwd, current_resolver
):
    core, extra = _make_wheelhouses(tmp_path_cwd)
    (tmp_path_cwd / "requirements.in").write_text("small-fake-a\n")
    audit = tmp_path_cwd / "audit.csv"
    wheel_path = core / "small_fake_a-0.1-py2.py3-none-any.whl"
    digest = hashlib.sha256(wheel_path.read_bytes()).hexdigest()

    out = runner.pip_compile(
        [
            *_resolver_args(current_resolver),
            "--no-index",
            "--no-header",
            "--no-annotate",
            "--no-emit-options",
            "--output-file",
            "-",
            "--cache-dir",
            str(tmp_path_cwd / "cache"),
            "--generate-hashes",
            "--find-links",
            str(core),
            "--find-links",
            str(extra),
            "--allowed-source",
            str(core),
            "--source-audit",
            str(audit),
        ]
    )

    assert f"sha256:{digest}" in out.stdout
    rows = _read_audit(audit)
    stages = {(row["stage"], row["disposition"]) for row in rows}
    assert ("resolution", "used") in stages
    assert ("resolution", "excluded") in stages
    assert ("hash", "summarized") in stages
    assert ("evidence", "summarized") in stages
    summarized = [row for row in rows if row["disposition"] == "summarized"]
    assert all(row["source"] == str(core.resolve()) for row in summarized)
    assert all(row["version"] == "0.1" for row in summarized)


def test_no_allowed_candidate_fails_and_writes_audit(
    runner, tmp_path_cwd, current_resolver
):
    core, extra = _make_wheelhouses(tmp_path_cwd)
    empty = tmp_path_cwd / "wheelhouse-empty"
    empty.mkdir()
    (tmp_path_cwd / "requirements.in").write_text("small-fake-a\n")
    audit = tmp_path_cwd / "audit.csv"

    runner.pip_compile(
        [
            *_resolver_args(current_resolver),
            "--no-index",
            "--no-header",
            "--no-annotate",
            "--no-emit-options",
            "--output-file",
            "-",
            "--cache-dir",
            str(tmp_path_cwd / "cache"),
            "--find-links",
            str(core),
            "--find-links",
            str(extra),
            "--allowed-source",
            str(empty),
            "--source-audit",
            str(audit),
        ],
        expect_exit_code=2,
    )

    rows = _read_audit(audit)
    assert rows, "audit table must still be written on failure"
    assert all(row["disposition"] == "excluded" for row in rows)
    assert {row["version"] for row in rows} == {"0.1", "0.2"}
    assert all(row["stage"] == "resolution" for row in rows)


def test_without_policy_default_behavior_is_unchanged(
    runner, tmp_path_cwd, current_resolver
):
    core, extra = _make_wheelhouses(tmp_path_cwd)
    (tmp_path_cwd / "requirements.in").write_text("small-fake-a\n")

    out = runner.pip_compile(
        [
            *_resolver_args(current_resolver),
            "--no-index",
            "--no-header",
            "--no-annotate",
            "--no-emit-options",
            "--output-file",
            "-",
            "--cache-dir",
            str(tmp_path_cwd / "cache"),
            "--find-links",
            str(core),
            "--find-links",
            str(extra),
        ]
    )

    # No source policy means every local directory participates and 0.2 wins.
    assert "small-fake-a==0.2" in out.stdout


def test_allowed_source_from_config_file(runner, tmp_path_cwd):
    core, extra = _make_wheelhouses(tmp_path_cwd)
    (tmp_path_cwd / "requirements.in").write_text("small-fake-a\n")
    audit = tmp_path_cwd / "audit.csv"
    config_file = tmp_path_cwd / "pyproject.toml"
    config_file.write_text(
        "[tool.pip-tools.compile]\n"
        f'allowed_source = ["{core.as_posix()}"]\n'
        f'source_audit = "{audit.as_posix()}"\n'
    )

    out = runner.pip_compile(
        [
            "--no-index",
            "--no-header",
            "--no-annotate",
            "--no-emit-options",
            "--output-file",
            "-",
            "--cache-dir",
            str(tmp_path_cwd / "cache"),
            "--find-links",
            str(core),
            "--find-links",
            str(extra),
            "--config",
            str(config_file),
        ]
    )

    assert "small-fake-a==0.1" in out.stdout
    rows = _read_audit(audit)
    assert any(
        row["version"] == "0.2" and row["disposition"] == "excluded" for row in rows
    )
