# This file is dual licensed under the terms of the Apache License, Version
# 2.0, and the BSD License. See the LICENSE file in the root of this repository
# for complete details.
from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest
from packaging.group_diff import (
    DependencyGroupDiff,
    JobSpec,
    diff_dependency_groups,
    resolve_job,
)
from packaging.markers import UndefinedComparison

if TYPE_CHECKING:
    from typing import TypeAlias

    GroupsTable: TypeAlias = "dict[str, list[str | dict[str, str]]]"


BASE_GROUPS: GroupsTable = {
    "shared": [
        "six; python_version < '3.12'",
        "attrs>=23",
    ],
    "build": [
        "wheel",
        {"include-group": "shared"},
    ],
    "release": [
        {"include-group": "shared"},
        {"include-group": "build"},
    ],
}

BUILD_JOB = JobSpec("build-py311", ("build",), {"python_version": "3.11"})
RELEASE_JOB = JobSpec("release-py313", ("release",), {"python_version": "3.13"})
JOBS = [BUILD_JOB, RELEASE_JOB]


def test_resolve_job_preserves_order_and_duplicate_provenance() -> None:
    resolution = resolve_job(BASE_GROUPS, RELEASE_JOB)

    assert [entry.raw for entry in resolution.entries] == [
        "six; python_version < '3.12'",
        "attrs>=23",
        "wheel",
        "six; python_version < '3.12'",
        "attrs>=23",
    ]

    sources = [entry.source for entry in resolution.entries]
    assert sources[0] == "release[0] -> shared > shared[0]"
    assert sources[3] == "release[1] -> build > build[1] -> shared > shared[0]"
    # The same requirement reached through two include paths stays distinct.
    assert resolution.entries[1].requirement == resolution.entries[4].requirement
    assert resolution.entries[1].source_path != resolution.entries[4].source_path


def test_resolve_job_marker_adoption_is_per_environment() -> None:
    build = resolve_job(BASE_GROUPS, BUILD_JOB)
    release = resolve_job(BASE_GROUPS, RELEASE_JOB)

    assert [entry.raw for entry in build.effective] == [
        "wheel",
        "six; python_version < '3.12'",
        "attrs>=23",
    ]
    assert build.skipped == ()

    assert [entry.raw for entry in release.effective] == [
        "attrs>=23",
        "wheel",
        "attrs>=23",
    ]
    assert len(release.skipped) == 2
    assert {entry.requirement.name for entry in release.skipped} == {"six"}


def test_identical_tables_report_unchanged() -> None:
    results = {
        result.name: result
        for result in diff_dependency_groups(BASE_GROUPS, BASE_GROUPS, JOBS)
    }

    assert results["build-py311"].status == "unchanged"
    assert results["release-py313"].status == "unchanged"
    assert all(result.skipped_delta == "unchanged" for result in results.values())
    assert all(
        delta.kind == "equal" for result in results.values() for delta in result.deltas
    )


def test_spelling_only_change_does_not_alter_sequence() -> None:
    candidate: GroupsTable = {
        "shared": [
            'six ; python_version < "3.12"',
            "attrs >= 23",
        ],
        "build": [
            "wheel",
            {"include-group": "shared"},
        ],
        "release": [
            {"include-group": "shared"},
            {"include-group": "build"},
        ],
    }

    results = {
        result.name: result
        for result in diff_dependency_groups(candidate, BASE_GROUPS, JOBS)
    }

    for name in ("build-py311", "release-py313"):
        result = results[name]
        assert result.status == "spelling-only"
        assert result.old is not None and result.new is not None
        old_raw = [entry.raw for entry in result.old.effective]
        new_raw = [entry.raw for entry in result.new.effective]
        assert old_raw != new_raw
        assert [entry.requirement for entry in result.old.effective] == [
            entry.requirement for entry in result.new.effective
        ]
        assert result.skipped_delta == "unchanged"


def test_include_reorder_changes_sequence_per_job() -> None:
    candidate: GroupsTable = {
        "shared": ["six; python_version < '3.12'", "attrs>=23"],
        "build": ["wheel", {"include-group": "shared"}],
        "release": [
            {"include-group": "build"},
            {"include-group": "shared"},
        ],
    }

    results = {
        result.name: result
        for result in diff_dependency_groups(candidate, BASE_GROUPS, JOBS)
    }

    assert results["build-py311"].status == "unchanged"
    assert results["release-py313"].status == "sequence-changed"

    result = results["release-py313"]
    assert result.old is not None and result.new is not None
    assert [entry.requirement.name for entry in result.new.effective] == [
        "attrs",
        "wheel",
        "attrs",
    ]
    assert [entry.requirement.name for entry in result.old.effective] == [
        "wheel",
        "attrs",
        "attrs",
    ]
    kinds = [delta.kind for delta in result.deltas]
    assert "replaced" in kinds


def test_cyclic_group_is_a_job_level_error_while_other_jobs_survive() -> None:
    candidate: GroupsTable = dict(BASE_GROUPS)
    candidate["canary"] = [{"include-group": "build"}]
    candidate["build"] = [
        "wheel",
        {"include-group": "shared"},
        {"include-group": "canary"},
    ]
    # Only the build job's roots reach the new cyclic branch; the release job
    # still resolves entirely from groups shared with the baseline.
    jobs = [
        BUILD_JOB,
        JobSpec("release-py313", ("shared",), {"python_version": "3.13"}),
    ]

    results = diff_dependency_groups(candidate, BASE_GROUPS, jobs)
    by_name = {result.name: result for result in results}

    failed = by_name["build-py311"]
    assert failed.status == "error"
    assert failed.has_error
    assert [error.kind for error in failed.errors] == ["cyclic-group"]
    assert "Cyclic dependency group" in failed.errors[0].message

    surviving = by_name["release-py313"]
    assert surviving.status == "unchanged"
    assert surviving.errors == ()
    assert surviving.old is not None and surviving.new is not None


def test_missing_group_is_reported_without_taking_down_other_jobs() -> None:
    candidate: GroupsTable = dict(BASE_GROUPS)
    candidate["build"] = ["wheel", {"include-group": "missing"}]
    jobs = [
        BUILD_JOB,
        JobSpec("release-py313", ("shared",), {"python_version": "3.13"}),
    ]

    results = diff_dependency_groups(candidate, BASE_GROUPS, jobs)
    by_name = {result.name: result for result in results}

    assert by_name["build-py311"].status == "error"
    assert by_name["build-py311"].errors[0].kind == "missing-group"
    assert by_name["release-py313"].status == "unchanged"


def test_marker_change_flips_skipped_and_effective_sequences() -> None:
    # On 3.11 the candidate marker stops matching, so six moves out of the
    # effective sequence; on 3.13 it remains skipped on both sides while the
    # marker identity itself changes.
    candidate: GroupsTable = {
        "shared": ["six; python_version < '3.10'", "attrs>=23"],
        "build": ["wheel", {"include-group": "shared"}],
        "release": [
            {"include-group": "shared"},
            {"include-group": "build"},
        ],
    }

    results = {
        result.name: result
        for result in diff_dependency_groups(candidate, BASE_GROUPS, JOBS)
    }

    build = results["build-py311"]
    assert build.status == "sequence-changed"
    assert build.old is not None and build.new is not None
    assert [entry.requirement.name for entry in build.old.effective] == [
        "wheel",
        "attrs",
    ]
    assert [entry.requirement.name for entry in build.new.effective] == [
        "wheel",
        "six",
        "attrs",
    ]

    release = results["release-py313"]
    assert release.status == "unchanged"
    assert release.skipped_delta == "sequence-changed"


def test_results_are_independent_of_job_query_order() -> None:
    forward = diff_dependency_groups(BASE_GROUPS, BASE_GROUPS, JOBS)
    reversed_jobs = diff_dependency_groups(
        BASE_GROUPS, BASE_GROUPS, list(reversed(JOBS))
    )

    assert [result.name for result in forward] == [
        "build-py311",
        "release-py313",
    ]
    assert [result.name for result in reversed_jobs] == [
        "build-py311",
        "release-py313",
    ]
    assert forward == reversed_jobs

    # The object interface gives the same answer regardless of query order.
    differ = DependencyGroupDiff(BASE_GROUPS, BASE_GROUPS)
    assert differ.diff(JOBS) == differ.diff(list(reversed(JOBS)))
    assert differ.diff_one(BUILD_JOB) == forward[0]


def test_multiple_root_groups_keep_request_order() -> None:
    job = JobSpec("both", ("build", "release"), {"python_version": "3.13"})
    resolution = resolve_job(BASE_GROUPS, job)

    assert resolution.root_groups == ("build", "release")
    names = [entry.requirement.name for entry in resolution.effective]
    assert names == ["wheel", "attrs", "attrs", "wheel", "attrs"]


def test_jobspec_from_mapping_accepts_toml_spelling() -> None:
    data: dict[str, Any] = {
        "root-groups": ["Build"],
        "environment": {"python_version": "3.11"},
    }
    spec = JobSpec.from_mapping("ci", data)
    assert spec.name == "ci"
    assert spec.root_groups == ("Build",)
    assert spec.environment == {"python_version": "3.11"}


def test_undefined_marker_comparison_is_a_job_error() -> None:
    # A compatible-release comparison against a non-version marker variable
    # raises UndefinedComparison during evaluation, which the diff records as a
    # job-level marker error rather than aborting the other jobs.
    groups: GroupsTable = {"build": ["wheel; '2.7.0' ~= os_name"]}
    job = JobSpec("broken", ("build",), {})

    with pytest.raises(UndefinedComparison):
        resolve_job(groups, job)

    result = diff_dependency_groups(groups, BASE_GROUPS, [job])[0]
    assert result.status == "error"
    assert result.errors[0].kind == "marker-environment"


def test_render_report_and_json_payload() -> None:
    from packaging.group_diff import render_report, result_to_dict

    results = diff_dependency_groups(BASE_GROUPS, BASE_GROUPS, JOBS)
    text = render_report(results)

    assert "job build-py311: unchanged" in text
    assert "marker-skipped entries: unchanged" in text

    payload = result_to_dict(results)
    assert set(payload["jobs"]) == {"build-py311", "release-py313"}
    build_payload = payload["jobs"]["build-py311"]
    assert build_payload["status"] == "unchanged"
    assert build_payload["effective"]["old"][0]["source"] == "build[0]"
    assert build_payload["effective"]["old"][0]["source_path"][0]["group"] == "build"


def test_example_cli_exit_codes() -> None:
    import importlib.util
    import tempfile
    from pathlib import Path

    repo_root = Path(__file__).resolve().parent.parent
    cli_path = repo_root / "examples" / "group_diff_demo" / "group_diff_cli.py"
    spec = importlib.util.spec_from_file_location("group_diff_cli", cli_path)
    assert spec is not None and spec.loader is not None
    cli = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cli)

    def _write(directory: Path, name: str, table: GroupsTable) -> str:
        path = directory / name
        lines = ["[project]", 'name = "x"', "", "[dependency-groups]"]
        for group_name, items in table.items():
            lines.append(f"{group_name} = [")
            for item in items:
                if isinstance(item, str):
                    lines.append(f"  {item!r},")
                else:
                    include = item["include-group"]
                    lines.append(f'  {{ include-group = "{include}" }},')
            lines.append("]")
        path.write_text("\n".join(lines), encoding="utf-8")
        return str(path)

    with tempfile.TemporaryDirectory() as temp_dir:
        directory = Path(temp_dir)
        jobs_path = directory / "jobs.toml"
        jobs_path.write_text(
            '[jobs.build]\nroot-groups = ["build"]\n'
            'environment = { python_version = "3.11" }\n',
            encoding="utf-8",
        )
        old_path = _write(directory, "old.toml", BASE_GROUPS)
        same_path = _write(directory, "same.toml", BASE_GROUPS)

        assert cli.main([old_path, same_path, str(jobs_path)]) == 0

        reordered: GroupsTable = {
            "shared": ["six; python_version < '3.12'", "attrs>=23"],
            "build": [{"include-group": "shared"}, "wheel"],
        }
        changed_path = _write(directory, "changed.toml", reordered)
        assert cli.main([changed_path, same_path, str(jobs_path)]) == 1

        cyclic: GroupsTable = {
            "build": [{"include-group": "canary"}],
            "canary": [{"include-group": "build"}],
        }
        cyclic_path = _write(directory, "cyclic.toml", cyclic)
        assert cli.main([cyclic_path, same_path, str(jobs_path)]) == 2
