"""Run the read-only group-diff comparison for the demo project.

Each candidate is compared against the baseline twice, with the jobs queried
in opposite orders; the two runs must produce identical results. The script
also asserts the expected status per job and exits non-zero on any mismatch.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import tomllib
from packaging.group_diff import (
    JobSpec,
    diff_dependency_groups,
    render_report,
    result_to_dict,
)

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

GroupsTable = dict[str, list[Any]]

BASELINE = HERE / "pyproject.base.toml"
JOBS_FILE = HERE / "jobs.toml"

# The cycle candidate makes "build" unresolvable, so the release job keeps a
# root set that never traverses the build/canary branch. The same override
# file feeds the CLI invocation shown in the README.
ROOT_OVERRIDE_FILES = {
    "pyproject.cycle.toml": HERE / "root-overrides.cycle.toml",
}

EXPECTED = {
    "pyproject.wording.toml": {
        "build-py311": "spelling-only",
        "release-py313": "spelling-only",
    },
    "pyproject.reorder.toml": {
        "build-py311": "unchanged",
        "release-py313": "sequence-changed",
    },
    "pyproject.cycle.toml": {
        "build-py311": "error",
        "release-py313": "unchanged",
    },
}


def _load_groups(path: Path) -> GroupsTable:
    with path.open("rb") as handle:
        groups: GroupsTable = tomllib.load(handle)["dependency-groups"]
        return groups


def _load_jobs(candidate: str) -> list[JobSpec]:
    with JOBS_FILE.open("rb") as handle:
        raw_jobs = tomllib.load(handle)["jobs"]
    override_path = ROOT_OVERRIDE_FILES.get(candidate)
    overrides: dict[str, list[str]] = {}
    if override_path is not None:
        with override_path.open("rb") as handle:
            overrides = tomllib.load(handle)["root-overrides"]
    jobs = []
    for name, spec in raw_jobs.items():
        root_groups = overrides.get(name, spec["root-groups"])
        jobs.append(JobSpec(name, tuple(root_groups), dict(spec["environment"])))
    return jobs


def _run(candidate: str) -> tuple[Any, ...]:
    jobs = _load_jobs(candidate)
    candidate_path = HERE / "candidates" / candidate
    results = diff_dependency_groups(
        _load_groups(candidate_path), _load_groups(BASELINE), jobs
    )
    reversed_results = diff_dependency_groups(
        _load_groups(candidate_path),
        _load_groups(BASELINE),
        list(reversed(jobs)),
    )
    if results != reversed_results:
        raise AssertionError(
            f"{candidate}: query order changed the results\n"
            f"{result_to_dict(results)}\n{result_to_dict(reversed_results)}"
        )
    return results


def main() -> int:
    failures = []

    print("### baseline self-comparison (sanity check)\n")
    baseline = _load_groups(BASELINE)
    sanity = diff_dependency_groups(
        baseline, baseline, _load_jobs("pyproject.wording.toml")
    )
    print(render_report(sanity))
    if any(result.status != "unchanged" for result in sanity):
        failures.append("baseline self-comparison was not unchanged")

    for candidate, expected in EXPECTED.items():
        print(f"\n### candidate {candidate}\n")
        results = _run(candidate)
        print(render_report(results))
        for result in results:
            if result.status != expected[result.name]:
                failures.append(
                    f"{candidate} / {result.name}: "
                    f"expected {expected[result.name]}, got {result.status}"
                )
        if candidate == "pyproject.cycle.toml":
            errored = next(r for r in results if r.name == "build-py311")
            assert errored.errors[0].kind == "cyclic-group"

    if failures:
        print("\nFAILURES:")
        for failure in failures:
            print(f" - {failure}")
        return 1
    print("\nAll candidate expectations and order-independence checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
