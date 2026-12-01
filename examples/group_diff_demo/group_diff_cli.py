"""Command-line wrapper around the read-only packaging.group_diff API.

Usage::

    PYTHONPATH=src python examples/group_diff_demo/group_diff_cli.py \\
        candidates/pyproject.reorder.toml pyproject.base.toml jobs.toml

Exit codes: 0 = no effective change, 1 = a sequence changed, 2 = at least one
job-level error. The packaging library itself stays free of TOML/CLI concerns.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import tomllib
from packaging.group_diff import (
    JobSpec,
    diff_dependency_groups,
    render_report,
    result_to_dict,
)

GroupsTable = dict[str, list[Any]]


def _load_groups(path: Path) -> GroupsTable:
    with path.open("rb") as handle:
        groups: GroupsTable = tomllib.load(handle)["dependency-groups"]
        return groups


def _load_jobs(
    path: Path, root_overrides: dict[str, list[str]] | None
) -> list[JobSpec]:
    with path.open("rb") as handle:
        raw_jobs = tomllib.load(handle)["jobs"]
    root_overrides = root_overrides or {}
    jobs = []
    for name, spec in raw_jobs.items():
        root_groups = root_overrides.get(name, spec["root-groups"])
        jobs.append(
            JobSpec(name, tuple(root_groups), dict(spec.get("environment", {})))
        )
    return jobs


def _load_overrides(path: Path) -> dict[str, list[str]]:
    with path.open("rb") as handle:
        data = tomllib.load(handle)
    return {
        name: list(spec["root-groups"]) if isinstance(spec, dict) else list(spec)
        for name, spec in data.get("root-overrides", data).items()
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Read-only comparison of two PEP 735 dependency group tables"
    )
    parser.add_argument("old_pyproject", type=Path)
    parser.add_argument("new_pyproject", type=Path)
    parser.add_argument("jobs_toml", type=Path)
    parser.add_argument(
        "--root-overrides",
        type=Path,
        help="TOML file mapping job names to replacement root-groups",
    )
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    overrides = _load_overrides(args.root_overrides) if args.root_overrides else None
    results = diff_dependency_groups(
        _load_groups(args.old_pyproject),
        _load_groups(args.new_pyproject),
        _load_jobs(args.jobs_toml, overrides),
    )

    if args.json:
        print(json.dumps(result_to_dict(results), indent=2, sort_keys=True))
    else:
        print(render_report(results), end="")

    if any(result.has_error for result in results):
        return 2
    if any(result.has_sequence_change for result in results):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
