"""Release-audit scenarios for grouped builtin schema materials.

These tests use the real CLI entry point.  They build a temporary project with
two same-named schemas (an "old" and a "new" generation), each paired with a
companion resource, and compare release decisions for a complete old version,
an approved new version, and a mixed main/companion version.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


MAIN_SCHEMA = {
    "$schema": "http://json-schema.org/draft-07/schema",
    "$id": "workflow-pattern.json",
    "type": "object",
    "properties": {
        "jobs": {"$ref": "shared-definitions.json#/definitions/jobs"},
    },
}
NEW_MAIN_SCHEMA = {
    "$schema": "http://json-schema.org/draft-07/schema",
    "$id": "workflow-pattern.json",
    "type": "object",
    "required": ["jobs"],
    "properties": {
        "jobs": {"$ref": "shared-definitions.json#/definitions/jobs"},
    },
}
OLD_SHARED = {
    "$schema": "http://json-schema.org/draft-07/schema",
    "definitions": {
        "jobs": {"type": "object", "additionalProperties": {"type": "object"}},
    },
}
NEW_SHARED = {
    "$schema": "http://json-schema.org/draft-07/schema",
    "definitions": {
        "jobs": {
            "type": "object",
            "additionalProperties": {
                "type": "object",
                "required": ["timeout-minutes"],
            },
        },
    },
}


def _material_dir(
    tmp_path: Path, name: str, main: dict, shared: dict
) -> Path:
    directory = tmp_path / name
    directory.mkdir(parents=True)
    (directory / "workflow-pattern.json").write_text(json.dumps(main))
    (directory / "shared-definitions.json").write_text(json.dumps(shared))
    return directory


def _manifest(tmp_path: Path, releases: dict[str, dict[str, str]]) -> Path:
    manifest = tmp_path / "approval-manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "groups": {
                    "workflow-pattern.json": {
                        "releases": [
                            {"id": release_id, "materials": materials}
                            for release_id, materials in releases.items()
                        ]
                    }
                }
            }
        )
    )
    return manifest


def _run_audit(run_line, tmp_path: Path, directory: Path, manifest: Path | None):
    args = [
        "check-jsonschema",
        "--audit-release",
        "--schemafile",
        str(directory / "workflow-pattern.json"),
    ]
    if manifest is not None:
        args.extend(["--approval-manifest", str(manifest)])
    return run_line(args)


@pytest.fixture
def old_and_new(tmp_path):
    old_dir = _material_dir(tmp_path, "old", MAIN_SCHEMA, OLD_SHARED)
    new_dir = _material_dir(tmp_path, "new", NEW_MAIN_SCHEMA, NEW_SHARED)
    return old_dir, new_dir


def test_complete_old_version_is_approved(run_line, tmp_path, old_and_new):
    old_dir, _ = old_and_new
    manifest = _manifest(
        tmp_path,
        {
            "old-v1": {
                "workflow-pattern.json": _digest(old_dir / "workflow-pattern.json"),
                "shared-definitions.json": _digest(old_dir / "shared-definitions.json"),
            }
        },
    )
    result = _run_audit(run_line, tmp_path, old_dir, manifest)
    assert result.exit_code == 0
    assert "release audit for workflow-pattern.json" in result.output
    assert "shared-definitions.json" in result.output
    assert "old-v1" in result.output


def test_approved_new_version_is_approved(run_line, tmp_path, old_and_new):
    old_dir, new_dir = old_and_new
    # both the main file and the companion changed in the new generation
    assert (old_dir / "workflow-pattern.json").read_bytes() != (
        new_dir / "workflow-pattern.json"
    ).read_bytes()
    assert (old_dir / "shared-definitions.json").read_bytes() != (
        new_dir / "shared-definitions.json"
    ).read_bytes()
    manifest = _manifest(
        tmp_path,
        {
            "old-v1": {
                "workflow-pattern.json": _digest(old_dir / "workflow-pattern.json"),
                "shared-definitions.json": _digest(old_dir / "shared-definitions.json"),
            },
            "new-v1": {
                "workflow-pattern.json": _digest(new_dir / "workflow-pattern.json"),
                "shared-definitions.json": _digest(new_dir / "shared-definitions.json"),
            },
        },
    )
    result = _run_audit(run_line, tmp_path, new_dir, manifest)
    assert result.exit_code == 0
    assert "new-v1" in result.output


def test_mixed_main_and_companion_is_pending(run_line, tmp_path, old_and_new):
    old_dir, new_dir = old_and_new
    # only the new main+companion pair was approved, but the project ships
    # the new main with the old companion
    mixed_dir = tmp_path / "mixed"
    mixed_dir.mkdir()
    (mixed_dir / "workflow-pattern.json").write_bytes(
        (new_dir / "workflow-pattern.json").read_bytes()
    )
    (mixed_dir / "shared-definitions.json").write_bytes(
        (old_dir / "shared-definitions.json").read_bytes()
    )
    manifest = _manifest(
        tmp_path,
        {
            "new-v1": {
                "workflow-pattern.json": _digest(new_dir / "workflow-pattern.json"),
                "shared-definitions.json": _digest(new_dir / "shared-definitions.json"),
            }
        },
    )
    result = _run_audit(run_line, tmp_path, mixed_dir, manifest)
    assert result.exit_code == 1
    assert "pending" in result.output
    assert "mixed" in result.output
    # the report names the specific materials involved
    assert "workflow-pattern.json" in result.output
    assert "shared-definitions.json" in result.output


def test_unresolved_companion_is_pending_and_named(run_line, tmp_path):
    directory = tmp_path / "broken"
    directory.mkdir()
    (directory / "workflow-pattern.json").write_text(json.dumps(MAIN_SCHEMA))
    result = _run_audit(run_line, tmp_path, directory, None)
    assert result.exit_code == 1
    assert "<unresolved>" in result.output
    assert "shared-definitions.json" in result.output


def test_json_report_carries_material_hashes(run_line, tmp_path, old_and_new):
    old_dir, _ = old_and_new
    manifest = _manifest(
        tmp_path,
        {
            "old-v1": {
                "workflow-pattern.json": _digest(old_dir / "workflow-pattern.json"),
                "shared-definitions.json": _digest(old_dir / "shared-definitions.json"),
            }
        },
    )
    result = _run_audit(run_line, tmp_path, old_dir, manifest)
    assert result.exit_code == 0
    # the local schema's own approval path is reported explicitly
    assert "approval path: local" in result.output
    assert "old-v1" in result.output


def test_json_report_carries_material_hashes(run_line, tmp_path, old_and_new):
    old_dir, _ = old_and_new
    manifest = _manifest(
        tmp_path,
        {
            "old-v1": {
                "workflow-pattern.json": _digest(old_dir / "workflow-pattern.json"),
                "shared-definitions.json": _digest(old_dir / "shared-definitions.json"),
            }
        },
    )
    args = [
        "check-jsonschema",
        "--audit-release",
        "--schemafile",
        str(old_dir / "workflow-pattern.json"),
        "--approval-manifest",
        str(manifest),
        "-o",
        "json",
    ]
    res = run_line(args)
    assert res.exit_code == 0
    data = json.loads(res.output)
    materials = data["groups"][0]["materials"]
    names = {m["name"] for m in materials}
    assert names == {"workflow-pattern.json", "shared-definitions.json"}
    assert all(m["sha256"] for m in materials)
    assert data["groups"][0]["approval_path"] == "local"
    assert data["release_ready"] is True
