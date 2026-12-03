from __future__ import annotations

import json
import pathlib

import pytest

from check_jsonschema.builtin_schemas.approval import (
    STATUS_APPROVED,
    STATUS_LOCAL,
    STATUS_PENDING,
    STATUS_UNAPPROVED,
    ApprovalLedger,
    ApprovalManifestError,
    collect_material_group,
    evaluate_group,
    file_root,
    local_decision,
    sidecar_ledger,
)


def _write(path: pathlib.Path, data: dict) -> bytes:
    content = json.dumps(data).encode()
    path.write_bytes(content)
    return content


def _group(tmp_path, main_ref="$ref"):
    main = {"$schema": "http://json-schema.org/draft-07/schema", "properties": {}}
    if main_ref:
        main["properties"]["jobs"] = {"$ref": "shared.json#/definitions/jobs"}
    companion = {"definitions": {"jobs": {"type": "object"}}}
    _write(tmp_path / "main.json", main)
    _write(tmp_path / "shared.json", companion)
    return collect_material_group(
        group_name="workflow-pattern.json",
        approval_path="local",
        main_name="main.json",
        main_content=(tmp_path / "main.json").read_bytes(),
        main_origin=str(tmp_path / "main.json"),
        root=file_root(tmp_path),
        allow_basename_fallback=True,
    )


def _digest(path: pathlib.Path) -> str:
    import hashlib

    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_group_includes_main_and_referenced_companion(tmp_path):
    group = _group(tmp_path)
    names = [material.name for material in group.materials]
    assert names == ["main.json", "shared.json"]
    assert group.companions[0].referenced_by == "main.json"


def test_group_json_has_no_companion(tmp_path):
    _write(tmp_path / "main.json", {"type": "object"})
    group = collect_material_group(
        group_name="main.json",
        approval_path="local",
        main_name="main.json",
        main_content=(tmp_path / "main.json").read_bytes(),
        main_origin=str(tmp_path / "main.json"),
        root=file_root(tmp_path),
        allow_basename_fallback=True,
    )
    assert len(group.materials) == 1


def test_complete_approved_group(tmp_path):
    group = _group(tmp_path)
    ledger = ApprovalLedger.from_dict(
        {
            "groups": {
                "workflow-pattern.json": {
                    "releases": [
                        {
                            "id": "v1",
                            "materials": {
                                "main.json": _digest(tmp_path / "main.json"),
                                "shared.json": _digest(tmp_path / "shared.json"),
                            },
                        }
                    ]
                }
            }
        }
    )
    decision = evaluate_group(group, ledger)
    assert decision.status == STATUS_APPROVED
    assert decision.matched_releases == ("v1",)


def test_mixed_versions_are_pending(tmp_path):
    group = _group(tmp_path)
    ledger = ApprovalLedger.from_dict(
        {
            "groups": {
                "workflow-pattern.json": {
                    "releases": [
                        {
                            "id": "v2",
                            "materials": {
                                "main.json": _digest(tmp_path / "main.json"),
                                # an older companion digest, not the current one
                                "shared.json": "0" * 64,
                            },
                        }
                    ]
                }
            }
        }
    )
    decision = evaluate_group(group, ledger)
    assert decision.status == STATUS_PENDING
    assert "shared.json" in decision.reason


def test_missing_companion_is_pending(tmp_path):
    _write(tmp_path / "main.json", {"properties": {"x": {"$ref": "gone.json"}}})
    group = collect_material_group(
        group_name="main.json",
        approval_path="local",
        main_name="main.json",
        main_content=(tmp_path / "main.json").read_bytes(),
        main_origin=str(tmp_path / "main.json"),
        root=file_root(tmp_path),
        allow_basename_fallback=True,
    )
    assert group.unresolved
    local = local_decision(group, ApprovalLedger())
    assert local.status == STATUS_PENDING
    assert "gone.json" in local.reason


def test_unknown_main_is_unapproved(tmp_path):
    group = _group(tmp_path)
    ledger = ApprovalLedger.from_dict(
        {
            "groups": {
                "workflow-pattern.json": {
                    "releases": [
                        {"id": "v1", "materials": {"main.json": "1" * 64}}
                    ]
                }
            }
        }
    )
    decision = evaluate_group(group, ledger)
    assert decision.status == STATUS_UNAPPROVED
    assert "main.json" in decision.reason


def test_no_ledger_entry_is_unapproved(tmp_path):
    group = _group(tmp_path)
    decision = evaluate_group(group, ApprovalLedger())
    assert decision.status == STATUS_UNAPPROVED
    assert "no approved release record" in decision.reason


def test_local_schema_uses_its_own_approval_path(tmp_path):
    group = _group(tmp_path)
    decision = local_decision(group, ApprovalLedger())
    assert decision.status == STATUS_LOCAL
    assert decision.approval_path == "local"
    assert not decision.release_ready


def test_sidecar_ledger_covers_only_named_materials(tmp_path):
    group = _group(tmp_path)
    ledger = sidecar_ledger(
        group_name="workflow-pattern.json",
        material_names=[m.name for m in group.materials],
        read_sidecar=lambda name: _digest(tmp_path / name) if name != "shared.json" else None,
    )
    decision = evaluate_group(group, ledger)
    # the main file has a sidecar, but the used companion does not
    assert decision.status == STATUS_PENDING
    assert "shared.json" in decision.reason


def test_manifest_rejects_non_object(tmp_path):
    manifest = tmp_path / "m.json"
    manifest.write_text("[]")
    with pytest.raises(ApprovalManifestError):
        ApprovalLedger.from_path(manifest)


def test_manifest_rejects_missing_groups(tmp_path):
    manifest = tmp_path / "m.json"
    manifest.write_text("{}")
    with pytest.raises(ApprovalManifestError):
        ApprovalLedger.from_path(manifest)
