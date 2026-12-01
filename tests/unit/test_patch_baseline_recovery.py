"""Runnable verification for the patch-baseline interrupted-clean recovery kit.

These tests exercise the deliverable under ``patch_recovery/``:

* the fixed local distribution manifest is well-formed and its oracle matches
  the identity-aware classifier on materialized fixture trees;
* the full three-scenario drill (interruption / same-name source swap /
  target-environment switch) passes end to end with the recording uninstaller;
* the last-moment identity gate never uninstalls an approved swapped instance;
* fixture dist-info trees are visible through the real ``importlib.metadata``
  stack (the same mechanism ``pipenv/environment.py`` uses);
* the real running interpreter can be scanned for its distribution basis.

Run with the repository venv::

    .venv/bin/python -m pytest -q -o addopts= tests/unit/test_patch_baseline_recovery.py

or use the one-command drill::

    ./patch_recovery/run_drill.sh
"""

from __future__ import annotations

import importlib.metadata as importlib_metadata
import json
import sys
from pathlib import Path

import pytest

WORKSPACE_ROOT = Path(__file__).resolve().parents[2]
PATCH_DIR = WORKSPACE_ROOT / "patch_recovery"
sys.path.insert(0, str(PATCH_DIR))

import patch_recovery  # noqa: E402
from patch_recovery import cli  # noqa: E402
from patch_recovery.approval import ApprovalRegistry, load_lock_basis  # noqa: E402
from patch_recovery.drill import run_drill, spec_fp  # noqa: E402
from patch_recovery.inventory import TreeInventory, scan_python_interpreter  # noqa: E402
from patch_recovery.manifest import build_worlds, load_manifest  # noqa: E402
from patch_recovery.model import (  # noqa: E402
    Decision,
    Verdict,
    canonical_name,
)
from patch_recovery.reconcile import (  # noqa: E402
    Action,
    build_recovery_plan,
    classify_dist,
    load_pending_intents,
)
from patch_recovery.recovery import execute_plan  # noqa: E402
from patch_recovery.uninstaller import RecordingUninstaller  # noqa: E402


def test_package_imports_from_deliverable_dir():
    assert Path(patch_recovery.__file__).resolve().is_relative_to(PATCH_DIR.resolve())


def test_canonical_name_matches_pep503_packaging():
    assert canonical_name("Shared_Kit.V2") == "shared-kit-v2"
    packaging = pytest.importorskip("packaging.utils")
    assert canonical_name("Shared_Kit.V2") == packaging.canonicalize_name("Shared_Kit.V2")


def test_manifest_is_fixed_and_self_consistent():
    manifest = load_manifest(PATCH_DIR / "manifest.json")
    assert manifest["schema"] == "patch-recovery-manifest/v1"
    assert len(manifest["distributions"]) == 12
    assert {env["env_id"] for env in manifest["environments"]} == {
        "release-prod",
        "release-staging",
    }
    dist_ids = [spec["dist_id"] for spec in manifest["distributions"]]
    assert len(dist_ids) == len(set(dist_ids))
    approval_ids = [item["approval_id"] for item in manifest["approvals"]]
    assert len(approval_ids) == len(set(approval_ids))
    # The same name+version on two sources must produce distinct fingerprints.
    old_shared = next(s for s in manifest["distributions"] if s["dist_id"] == "D-PROD-SHAREDKIT-OLD")
    approved_shared = next(a for a in manifest["approvals"] if a["approval_id"] == "APR-PB2026-003")
    new_spec = {
        "name": approved_shared["name"],
        "version": approved_shared["version"],
        "source_id": approved_shared["source_id"],
        "artifact": approved_shared["artifact"],
        "sha256": approved_shared["sha256"],
    }
    assert spec_fp(old_shared) != spec_fp(new_spec)


def test_fixture_dists_visible_to_importlib_metadata(tmp_path):
    manifest = load_manifest()
    bundle = build_worlds(manifest, tmp_path / "world")
    site_packages = bundle.env("release-prod").site_packages
    discovered = {
        canonical_name(dist.metadata["Name"])
        for dist in importlib_metadata.distributions(path=[str(site_packages)])
        if dist.metadata and dist.metadata.get("Name")
    }
    assert {"sharedkit", "vulncore", "legacyutil", "orphanwidget", "approvedlib"} <= discovered
    shared = next(
        dist for dist in importlib_metadata.distributions(path=[str(site_packages)])
        if canonical_name(dist.metadata["Name"]) == "sharedkit"
    )
    assert shared.version == "2.0.0"
    direct = json.loads(shared.read_text("direct_url.json"))
    assert direct["archive_info"]["hash"] == "sha256=" + "c" * 64


def test_seed_classification_matches_oracle(tmp_path):
    manifest = load_manifest()
    bundle = build_worlds(manifest, tmp_path / "world")
    lock = load_lock_basis(bundle.project_dir / "Pipfile.lock")
    registry = ApprovalRegistry.from_manifest(manifest)
    for env_spec in manifest["environments"]:
        inventory = TreeInventory.scan(bundle.env(env_spec["env_id"]))
        for spec in manifest["distributions"]:
            if spec["env_id"] != env_spec["env_id"]:
                continue
            dist = inventory.find_fp(spec_fp(spec))
            assert dist is not None, f"{spec['dist_id']} not materialized/scanned"
            classification = classify_dist(dist, lock, registry)
            expected = manifest["oracles"]["seed_classification"][spec["dist_id"]]
            assert classification.verdict == expected, (
                spec["dist_id"], classification.verdict, classification.reasons
            )


def test_full_drill_three_scenarios_pass(tmp_path):
    result = run_drill(output_dir=tmp_path / "reports", work_root=tmp_path / "world")
    failed = [check for check in result.checks if not check["passed"]]
    assert result.ok, "failed checks: " + json.dumps(failed, ensure_ascii=False, indent=2)
    assert result.json_path and result.json_path.exists()
    assert result.md_path and result.md_path.exists()
    by_scenario = {scenario["id"]: scenario for scenario in result.report["scenarios"]}
    assert set(by_scenario) == {"S0", "S1", "S2", "S3"}
    assert all(scenario["passed"] for scenario in by_scenario.values())
    summary = result.report["summary"]
    assert summary["prod_uninstalls"] == ["vulncore", "orphanwidget"]
    assert summary["staging_uninstalls"] == ["sharedkit", "stageextra"]
    assert summary["wrong_target_calls"] == 0


def test_execution_time_swap_guard_skips_replaced_identity(tmp_path):
    """A same-name package swapped to an approved source after planning must
    not be uninstalled: the last-moment fingerprint gate skips the action."""
    manifest = load_manifest()
    bundle = build_worlds(manifest, tmp_path / "world")
    lock = load_lock_basis(bundle.project_dir / "Pipfile.lock")
    registry = ApprovalRegistry.from_manifest(manifest)

    inventory = TreeInventory.scan(bundle.env("release-prod"))
    plan = build_recovery_plan(inventory, lock, registry)
    shared_action = next(action for action in plan.actions if action.name == "sharedkit")
    assert shared_action.target_fp == next(
        dist for dist in inventory.dists if dist.canonical == "sharedkit"
    ).fp

    # Concurrent process replaces the revoked sharedkit build with the
    # approved same-name/same-version identity between planning and execution.
    approval = next(a for a in registry.approvals if a.approval_id == "APR-PB2026-003")
    from patch_recovery.drill import approval_to_spec
    from patch_recovery.manifest import materialize_dist_in_bundle

    materialize_dist_in_bundle(
        bundle, approval_to_spec(approval, "release-prod", "D-NEW-SHARED", "swap")
    )

    recorder = RecordingUninstaller(bundle)
    outcome = execute_plan(
        plan,
        inventory,
        recorder,
        lock,
        registry,
        rescan=lambda: TreeInventory.scan(bundle.env("release-prod")),
    )
    called_names = [call.name for call in recorder.calls]
    assert "sharedkit" not in called_names
    shared_record = next(
        record for record in outcome.records if record.action_id == shared_action.action_id
    )
    assert shared_record.status == "skipped_absent"
    # The approved replacement is still on disk and still approved.
    post = TreeInventory.scan(bundle.env("release-prod"))
    current_shared = post.by_name("sharedkit")[0]
    assert registry.match(current_shared) is not None
    assert current_shared.source.sha256 == approval.sha256


def test_execution_gate_refuses_approved_target_action(tmp_path):
    """Even a hand-built action aimed at an approved fingerprint is blocked
    by the execution-time classifier gate."""
    manifest = load_manifest()
    bundle = build_worlds(manifest, tmp_path / "world")
    lock = load_lock_basis(bundle.project_dir / "Pipfile.lock")
    registry = ApprovalRegistry.from_manifest(manifest)
    inventory = TreeInventory.scan(bundle.env("release-prod"))
    approvedlib = next(dist for dist in inventory.dists if dist.canonical == "approvedlib")

    action = Action(
        action_id="MANUAL-BAD",
        kind="remove_noncompliant",
        env_id="release-prod",
        name="approvedlib",
        target_fp=approvedlib.fp,
        identity=approvedlib.identity_snapshot(),
        argv=["/srv/release/.venv/bin/python", "-m", "pip", "uninstall", "approvedlib", "-y"],
    )
    plan = type("Plan", (), {"actions": [action]})()
    recorder = RecordingUninstaller(bundle)
    outcome = execute_plan(plan, inventory, recorder, lock, registry)
    assert recorder.calls == []
    assert outcome.records[0].status == "skipped_not_removable"
    assert approvedlib.fp in {dist.fp for dist in TreeInventory.scan(bundle.env("release-prod")).dists}


def test_lost_receipt_journal_reconstruction_and_three_way_reconcile(tmp_path):
    manifest = load_manifest()
    bundle = build_worlds(manifest, tmp_path / "world")
    lock = load_lock_basis(bundle.project_dir / "Pipfile.lock")
    registry = ApprovalRegistry.from_manifest(manifest)
    journal = tmp_path / "journal.jsonl"
    recorder = RecordingUninstaller(
        bundle,
        journal_path=journal,
        faults={"INT-X-GONE": "receipt_lost_after_apply"},
    )
    inventory = TreeInventory.scan(bundle.env("release-prod"))
    legacy = next(dist for dist in inventory.dists if dist.canonical == "legacyutil")
    from patch_recovery.uninstaller import UninstallRequest

    request = UninstallRequest(
        action_id="INT-X-GONE", env_id="release-prod",
        python_executable=inventory.env.python_executable,
        name="legacyutil", target_fp=legacy.fp,
        identity=legacy.identity_snapshot(),
        argv=["py", "uninstall", "legacyutil", "-y"],
    )
    with pytest.raises(Exception):
        recorder.uninstall(request)
    pending = load_pending_intents(journal)
    assert [intent.intent_id for intent in pending] == ["INT-X-GONE"]
    from patch_recovery.reconcile import reconcile_intent

    post = TreeInventory.scan(bundle.env("release-prod"))
    resolution = reconcile_intent(pending[0], post, lock, registry)
    assert resolution.outcome == Verdict.OLD_INSTANCE_GONE.value
    assert resolution.decision == Decision.CLOSE_GONE.value


def test_real_interpreter_scan_finds_running_pytest():
    inventory = scan_python_interpreter(sys.executable, env_id="pytest-process")
    assert inventory.env.python_executable == sys.executable
    names = {dist.canonical for dist in inventory.dists}
    # pytest is a hard requirement of this verification module's runner.
    assert "pytest" in names
    pytest_dist = next(dist for dist in inventory.dists if dist.canonical == "pytest")
    assert pytest_dist.version


def test_cli_scan_json_smoke(capsys):
    exit_code = cli.main([
        "scan",
        "--python", sys.executable,
        "--approvals", str(PATCH_DIR / "manifest.json"),
        "--format", "json",
    ])
    assert exit_code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["tool"] == "patch_recovery.scan"
    assert payload["interpreter"]["python_executable"] == sys.executable
    assert isinstance(payload["items"], list) and payload["items"]


def test_cli_recover_dry_run_is_safe(capsys):
    exit_code = cli.main([
        "recover",
        "--python", sys.executable,
        "--approvals", str(PATCH_DIR / "manifest.json"),
    ])
    assert exit_code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["dry_run"] is True
    assert "plan" in payload and "records" in payload
    assert all(record["status"] == "dry_run" for record in payload["records"])


def test_cli_drill_subcommand_passes(tmp_path, monkeypatch):
    # The CLI drill writes its canonical report under patch_recovery/output;
    # here we only assert the subcommand wiring returns the drill exit code.
    monkeypatch.setattr(sys, "argv", ["patch_recovery", "drill"])
    assert cli.cmd_drill(argparse_namespace()) == 0


def argparse_namespace():
    import argparse

    return argparse.Namespace()
