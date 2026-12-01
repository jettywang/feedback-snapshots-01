#!/usr/bin/env python3
"""Runnable acceptance demo: two target environments × three groups.

Runs the offline graph scenario for both worlds described in the task:

1. ``graph_dev_only`` — one top-level dev update changes only the dev
   group; the deployment group is untouched.  A single approval
   (``develop``) commits the candidate; the real ``Pipfile.lock`` write
   and the install (sync) call are captured.
2. ``graph_shared`` — the same top-level dev update moves a shared
   indirect dependency into the deployment (``default``) group too, and
   that move is effective only on the ``deploy-py312`` interpreter.  The
   first run approves only ``develop`` and is blocked before any lock
   write/install; the second run adds the ``default`` approval bound to
   the *same candidate digest* (via an admission file) and commits.

The script prints the admission report for every run plus the captured
write/install evidence and per-group sources, then checks the expected
outcomes.  Exit code 0 means every acceptance expectation held.

Usage: ``.venv/bin/python examples/group_admission_demo/run_demo.py``
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from scenario import GRAPH_DIR, execute_cycle  # noqa: E402

from pipenv.routines.group_admission import render_admission_report  # noqa: E402


def _ver(section: dict, name: str) -> str:
    entry = (section or {}).get(name) or {}
    return str(entry.get("version", "(absent)"))


def _print_report(run: dict) -> None:
    # Re-render the stored report with its decision for stable output.
    # Deep-copy so reconstructing dataclasses does not mutate the evidence.
    from pipenv.routines.group_admission import (
        AdmissionDecision,
        AdmissionReport,
        GroupImpact,
        PackageChange,
        ProvenancePath,
        TargetEnvironment,
    )

    report_dict = copy.deepcopy(run["report"])
    targets = [TargetEnvironment.from_mapping(t) for t in report_dict["targets"]]
    groups = []
    for gd in report_dict["groups"]:
        changes = []
        for cd in gd["changes"]:
            cd["provenance"] = [
                p if hasattr(p, "source") else ProvenancePath(**p)
                for p in cd.get("provenance", [])
            ]
            changes.append(PackageChange(**cd))
        groups.append(
            GroupImpact(
                group=gd["group"],
                pipfile_category=gd["pipfile_category"],
                requested=gd["requested"],
                classification=gd["classification"],
                order_changed=gd["order_changed"],
                cosmetic_reasons=gd["cosmetic_reasons"],
                changes=changes,
                affected_targets=gd["affected_targets"],
            )
        )
    report = AdmissionReport(
        schema=report_dict["schema"],
        candidate_digest=report_dict["candidate_digest"],
        baseline_digest=report_dict["baseline_digest"],
        targets=targets,
        requested_groups=report_dict["requested_groups"],
        groups=groups,
        generated_at=report_dict.get("generated_at"),
    )
    decision = AdmissionDecision(**run["decision"])
    print(render_admission_report(report, decision))


def verify_profile(evidence: dict, failures: list[str]) -> None:
    profile = evidence["profile"]
    expected = evidence["profile_data"]["expected"]
    print("\n" + "=" * 78)
    print(f"PROFILE {profile}: {evidence['profile_data']['description']}")
    print(f"workdir: {evidence['root']}")
    print("=" * 78)

    for run in evidence["runs"]:
        print(f"\n--- run {run['step']} (approvals={run['approved_groups']}) -> {run['status']}")
        _print_report(run)

    # Side-effect capture: writes/installs must happen only after the gate.
    blocked_runs = [r for r in evidence["runs"] if r["status"] == "blocked"]
    committed_runs = [r for r in evidence["runs"] if r["status"] == "committed"]
    print("\n--- captured side effects")
    print(f"lock write calls during cycle: {evidence['write_calls']}")
    print(f"sync/install calls: {evidence['sync_calls']} -> {evidence['sync_targets']}")

    if profile == "shared-cross-group":
        if len(blocked_runs) != 1:
            failures.append(f"{profile}: expected exactly one blocked run, got {len(blocked_runs)}")
        first = evidence["runs"][0]
        second = evidence["runs"][1] if len(evidence["runs"]) > 1 else None
        if not first or first["status"] != "blocked" or first["missing"] != ["default"]:
            first_status = first["status"] if first else None
            first_missing = first["missing"] if first else None
            failures.append(
                f"{profile}: first run should block on missing ['default'], "
                f"got {first_status} {first_missing}"
            )
        if second is None or second["status"] != "committed":
            failures.append(f"{profile}: second run should commit, got {second['status'] if second else None}")
        if second and first["candidate_digest"] != second["candidate_digest"]:
            failures.append(f"{profile}: second approval must bind the same candidate digest")
        # The blocked run must not have produced a lock write or sync.
        if evidence["write_calls"] != 1:
            failures.append(f"{profile}: exactly one real lock write expected (after approval), got {evidence['write_calls']}")
        if evidence["sync_calls"] != 1:
            failures.append(f"{profile}: exactly one install/sync call expected after approval, got {evidence['sync_calls']}")
        committed = evidence["committed_lock"]
        default_shared = committed.get("default", {}).get("sharedlib", {})
        dev_shared = committed.get("develop", {}).get("sharedlib", {})
        if default_shared.get("version") != "==2.0.0":
            failures.append(f"{profile}: committed default/sharedlib should be ==2.0.0, got {default_shared.get('version')}")
        if dev_shared.get("version") != "==2.0.0":
            failures.append(f"{profile}: committed develop/sharedlib should be ==2.0.0, got {dev_shared.get('version')}")
        if "3.12" not in str(default_shared.get("markers", "")):
            failures.append(f"{profile}: default/sharedlib entry should carry the py3.12 marker, got {default_shared.get('markers')}")
        default_report = next(g for g in evidence["runs"][0]["report"]["groups"] if g["group"] == "default")
        shared_change = next(c for c in default_report["changes"] if c["name"] == "sharedlib")
        if shared_change["classification"] != "substantive":
            failures.append(f"{profile}: default/sharedlib must be substantive")
        if shared_change["applies_to"] != ["deploy-py312"]:
            failures.append(f"{profile}: default/sharedlib applies_to must be ['deploy-py312'], got {shared_change['applies_to']}")
        sources = [p["source"] for p in shared_change["provenance"]]
        if not any("deployapp" in source for source in sources):
            failures.append(f"{profile}: default/sharedlib provenance must trace via deployapp, got {sources}")
        dev_report = next(g for g in evidence["runs"][0]["report"]["groups"] if g["group"] == "develop")
        dev_shared_change = next(c for c in dev_report["changes"] if c["name"] == "sharedlib")
        dev_sources = [p["source"] for p in dev_shared_change["provenance"]]
        if not any("devtool" in source for source in dev_sources):
            failures.append(f"{profile}: develop/sharedlib provenance must trace via devtool, got {dev_sources}")
        print("\nper-group sources for shared indirect dependency:")
        print("  default/sharedlib:", sources)
        print("  develop/sharedlib:", dev_sources)

    if profile == "dev-only":
        if len(committed_runs) != 1 or blocked_runs:
            failures.append(f"{profile}: single approved run should commit without blocking")
        if evidence["write_calls"] != 1 or evidence["sync_calls"] != 1:
            failures.append(
                f"{profile}: expected one write + one sync, "
                f"got writes={evidence['write_calls']} syncs={evidence['sync_calls']}"
            )
        committed = evidence["committed_lock"]
        if _ver(committed.get("default", {}), "sharedlib") != "==1.4.2":
            failures.append(f"{profile}: default/sharedlib must stay ==1.4.2, got {_ver(committed.get('default', {}), 'sharedlib')}")
        if _ver(committed.get("develop", {}), "devtool") != "==2.0.0":
            failures.append(f"{profile}: develop/devtool must be ==2.0.0")
        if _ver(committed.get("develop", {}), "sharedlib") != "==2.0.0":
            failures.append(f"{profile}: develop/sharedlib must move to ==2.0.0")
        report = evidence["runs"][0]["report"]
        default_group = next(g for g in report["groups"] if g["group"] == "default")
        if default_group["classification"] != "unchanged":
            failures.append(f"{profile}: default group must classify unchanged, got {default_group['classification']}")
        test_group = next(g for g in report["groups"] if g["group"] == "test")
        if test_group["classification"] != "cosmetic-only":
            failures.append(f"{profile}: test group must classify cosmetic-only, got {test_group['classification']}")
        print("\ncommitted versions:")
        for group in ("default", "develop", "test"):
            section = committed.get(group, {})
            print(f"  [{group}] " + ", ".join(f"{name}={entry.get('version')}" for name, entry in sorted(section.items())))

    # Generic expected-group classification check.
    first_report = evidence["runs"][0]["report"]
    for group_name, expectation in expected["groups"].items():
        group = next((g for g in first_report["groups"] if g["group"] == group_name), None)
        if group is None:
            failures.append(f"{profile}: missing report group {group_name}")
            continue
        if group["classification"] != expectation["classification"]:
            failures.append(
                f"{profile}: group {group_name} classification {group['classification']} "
                f"!= expected {expectation['classification']}"
            )
        for pkg in expectation.get("substantive", []):
            change = next((c for c in group["changes"] if c["name"] == pkg), None)
            if change is None or change["classification"] != "substantive":
                failures.append(f"{profile}: expected substantive {group_name}/{pkg}")
        for pkg in expectation.get("cosmetic", []):
            change = next((c for c in group["changes"] if c["name"] == pkg), None)
            if change is None or change["classification"] != "cosmetic":
                failures.append(f"{profile}: expected cosmetic {group_name}/{pkg}")
        for target_name in expectation.get("applies_to", []):
            shared_change = next(c for c in group["changes"] if c["name"] == expectation["substantive"][0])
            if target_name not in shared_change["applies_to"]:
                failures.append(
                    f"{profile}: {group_name}/{expectation['substantive'][0]} missing target {target_name} "
                    f"in applies_to={shared_change['applies_to']}"
                )


def main() -> int:
    profiles = [GRAPH_DIR / "graph_dev_only.json", GRAPH_DIR / "graph_shared.json"]
    failures: list[str] = []
    evidence_all = []
    for profile_path in profiles:
        evidence = execute_cycle(profile_path)
        evidence_all.append(
            {
                "profile": evidence["profile"],
                "root": evidence["root"],
                "runs": [
                    {
                        "step": r["step"],
                        "status": r["status"],
                        "missing": r["missing"],
                        "candidate_digest": r["candidate_digest"],
                    }
                    for r in evidence["runs"]
                ],
                "write_calls": evidence["write_calls"],
                "sync_calls": evidence["sync_calls"],
            }
        )
        verify_profile(evidence, failures)

    print("\n" + "#" * 78)
    print("SCENARIO EVIDENCE SUMMARY")
    print(json.dumps(evidence_all, indent=2, ensure_ascii=False))
    if failures:
        print("\nDEMO FAILED:")
        for failure in failures:
            print(f"  - {failure}")
        return 1
    print("\nAll acceptance expectations passed:")
    print("  * dev-only graph: the same top-level update changes only develop")
    print("  * shared graph: develop approval blocks; adding default approval")
    print("    binds the same candidate digest and commits both group sources")
    print("  * blocked phase performs zero lock writes and zero install calls")
    print("  * marker-gated shared change is attributed to deploy-py312 only")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
