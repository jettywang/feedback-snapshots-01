#!/usr/bin/env python3
"""End-to-end demo + verifier for the pytest evidence-retention scheme.

This script is the single entry point promised by the task:

1. Creates an INDEPENDENT temp tree under ``$TMPDIR/pytest-retention-demo/``
   (``--tree`` overrides).
2. Seeds ``N`` old finished history session directories and starts a long-lived
   third-party "active job" holder that keeps a flock on its session dir.
3. Starts TWO local pytest collection processes against the same retention
   root:
     - owner-A runs ``test_job_owner.py`` (setup/call/teardown failures + a
       passing test + a marker-synced observation test);
     - peer-B runs ``test_job_peer.py`` (marker-synced active directory that
       blocks until A's session-exit prune is published).
   Synchronization is driven entirely by ``@pytest.mark.sync_point`` tests and
   atomic JSON barrier files under ``<tree>/sync``.
4. Verifies the final state of the three witness directories:
     - teardown-failure case dir  -> retained with evidence + holder note;
     - normal-completed case dir  -> reclaimed;
     - other active process dirs  -> untouched by A's concurrent prune
       (flock/ownership protection + cap still enforced on old history).
5. Writes ``verification-report.json`` into the temp tree and copies the
   report + pytest logs to ``retention_demo/artifacts/``.

Exit code 0 means every check passed.
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DEMO_DIR = Path(__file__).resolve().parent
RETENTION_DIR = DEMO_DIR.parent
SRC_DIR = RETENTION_DIR / "src"
DEMO_PROJECT = RETENTION_DIR / "demo_project"
ARTIFACTS_DIR = RETENTION_DIR / "artifacts"

sys.path.insert(0, str(SRC_DIR))
from pytest_retention import core  # noqa: E402


@dataclass
class Check:
    name: str
    ok: bool
    detail: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {"check": self.name, "ok": self.ok, "detail": self.detail}


def default_python() -> str:
    env_py = os.environ.get("RETENTION_DEMO_PYTHON")
    if env_py and Path(env_py).exists():
        return env_py
    try:
        import pytest  # noqa: F401

        return sys.executable
    except ImportError:
        pass
    venv_py = RETENTION_DIR.parent / ".venv" / "bin" / "python"
    if venv_py.exists():
        return str(venv_py)
    return shutil.which("python3") or sys.executable


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 16), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def seed_history(root: core.RetentionRoot, count: int) -> list[str]:
    """Create ``count`` old, finished, current-user-owned history sessions."""
    true_bin = shutil.which("true") or "/usr/bin/true"
    true_proc = subprocess.Popen([true_bin])
    dead_pid = true_proc.pid
    true_proc.wait()

    ids: list[str] = []
    base_epoch = 1_700_000_000.0
    for index in range(count):
        session_id = f"hist-{index:03d}-seed"
        path = root.sessions_dir / session_id
        (path / "cases").mkdir(parents=True, exist_ok=True)
        owner = {
            "session_id": session_id,
            "job_id": f"past-regression-job-{index:03d}",
            "holder": f"past-holder-{index:03d}",
            "os_user": getpass.getuser(),
            "uid": os.getuid(),
            "pid": dead_pid,
            "ppid": 1,
            "hostname": socket.gethostname(),
            "started_at": core.utc_now_iso(),
            "started_epoch": base_epoch + index * 60,
            "seed_history": True,
        }
        core.write_json_atomic(path / core.OWNER_FILENAME, owner)
        (path / core.LOCK_FILENAME).touch()  # never flock-held
        (path / "cases" / "old-workspace.txt").write_text(
            f"seeded historical evidence from job {index}\n", encoding="utf-8"
        )
        core.write_json_atomic(path / core.MANIFEST_FILENAME, {
            "session_id": session_id,
            "finalized_at": core.utc_now_iso(),
            "seed_history": True,
            "counts": {"cases_total": 1, "cases_kept": 0, "cases_removed": 1},
            "cases": [],
            "session_dir_retained": False,
        })
        ids.append(session_id)
    return ids


def build_env(tree: Path, role: str, job_id: str, holder: str,
              finish_signal: Path | None, max_sessions: int) -> dict[str, str]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(SRC_DIR) + os.pathsep + env.get("PYTHONPATH", "")
    env["PYTHONUNBUFFERED"] = "1"
    env["PYTEST_RETENTION_ROOT"] = str(tree / "retention-root")
    env["PYTEST_RETENTION_MAX_SESSIONS"] = str(max_sessions)
    env["PYTEST_RETENTION_POLICY"] = "failed"
    env["PYTEST_RETENTION_SYNC_DIR"] = str(tree / "sync")
    env["RETENTION_DEMO_ROLE"] = role
    env["BUILD_JOB_ID"] = job_id
    env["RETENTION_HOLDER"] = holder
    env["RETENTION_SYNC_TIMEOUT"] = "120"
    if finish_signal is not None:
        env["PYTEST_RETENTION_FINISH_SIGNAL"] = str(finish_signal)
    return env


PYTEST_CMD_TAIL = [
    "-v", "--tb=short",
    "--config-file", str(DEMO_PROJECT / "pytest.ini"),
    "-o", "addopts=",
    "-p", "no:cacheprovider",
    "-p", "no:hypothesispytest",
]


def spawn_pytest(python: str, test_file: str, log_handle: Any,
                 env: dict[str, str]) -> subprocess.Popen:
    cmd = [python, "-m", "pytest", test_file, *PYTEST_CMD_TAIL]
    return subprocess.Popen(
        cmd, cwd=str(DEMO_PROJECT), env=env,
        stdout=log_handle, stderr=subprocess.STDOUT,
    )


def find_case_summary(manifest: dict[str, Any], nodeid_fragment: str) -> dict[str, Any] | None:
    for case in manifest.get("cases", []):
        if nodeid_fragment in case["nodeid"]:
            return case
    return None


def verify(tree: Path, args: argparse.Namespace, owner_job: str,
          other_info: dict[str, Any], owner_rc: int, peer_rc: int,
          owner_log: Path, peer_log: Path) -> list[Check]:
    checks: list[Check] = []
    root = core.RetentionRoot(tree / "retention-root", max_sessions=args.max_sessions)
    sync_dir = tree / "sync"

    def add(name: str, ok: bool, detail: str = "") -> None:
        checks.append(Check(name, bool(ok), detail))

    # --- process exit expectations ---------------------------------------
    add("owner-A pytest exits with failure code 1 (injected failures)",
        owner_rc == 1, f"owner rc={owner_rc} (log: {owner_log})")
    add("peer-B pytest exits with code 0 (all its tests pass)",
        peer_rc == 0, f"peer rc={peer_rc} (log: {peer_log})")

    # --- synchronization artifacts ---------------------------------------
    b_active_path = sync_dir / "b.active.json"
    b_survived_path = sync_dir / "b.survived.json"
    a_observed_path = sync_dir / "a.observed.json"
    signal_path = sync_dir / "a.prune-done.json"
    for label, path in (("b.active marker signal", b_active_path),
                        ("b.survived checkpoint", b_survived_path),
                        ("a.observed peer inspection", a_observed_path),
                        ("a.prune-done finish signal", signal_path)):
        add(f"sync artifact present: {label}", path.is_file(), str(path))

    b_active = load_json(b_active_path) if b_active_path.is_file() else {}
    b_survived = load_json(b_survived_path) if b_survived_path.is_file() else {}
    a_signal = load_json(signal_path) if signal_path.is_file() else {}
    prune = a_signal.get("prune", {})

    # --- cap enforcement math at A's session-exit prune ------------------
    expected_total = args.seed_history + 3  # seeds + A + B + third-party holder
    add("A prune saw seed history + A + B + active holder sessions",
        prune.get("total_before") == expected_total,
        f"total_before={prune.get('total_before')} expected={expected_total}")
    add("A prune honored the history cap",
        prune.get("cap") == args.max_sessions and prune.get("cap_reachable") is True,
        f"cap={prune.get('cap')} cap_reachable={prune.get('cap_reachable')}")
    # protected count = 3 (A self lock, B lock, third-party holder lock);
    # need_remove = total - cap; oldest eligible seeds are evicted first.
    need_remove = max(0, expected_total - args.max_sessions)
    expected_removed = [f"hist-{i:03d}-seed" for i in range(min(need_remove, args.seed_history))]
    actual_removed = [item["session_id"] for item in prune.get("removed", [])]
    add("cap evicted the oldest eligible history directories first",
        actual_removed == expected_removed,
        f"removed={actual_removed} expected={expected_removed}")

    # --- final tree state: history cap + witnesses --------------------------------
    session_dirs = sorted(p.name for p in root.sessions_dir.iterdir() if p.is_dir())
    add("remaining session directory count is within the cap",
        len(session_dirs) <= args.max_sessions,
        f"remaining={session_dirs} (cap={args.max_sessions})")
    for sid in expected_removed:
        add(f"evicted history directory absent: {sid}",
            not (root.sessions_dir / sid).exists())
    surviving_seed_ids = [
        f"hist-{i:03d}-seed" for i in range(len(expected_removed), args.seed_history)
    ]
    for sid in surviving_seed_ids:
        add(f"newest eligible history directory retained: {sid}",
            (root.sessions_dir / sid).is_dir())

    # --- witness 1: teardown-failure directory retained for the holder ---
    owner_session_dir = Path(a_signal.get("session_dir", ""))
    add("owner-A session directory retained", owner_session_dir.is_dir(),
        str(owner_session_dir))
    manifest_path = owner_session_dir / core.MANIFEST_FILENAME
    manifest = load_json(manifest_path) if manifest_path.is_file() else {}
    add("owner-A manifest written", bool(manifest), str(manifest_path))

    witness_specs = [
        ("teardown-failure", "test_teardown_phase_failure_is_retained",
         "failure_in_teardown", "teardown-evidence.txt", "failure-teardown.txt"),
        ("setup-failure", "test_setup_phase_failure_is_retained",
         "failure_in_setup", "setup-evidence.txt", "failure-setup.txt"),
        ("call-failure", "test_call_phase_failure_is_retained",
         "failure_in_call", "call-evidence/payload.log", "failure-call.txt"),
    ]
    for label, node_fragment, expected_reason, evidence_rel, trace_rel in witness_specs:
        case = find_case_summary(manifest, node_fragment)
        add(f"{label}: case recorded as keep/{expected_reason}",
            case is not None and case.get("decision") == "keep"
            and case.get("reason") == expected_reason
            and not case.get("removed"),
            json.dumps(case, ensure_ascii=False) if case else "case missing from manifest")
        if case:
            case_dir = Path(case["case_dir"])
            decision_path = case_dir / core.DECISION_FILENAME
            keep_note = case_dir / core.KEEP_FILENAME
            evidence = case_dir / evidence_rel
            trace = case_dir / trace_rel
            add(f"{label}: directory and evidence survive",
                case_dir.is_dir() and evidence.is_file() and trace.is_file(),
                f"case_dir={case_dir}")
            add(f"{label}: decision.json attributes evidence to current job holder",
                decision_path.is_file()
                and load_json(decision_path).get("job_id") == owner_job
                and load_json(decision_path).get("holder") == "job-owner-oncall",
                str(decision_path))
            add(f"{label}: KEEP.txt hand-off note names the job holder",
                keep_note.is_file() and owner_job in keep_note.read_text(encoding="utf-8")
                and "job-owner-oncall" in keep_note.read_text(encoding="utf-8"),
                str(keep_note))

    # --- witness 2: normal completed directory reclaimed ------------------
    normal_case = find_case_summary(manifest, "test_normal_completed_dir_is_reclaimed")
    add("normal-passing case recorded as removed",
        normal_case is not None and normal_case.get("decision") == "remove"
        and normal_case.get("removed") is True,
        json.dumps(normal_case, ensure_ascii=False) if normal_case else "missing")
    if normal_case:
        add("normal-completed case directory no longer exists",
            not Path(normal_case["case_dir"]).exists(),
            normal_case["case_dir"])

    # --- witness 3a: peer-B active directory was protected during A prune ---
    peer_session_id = b_active.get("session_id", "")
    protected_ids = {item.get("session_id") for item in prune.get("protected", [])}
    add("A prune report lists peer-B session as protected",
        bool(peer_session_id) and peer_session_id in protected_ids,
        f"peer={peer_session_id} protected={sorted(protected_ids)}")
    peer_protection = next(
        (item for item in prune.get("protected", []) if item.get("session_id") == peer_session_id),
        {},
    )
    add("peer-B protection reason is active_lock",
        "active_lock" in peer_protection.get("reasons", []),
        json.dumps(peer_protection, ensure_ascii=False))
    add("peer-B sentinel checksum unchanged across A's prune",
        b_survived.get("sentinel_sha256_before") == b_active.get("sentinel_sha256")
        == b_survived.get("sentinel_sha256_after"),
        f"active={b_active.get('sentinel_sha256')} survived={b_survived.get('sentinel_sha256')}")
    add("peer-B self-reported its session protected by A",
        peer_session_id in b_survived.get("protected_session_ids", []),
        json.dumps(b_survived, ensure_ascii=False)[:400])
    add("peer-B clean session self-reclaimed after successful run",
        bool(b_active) and not Path(b_active["session_dir"]).exists(),
        b_active.get("session_dir", ""))
    if a_observed_path.is_file():
        observed = load_json(a_observed_path)
        add("A observed B's live sentinel with matching checksum",
            observed.get("peer_sentinel_sha256") == b_active.get("sentinel_sha256"),
            json.dumps(observed, ensure_ascii=False)[:300])

    # --- witness 3b: third-party active holder directory stays in final tree ---
    other_dir = Path(other_info.get("session_dir", ""))
    other_sentinel = Path(other_info.get("sentinel", ""))
    add("other active-process session directory exists at verification",
        other_dir.is_dir(), str(other_dir))
    add("other active-process sentinel intact (checksum matches creation)",
        other_sentinel.is_file() and file_sha256(other_sentinel) == other_info.get("sha256"),
        str(other_sentinel))
    if other_dir.is_dir():
        classification = root.classify_session(other_dir)
        add("classifier marks other directory active via held flock",
            classification["active"] and classification["lock_held"]
            and classification["protected"],
            json.dumps({k: classification[k] for k in
                        ("active", "lock_held", "protected", "protect_reasons",
                         "owned_by_current_user")}, ensure_ascii=False))
    add("A prune report lists the third-party active holder as protected",
        other_info.get("session_id") in protected_ids,
        f"other={other_info.get('session_id')} protected={sorted(protected_ids)}")

    # --- audit log + plugin terminal summary ------------------------------
    prune_log = root.root / core.PRUNE_LOG_FILENAME
    add("prune audit log records removals",
        prune_log.is_file() and "prune_remove" in prune_log.read_text(encoding="utf-8"),
        str(prune_log))
    owner_log_text = owner_log.read_text(encoding="utf-8", errors="replace") if owner_log.is_file() else ""
    peer_log_text = peer_log.read_text(encoding="utf-8", errors="replace") if peer_log.is_file() else ""
    add("owner pytest log shows retention summary (3 kept, 2 removed cases)",
        "[retention] session=" in owner_log_text and "cases kept=3" in owner_log_text
        and "removed=2" in owner_log_text,
        "see owner.log")
    add("peer pytest log shows retention summary (0 kept, 1 removed case)",
        "[retention] session=" in peer_log_text and "cases kept=0" in peer_log_text
        and "removed=1" in peer_log_text,
        "see peer.log")

    return checks


def render_report(tree: Path, checks: list[Check], extra: dict[str, Any]) -> dict[str, Any]:
    passed = sum(1 for check in checks if check.ok)
    report = {
        "demo": "pytest-evidence-retention",
        "at": core.utc_now_iso(),
        "tree": str(tree),
        "summary": {"total": len(checks), "passed": passed,
                    "failed": len(checks) - passed, "success": passed == len(checks)},
        "checks": [check.as_dict() for check in checks],
        **extra,
    }
    core.write_json_atomic(tree / "verification-report.json", report)
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    core.write_json_atomic(ARTIFACTS_DIR / "demo-report.json", report)
    return report


def print_human_report(report: dict[str, Any]) -> None:
    print("\n" + "=" * 72)
    print("pytest 证据保留演示 · 核对结果")
    print(f"独立临时树: {report['tree']}")
    print("-" * 72)
    for check in report["checks"]:
        mark = "[PASS]" if check["ok"] else "[FAIL]"
        print(f"{mark} {check['check']}")
        if not check["ok"] and check["detail"]:
            print(f"       └─ {check['detail']}")
    print("-" * 72)
    summary = report["summary"]
    print(f"合计 {summary['total']} 项，通过 {summary['passed']}，失败 {summary['failed']}")
    print("演示结论:", "全部核对通过 ✅" if summary["success"] else "存在未通过项 ❌")
    print("=" * 72)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tree", default=None,
                        help="Independent temp tree (default: $TMPDIR/pytest-retention-demo/<run>)")
    parser.add_argument("--max-sessions", type=int, default=4)
    parser.add_argument("--seed-history", type=int, default=6)
    parser.add_argument("--timeout", type=float, default=240.0)
    parser.add_argument("--python", default=None, help="Python interpreter for pytest children")
    args = parser.parse_args(argv)

    python = args.python or default_python()
    timestamp = time.strftime("%Y%m%dT%H%M%S")
    tree = Path(args.tree) if args.tree else (
        Path(os.environ.get("TMPDIR") or "/tmp") / "pytest-retention-demo"
        / f"run-{timestamp}-{os.getpid()}"
    )
    (tree / "logs").mkdir(parents=True, exist_ok=True)
    sync_dir = tree / "sync"
    sync_dir.mkdir(parents=True, exist_ok=True)
    retention_root = core.RetentionRoot(tree / "retention-root",
                                        max_sessions=args.max_sessions)

    run_id = f"{timestamp}-{os.getpid()}"
    owner_job = f"owner-regression-job-{run_id}"
    peer_job = f"peer-collection-job-{run_id}"
    other_job = f"other-active-job-{run_id}"

    print(f"[demo] python={python}")
    print(f"[demo] independent tree: {tree}")
    print(f"[demo] retention root : {retention_root.root}")

    seed_history(retention_root, args.seed_history)
    print(f"[demo] seeded {args.seed_history} old finished history sessions "
          f"(cap={args.max_sessions})")

    # Third-party active process holding a flock on its own session dir.
    holder_env = os.environ.copy()
    holder_env["PYTHONPATH"] = str(SRC_DIR) + os.pathsep + holder_env.get("PYTHONPATH", "")
    holder_proc = subprocess.Popen(
        [python, str(DEMO_DIR / "active_holder.py"),
         str(retention_root.root), other_job, "900"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=holder_env,
    )
    holder_line = holder_proc.stdout.readline() if holder_proc.stdout else ""
    try:
        other_info = json.loads(holder_line)
    except json.JSONDecodeError:
        holder_proc.kill()
        print(f"[demo] active holder failed to start:\n{holder_line}")
        return 2
    print(f"[demo] active third-party holder pid={other_info['pid']} "
          f"session={other_info['session_id']}")

    owner_log = tree / "logs" / "owner.log"
    peer_log = tree / "logs" / "peer.log"
    owner_env = build_env(tree, "owner", owner_job, "job-owner-oncall",
                          sync_dir / "a.prune-done.json", args.max_sessions)
    peer_env = build_env(tree, "peer", peer_job, "peer-job-oncall",
                         None, args.max_sessions)

    # Start peer-B first so it is already parked in its marker barrier when
    # owner-A reaches the observation test; start A half a second later.
    # Both are real concurrent local pytest collection processes.
    peer_log_handle = peer_log.open("w", encoding="utf-8")
    owner_log_handle = owner_log.open("w", encoding="utf-8")
    peer_proc = spawn_pytest(python, "test_job_peer.py", peer_log_handle, peer_env)
    time.sleep(0.5)
    owner_proc = spawn_pytest(python, "test_job_owner.py", owner_log_handle, owner_env)
    print("[demo] two pytest collection processes started (owner-A + peer-B)")

    owner_rc = peer_rc = -999
    try:
        owner_rc = owner_proc.wait(timeout=args.timeout)
    except subprocess.TimeoutExpired:
        owner_proc.kill()
        owner_rc = -1
        print("[demo] owner-A timed out; killed")
    try:
        peer_rc = peer_proc.wait(timeout=args.timeout)
    except subprocess.TimeoutExpired:
        peer_proc.kill()
        peer_rc = -1
        print("[demo] peer-B timed out; killed")
    finally:
        owner_log_handle.close()
        peer_log_handle.close()

    print(f"[demo] owner-A rc={owner_rc}, peer-B rc={peer_rc}")

    try:
        checks = verify(tree, args, owner_job, other_info, owner_rc, peer_rc,
                        owner_log, peer_log)
        report = render_report(tree, checks, extra={
            "owner_job_id": owner_job,
            "peer_job_id": peer_job,
            "other_job_id": other_job,
            "python": python,
            "owner_rc": owner_rc,
            "peer_rc": peer_rc,
            "other_holder_pid": other_info.get("pid"),
        })
        print_human_report(report)

        # Preserve logs and a tree listing in the delivered artifacts dir.
        ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
        shutil.copy2(owner_log, ARTIFACTS_DIR / "owner.log")
        shutil.copy2(peer_log, ARTIFACTS_DIR / "peer.log")
        listing = tree / "tree-listing.txt"
        listing.write_text(
            "\n".join(
                str(path.relative_to(tree))
                for path in sorted(tree.rglob("*"))
            ),
            encoding="utf-8",
        )
        shutil.copy2(listing, ARTIFACTS_DIR / "tree-listing.txt")
        shutil.copy2(tree / "verification-report.json",
                     ARTIFACTS_DIR / "verification-report.json")
        print(f"[demo] artifacts copied to {ARTIFACTS_DIR}")
        return 0 if report["summary"]["success"] else 1
    finally:
        holder_proc.terminate()
        try:
            holder_proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            holder_proc.kill()
            holder_proc.wait()
        try:
            holder_proc.stdout.close()
        except Exception:
            pass


if __name__ == "__main__":
    raise SystemExit(main())
