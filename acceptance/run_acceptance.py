"""Acceptance window entrypoint.

Canonical lab invocation (three real writer containers + two independent PGs)::

    python3 .feedback/lab.py --peers 3 --seconds 240 -- \
        python3 acceptance/run_acceptance.py

Dispatch:
* no subcommand / ``peer-main``: each lab peer container runs its role from
  ``LAB_PEER`` -- peer 0 is the cutover orchestrator (schema, barriers, fresh
  recovery reloads, verdict); peers 1/2 run concurrent writer waves and plant
  the fault scenarios.
* ``solo``: single-container debug mode that drives the same peer roles as
  local subprocesses.
* ``peer-role --peer N``: writer container role used by solo.
* ``worker --peer N --wave W``: one concurrent writer load wave.
* ``recover --pass N``: fresh-process reload recovery + report.
* ``fault-a|fault-a2|fault-b|fault-collision``: fault drivers.
"""

from __future__ import annotations

import os
import pathlib
import socket
import subprocess
import sys
import time
from typing import Optional

# Ensure the workspace root (which contains the ``ledger`` package) is importable.
WORKSPACE = pathlib.Path(__file__).resolve().parents[1]
if str(WORKSPACE) not in sys.path:
    sys.path.insert(0, str(WORKSPACE))

from acceptance import harness  # noqa: E402
from acceptance.harness import (  # noqa: E402
    FAULTS_DIR,
    WAVE_BATCHES,
    WORKER_THREADS,
    build_backends,
    ensure_dirs,
    read_json,
    run_worker,
    wait_for_file,
    wait_marker,
    write_json,
    write_marker,
)
from acceptance.faults import FAULT_DRIVERS  # noqa: E402
from acceptance.verify import build_verdict, print_verdict  # noqa: E402
from ledger.recovery import RecoveryService  # noqa: E402

SCRIPT = str(pathlib.Path(__file__).resolve())
FAULT_WAIT_NAMES = ["fault-a", "fault-a2", "fault-b", "collision"]


def log(message: str) -> None:
    print(f"[accept] {message}", flush=True)


def run_subprocess(
    args: list[str],
    *,
    timeout: int = 220,
    env_extra: Optional[dict[str, str]] = None,
) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [sys.executable, SCRIPT, *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
    )


def forward_process(proc: subprocess.CompletedProcess, label: str) -> None:
    if proc.stdout:
        print(f"----- {label} stdout -----", flush=True)
        print(proc.stdout, end="" if proc.stdout.endswith("\n") else "\n", flush=True)
    if proc.stderr:
        print(f"----- {label} stderr -----", file=sys.stderr, flush=True)
        print(proc.stderr, end="" if proc.stderr.endswith("\n") else "\n",
              file=sys.stderr, flush=True)


# ----------------------------------------------------------------- subcommands

def cmd_worker(argv: list[str]) -> int:
    peer = int(_option(argv, "--peer", os.environ.get("LAB_PEER", "0")))
    wave = int(_option(argv, "--wave", "1"))
    batches = int(_option(argv, "--batches", str(WAVE_BATCHES)))
    threads = int(_option(argv, "--threads", str(WORKER_THREADS)))
    stats = run_worker(peer, wave, batches, threads, label=f"worker-p{peer}-w{wave}")
    return 0 if stats["failed"] == 0 and stats["succeeded"] == stats["attempts"] else 1


def cmd_recover(argv: list[str]) -> int:
    ensure_dirs()
    pass_index = int(_option(argv, "--pass", "1"))
    log(f"recovery reload process start (pass {pass_index}) pid={os.getpid()}")
    service = RecoveryService.from_env()
    try:
        report = service.recover(pass_index=pass_index)
    finally:
        service.dispose()
    write_json(f"reports/recovery-pass{pass_index}.json", report.to_dict())
    print(report.summary(), flush=True)
    log(f"recovery pass {pass_index} ok={report.ok}")
    return 0 if report.ok else 2


def cmd_writer_peer(peer: int) -> int:
    ensure_dirs()
    host = socket.gethostname()
    log(f"writer container peer={peer} host={host} pid={os.getpid()} experiment={os.environ.get('LAB_EXPERIMENT')}")
    wait_marker("schema.ready", timeout=120)
    log(f"peer {peer} schema ready; starting wave 1 ({WAVE_BATCHES} batches x {WORKER_THREADS} threads)")
    stats1 = run_worker(peer, 1, WAVE_BATCHES, WORKER_THREADS,
                        label=f"container-p{peer}-w1")
    if stats1["failed"]:
        log(f"peer {peer} wave1 had {stats1['failed']} failures; continuing drill")

    if peer == 1:
        for name in ("fault-a", "fault-a2"):
            log(f"peer {peer} planting {name}")
            proc = run_subprocess([name], timeout=150)
            forward_process(proc, name)
            if proc.returncode != 0:
                write_marker(f"peer{peer}.failed", {"stage": name, "rc": proc.returncode})
                log(f"FATAL: {name} driver exited rc={proc.returncode}")
                return 1
    elif peer == 2:
        for name in ("fault-b", "fault-collision"):
            log(f"peer {peer} planting {name}")
            proc = run_subprocess([name], timeout=150)
            forward_process(proc, name)
            if proc.returncode != 0:
                write_marker(f"peer{peer}.failed", {"stage": name, "rc": proc.returncode})
                log(f"FATAL: {name} driver exited rc={proc.returncode}")
                return 1

    write_marker(f"peer{peer}.ready", {
        "peer": peer, "host": host,
        "wave1_succeeded": stats1["succeeded"], "wave1_attempts": stats1["attempts"],
    })
    log(f"peer {peer} ready marker written; waiting for recovery.done (reload)")
    wait_marker("recovery.done", timeout=200)

    log(f"peer {peer} starting post-reload wave 2 as a fresh worker process")
    proc = run_subprocess(
        ["worker", "--peer", str(peer), "--wave", "2",
         "--batches", str(WAVE_BATCHES), "--threads", str(WORKER_THREADS)],
        timeout=220,
    )
    forward_process(proc, f"peer{peer}-wave2")
    if proc.returncode != 0:
        write_marker(f"peer{peer}.wave2", {"peer": peer, "ok": False})
        write_marker(f"peer{peer}.failed", {"stage": "wave2", "rc": proc.returncode})
        return 1
    write_marker(f"peer{peer}.wave2", {"peer": peer, "ok": True, "host": host})
    log(f"peer {peer} completed both waves and fault duties")
    return 0


def wait_peers_ready(timeout: float = 220.0) -> None:
    """Wait for peer ready markers, failing fast on peer failure markers."""

    deadline = time.monotonic() + timeout
    ready = {1: False, 2: False}
    while time.monotonic() < deadline:
        for peer in (1, 2):
            if not ready[peer] and harness.marker_exists(f"peer{peer}.ready"):
                ready[peer] = True
            failed = harness.state_path(f"markers/peer{peer}.failed.json")
            if failed.is_file():
                payload = read_json(f"markers/peer{peer}.failed.json", default={})
                raise RuntimeError(f"writer peer {peer} failed: {payload}")
        if all(ready.values()):
            return
        time.sleep(0.3)
    raise TimeoutError(f"timed out waiting for peer ready markers: {ready}")


def wait_peers_wave2(timeout: float = 220.0) -> None:
    deadline = time.monotonic() + timeout
    done = {1: False, 2: False}
    while time.monotonic() < deadline:
        for peer in (1, 2):
            if not done[peer] and harness.marker_exists(f"peer{peer}.wave2"):
                done[peer] = True
            failed = harness.state_path(f"markers/peer{peer}.failed.json")
            if failed.is_file():
                payload = read_json(f"markers/peer{peer}.failed.json", default={})
                raise RuntimeError(f"writer peer {peer} failed during wave2: {payload}")
        if all(done.values()):
            return
        time.sleep(0.3)
    raise TimeoutError(f"timed out waiting for peer wave2 markers: {done}")


def cmd_orchestrator(peer_count: int = 3) -> int:
    ensure_dirs()
    started = time.monotonic()
    log(f"orchestrator peer=0 host={socket.gethostname()} pid={os.getpid()} "
        f"experiment={os.environ.get('LAB_EXPERIMENT')} peers={os.environ.get('LAB_PEERS')}")

    old, new = build_backends()
    old.ensure_schema()
    new.ensure_schema()
    write_marker("schema.ready", {
        "old_host": os.environ.get("LAB_OLD_HOST"),
        "new_host": os.environ.get("LAB_NEW_HOST"),
        "old_port": os.environ.get("LAB_OLD_PORT"),
        "new_port": os.environ.get("LAB_NEW_PORT"),
    })
    log("schema ensured on both independent PostgreSQL authorities")

    log("orchestrator running its own wave 1 writer load (peer 0 container)")
    stats0_w1 = run_worker(0, 1, WAVE_BATCHES, WORKER_THREADS, label="orch-p0-w1")
    if stats0_w1["failed"]:
        log(f"orchestrator wave1 failures: {stats0_w1['failed']}")

    log("waiting for writer peers 1 and 2 to finish wave 1 and plant faults")
    wait_peers_ready(timeout=220)
    for name in FAULT_WAIT_NAMES:
        wait_for_file(FAULTS_DIR / f"{name}.json", timeout=120)
    log("all four fault manifests present")

    log("=== RELOAD: fresh recovery process pass 1 (startup reconciliation) ===")
    proc1 = run_subprocess(["recover", "--pass", "1"], timeout=180)
    forward_process(proc1, "recovery-pass1")
    report1 = read_json("reports/recovery-pass1.json")
    if not report1:
        log("FATAL: recovery pass1 report missing")
        return 2
    write_marker("recovery.done", {"pass1_ok": report1.get("ok"),
                                  "pass1_actions": len(report1.get("actions", []))})
    log("recovery.done marker released; post-reload traffic resumes")

    log("orchestrator running post-reload wave 2 as a fresh worker process")
    p0w2 = run_subprocess(
        ["worker", "--peer", "0", "--wave", "2",
         "--batches", str(WAVE_BATCHES), "--threads", str(WORKER_THREADS)],
        timeout=220,
    )
    forward_process(p0w2, "orch-p0-wave2")
    if p0w2.returncode != 0:
        log("WARNING: orchestrator wave2 worker returned nonzero")

    log("waiting for peers 1 and 2 post-reload wave 2 completion")
    wait_peers_wave2(timeout=220)

    log("=== second recovery pass (idempotent reconciliation after live load) ===")
    proc2 = run_subprocess(["recover", "--pass", "2"], timeout=180)
    forward_process(proc2, "recovery-pass2")
    report2 = read_json("reports/recovery-pass2.json")
    if not report2:
        log("FATAL: recovery pass2 report missing")
        return 2

    verdict = build_verdict(old, new, peer_count=peer_count)
    print_verdict(verdict)
    old.dispose()
    new.dispose()
    log(f"orchestrator finished in {time.monotonic() - started:.1f}s verdict_ok={verdict['ok']}")
    return 0 if verdict["ok"] else 1


def cmd_solo() -> int:
    """Debug topology: drive peer roles 1/2 as local subprocesses."""

    ensure_dirs()
    role_procs: list[tuple[int, subprocess.Popen]] = []
    for peer in (1, 2):
        env = os.environ.copy()
        env["LAB_PEER"] = str(peer)
        proc = subprocess.Popen(
            [sys.executable, SCRIPT, "peer-role", "--peer", str(peer)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            env=env,
        )
        role_procs.append((peer, proc))
        log(f"solo spawned peer-role {peer} pid={proc.pid}")

    exit_code = 0
    try:
        exit_code = cmd_orchestrator(peer_count=3)
    except Exception as exc:  # noqa: BLE001
        log(f"solo orchestrator raised: {type(exc).__name__}: {exc}")
        exit_code = 3
    finally:
        for peer, proc in role_procs:
            try:
                out, _ = proc.communicate(timeout=90)
            except subprocess.TimeoutExpired:
                proc.kill()
                out, _ = proc.communicate()
            log(f"solo peer-role {peer} rc={proc.returncode}")
            if out:
                print(f"----- solo peer-role {peer} output tail -----", flush=True)
                print(out[-6000:], flush=True)
    return exit_code


# --------------------------------------------------------------------- parsing

def _option(argv: list[str], name: str, default: str) -> str:
    if name in argv:
        index = argv.index(name)
        if index + 1 < len(argv):
            return argv[index + 1]
    return default


def main(argv: Optional[list[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        role = os.environ.get("LAB_PEER", "0")
        if role == "0":
            return cmd_orchestrator(peer_count=int(os.environ.get("LAB_PEERS", "3") or "3"))
        return cmd_writer_peer(int(role))

    command = argv[0]
    rest = argv[1:]
    if command == "peer-main":
        role = int(os.environ.get("LAB_PEER", "0"))
        if role == 0:
            return cmd_orchestrator(peer_count=int(os.environ.get("LAB_PEERS", "3") or "3"))
        return cmd_writer_peer(role)
    if command == "solo":
        return cmd_solo()
    if command == "peer-role":
        peer = int(_option(rest, "--peer", os.environ.get("LAB_PEER", "1")))
        return cmd_writer_peer(peer)
    if command == "worker":
        return cmd_worker(rest)
    if command == "recover":
        return cmd_recover(rest)
    if command in FAULT_DRIVERS:
        FAULT_DRIVERS[command]()
        return 0
    print(f"unknown command: {command}", file=sys.stderr)
    return 64


if __name__ == "__main__":
    raise SystemExit(main())
