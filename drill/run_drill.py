#!/usr/bin/env python3
"""End-to-end orchestrator for the Celery Beat two-broker cutover drill.

Runs inside the isolated Linux lab fixture (one ``lab.py`` invocation so all
role processes share live state).  Startup order is deliberate:

  proxy -> both workers (wait until their log says "ready.") -> anchor the
  shared grid timetable at t0 = now + 25s -> both Beats (wait for heartbeats)
  -> four concurrent writers -> timeline (cutover marker + precise 500ms
  old-reply pause) -> stop Beats/writers -> drain ledger -> stop workers/proxy
  -> verify and render drill/out/REPORT.md.

Anchoring t0 only after every role is warm keeps measured dispatch latencies
inside the 1s bound even on slow fixture containers.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
import uuid
from pathlib import Path

from drill import config
from drill.ledger import Ledger
from drill.verify import evaluate

_ARTIFACT_FILES = [
    "REPORT.md", "report.json", "slots.csv", "manual.csv", "SUMMARY.txt",
    "state.json", "orchestrator.log", "proxy_stats.json",
    "ledger.sqlite", "ledger.sqlite-wal", "ledger.sqlite-shm",
]


class Drill:
    def __init__(self) -> None:
        self.run_id = time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6]
        self.runtime = Path(os.environ.get("DRILL_RUNTIME")
                             or f"/tmp/drill-{self.run_id}")
        os.environ["DRILL_RUNTIME"] = str(self.runtime)
        self.out = config.OUT_DIR
        self.logs = self.out / "logs"
        (self.runtime / "ready").mkdir(parents=True, exist_ok=True)
        self.children: list[dict] = []
        self.ledger: Ledger | None = None
        self.state: dict = {}
        self._log_fh = None
        self._death_warned: set[str] = set()

    def log_limits(self) -> None:
        try:
            pids_max = Path("/sys/fs/cgroup/pids.max").read_text().strip()
        except OSError:
            try:
                pids_max = Path("/sys/fs/cgroup/pids/pids.max").read_text().strip()
            except OSError:
                pids_max = "unknown"
        try:
            import resource
            nproc = resource.getrlimit(resource.RLIMIT_NPROC)
            nproc_txt = f"soft={nproc[0]} hard={nproc[1]}"
        except Exception:  # noqa: BLE001
            nproc_txt = "unknown"
        self.log(f"container limits: cgroup pids.max={pids_max} RLIMIT_NPROC={nproc_txt}")

    def log(self, message: str) -> None:
        line = f"[{time.strftime('%H:%M:%S')}] {message}"
        print(line, flush=True)
        try:
            if self._log_fh is None:
                self.out.mkdir(parents=True, exist_ok=True)
                self._log_fh = (self.out / "orchestrator.log").open("a", encoding="utf-8")
            self._log_fh.write(line + "\n")
            self._log_fh.flush()
        except Exception:
            pass

    def reset_out_artifacts(self) -> None:
        self.out.mkdir(parents=True, exist_ok=True)
        for name in _ARTIFACT_FILES:
            try:
                (self.out / name).unlink()
            except FileNotFoundError:
                pass
            except OSError:
                pass
        for pattern in ("writer-*.json", "ready-worker-*"):
            for path in self.out.glob(pattern):
                try:
                    path.unlink()
                except OSError:
                    pass
        self.logs.mkdir(parents=True, exist_ok=True)

    # -- process supervision -------------------------------------------------
    def spawn(self, name: str, cmd: list[str], env_extra: dict | None = None,
              log_name: str | None = None) -> subprocess.Popen:
        env = os.environ.copy()
        env.update({
            "DRILL_RUNTIME": str(self.runtime),
            "DRILL_OUT": str(self.out),
            "DRILL_RUN_ID": self.run_id,
            "PYTHONPATH": str(config.REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", ""),
            "PYTHONUNBUFFERED": "1",
        })
        if env_extra:
            env.update(env_extra)
        log_path = self.logs / (log_name or f"{name}.log")
        fh = log_path.open("wb")
        proc = subprocess.Popen(
            cmd, cwd=str(config.REPO_ROOT), env=env,
            stdout=fh, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
            start_new_session=True)
        self.children.append({"name": name, "proc": proc, "fh": fh, "log": log_path})
        self.log(f"spawned {name} pid={proc.pid} log={log_path}")
        return proc

    def alive(self, name: str) -> bool:
        for child in self.children:
            if child["name"] == name:
                return child["proc"].poll() is None
        return False

    def stop_child(self, name: str, grace: float = 12.0) -> None:
        for child in self.children:
            if child["name"] != name:
                continue
            proc = child["proc"]
            if proc.poll() is None:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
                except (ProcessLookupError, PermissionError, OSError):
                    proc.terminate()
                try:
                    proc.wait(timeout=grace)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                    except (ProcessLookupError, OSError):
                        proc.kill()
                    proc.wait(timeout=5)
            try:
                child["fh"].close()
            except OSError:
                pass
            self.log(f"stopped {name} rc={proc.returncode}")

    def stop_all(self) -> None:
        for child in list(reversed(self.children)):
            if child["proc"].poll() is None:
                try:
                    os.killpg(os.getpgid(child["proc"].pid), signal.SIGTERM)
                except (ProcessLookupError, OSError):
                    child["proc"].terminate()
        deadline = time.time() + 15
        for child in self.children:
            try:
                child["proc"].wait(timeout=max(1.0, deadline - time.time()))
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(os.getpgid(child["proc"].pid), signal.SIGKILL)
                except (ProcessLookupError, OSError):
                    child["proc"].kill()
            try:
                child["fh"].close()
            except OSError:
                pass

    def wait_workers_ready(self, timeout: float = 75.0) -> bool:
        roles = ("worker-old", "worker-new")
        ready = {role: False for role in roles}
        deadline = time.time() + timeout
        while time.time() < deadline and not all(ready.values()):
            for role in roles:
                if ready[role]:
                    continue
                marker = self.runtime / "ready" / role
                if marker.exists():
                    ready[role] = True
                    self.log(f"{role} ready marker: {marker.read_text().strip()}")
                    continue
                log_path = self.logs / f"{role}.log"
                try:
                    text = log_path.read_text(encoding="utf-8", errors="replace") if log_path.exists() else ""
                except OSError:
                    text = ""
                if f"{role}@drill ready." in text:
                    ready[role] = True
                    self.log(f"{role} ready (log line)")
                elif not self.alive(role):
                    self.log(f"WARNING: {role} exited early; log tail:\n"
                             + "\n".join(text.splitlines()[-15:]))
                    return False
            if not all(ready.values()):
                time.sleep(0.5)
        self.log(f"worker readiness: {ready}")
        return all(ready.values())

    def wait_heartbeat(self, profile: str, timeout: float = 45.0) -> bool:
        deadline = time.time() + timeout
        while time.time() < deadline:
            age = self.ledger.heartbeat_age_ms(profile) if self.ledger else None
            if age is not None and age < 3000:
                self.log(f"beat-{profile} heartbeat fresh (age={age}ms)")
                return True
            time.sleep(0.5)
        self.log(f"WARNING: beat-{profile} heartbeat not observed")
        return False

    # -- fault control --------------------------------------------------------
    def proxy_control(self, command: str, timeout: float = 5.0) -> str:
        with socket.create_connection(
                (config.PROXY_LISTEN_HOST, config.CONTROL_PORT), timeout=timeout) as sock:
            sock.sendall((command + "\n").encode("ascii"))
            return sock.recv(65536).decode("ascii", "replace").strip()

    def wait_port(self, host: str, port: int, timeout: float = 15.0) -> bool:
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                with socket.create_connection((host, port), timeout=1.0):
                    return True
            except OSError:
                time.sleep(0.2)
        return False

    # -- broker diagnostics ---------------------------------------------------
    def probe_broker(self, host: str, port: int) -> dict:
        info = {"host": host, "port": port, "reachable": False}
        try:
            import redis
            client = redis.Redis(host=host, port=port, socket_timeout=3,
                                 socket_connect_timeout=3)
            server_info = client.info("server")
            info["version"] = server_info.get("redis_version")
            t0 = time.time()
            sec, usec = client.time()
            t1 = time.time()
            server_epoch = sec + usec / 1_000_000
            local_mid = (t0 + t1) / 2
            info["reachable"] = True
            info["clock_offset_ms_local_minus_server"] = int((local_mid - server_epoch) * 1000)
            info["rtt_ms"] = int((t1 - t0) * 1000)
            client.close()
        except Exception as exc:  # noqa: BLE001
            info["error"] = repr(exc)
        return info

    # -- main timeline --------------------------------------------------------
    def run(self) -> int:
        self.reset_out_artifacts()
        self.logs.mkdir(parents=True, exist_ok=True)
        self.log(f"=== drill {self.run_id} start; runtime={self.runtime} out={self.out} ===")
        self.log_limits()

        old_host, old_port = config.old_endpoint()
        new_host, new_port = config.new_endpoint()
        old_diag = self.probe_broker(old_host, old_port)
        new_diag = self.probe_broker(new_host, new_port)
        self.log(f"old broker diag: {json.dumps(old_diag, ensure_ascii=False)}")
        self.log(f"new broker diag: {json.dumps(new_diag, ensure_ascii=False)}")
        if not (old_diag["reachable"] and new_diag["reachable"]):
            self.log("FATAL: one of the provided brokers is unreachable")
            return 2

        self.ledger = Ledger(self.runtime / "ledger.sqlite")
        py = sys.executable
        try:
            # 1) fault proxy in front of the OLD broker ----------------------
            self.spawn("fault-proxy", [
                py, "-m", "drill.fault_proxy",
                "--listen-host", config.PROXY_LISTEN_HOST,
                "--listen-port", str(config.PROXY_LISTEN_PORT),
                "--target-host", old_host, "--target-port", str(old_port),
                "--control-port", str(config.CONTROL_PORT),
                "--runtime", str(self.runtime),
            ])
            if not (self.wait_port(config.PROXY_LISTEN_HOST, config.PROXY_LISTEN_PORT)
                    and self.wait_port(config.PROXY_LISTEN_HOST, config.CONTROL_PORT)):
                self.log("FATAL: fault proxy did not open its ports")
                return 3
            self.log("fault proxy is listening")

            # 2) independent workers, one per broker; wait until warm --------
            self.spawn("worker-old", [
                py, "-m", "celery", "-A", "drill.app_old", "worker",
                "--loglevel=INFO", "--pool=solo",
                "--hostname=worker-old@drill",
                "--without-gossip", "--without-mingle",
            ], env_extra={"DRILL_ROLE": "worker-old"})
            self.spawn("worker-new", [
                py, "-m", "celery", "-A", "drill.app_new", "worker",
                "--loglevel=INFO", "--pool=solo",
                "--hostname=worker-new@drill",
                "--without-gossip", "--without-mingle",
            ], env_extra={"DRILL_ROLE": "worker-new"})
            self.wait_workers_ready(timeout=75)

            # 3) Anchor the effective timetable NOW that roles are warm ------
            t0 = config.align_t0(lead_seconds=25.0)
            cut_epoch = t0 + config.CUT_GRID * config.GRID_SECONDS
            end_epoch = t0 + config.END_GRID * config.GRID_SECONDS
            fault_start = cut_epoch - 0.45
            fault_end = fault_start + config.FAULT_PAUSE_MS / 1000.0

            self.state = {
                "run_id": self.run_id,
                "created_at_ms": config.now_ms(),
                "timezone_local": time.strftime("%Z%z"),
                "grid_seconds": config.GRID_SECONDS,
                "t0": t0,
                "t0_ms": t0 * 1000,
                "cut_grid": config.CUT_GRID,
                "cut_epoch": cut_epoch,
                "cut_epoch_ms": cut_epoch * 1000,
                "end_grid": config.END_GRID,
                "end_epoch": end_epoch,
                "end_epoch_ms": end_epoch * 1000,
                "fault_start_epoch": fault_start,
                "fault_start_ms": int(fault_start * 1000),
                "fault_end_epoch": fault_end,
                "fault_end_ms": int(fault_end * 1000),
                "fault_pause_ms": config.FAULT_PAUSE_MS,
                "offset_ms": config.OFFSET_MS,
                "groups": config.GROUPS,
                "endpoints": {
                    "old": {"host": old_host, "port": old_port, **old_diag},
                    "new": {"host": new_host, "port": new_port, **new_diag},
                    "proxy_listen": f"{config.PROXY_LISTEN_HOST}:{config.PROXY_LISTEN_PORT}",
                    "proxy_control": f"{config.PROXY_LISTEN_HOST}:{config.CONTROL_PORT}",
                },
            }
            config.write_state(self.state)
            self.ledger.event("run-start", "controller",
                              f"run_id={self.run_id} t0={t0} cut={cut_epoch} end={end_epoch}")
            self.log(f"timetable anchored t0={t0} cut={cut_epoch} "
                     f"fault_window=[{fault_start:.3f},{fault_end:.3f}]")

            # 4) independent Beats on the two phases/brokers ------------------
            self.spawn("beat-old", [
                py, "-m", "celery", "-A", "drill.app_old", "beat",
                "--loglevel=INFO",
                "--scheduler=drill.fenced_scheduler.FencedSlotScheduler",
                "--no-enable-remote-control",
            ], env_extra={
                "DRILL_ROLE": "beat-old", "DRILL_PROFILE": "old",
                "DRILL_CLOCK_OFFSET_MS": str(config.OFFSET_MS["old"]),
            })
            self.spawn("beat-new", [
                py, "-m", "celery", "-A", "drill.app_new", "beat",
                "--loglevel=INFO",
                "--scheduler=drill.fenced_scheduler.FencedSlotScheduler",
                "--no-enable-remote-control",
            ], env_extra={
                "DRILL_ROLE": "beat-new", "DRILL_PROFILE": "new",
                "DRILL_CLOCK_OFFSET_MS": str(config.OFFSET_MS["new"]),
            })
            self.wait_heartbeat("old", timeout=45)
            self.wait_heartbeat("new", timeout=45)

            # 5) concurrent manual writers (independent processes) ------------
            self.spawn("writer-old", [
                py, "-m", "drill.manual_writer",
                "--role", "old", "--interval", "2.0",
                "--end-epoch", str(end_epoch), "--count", "90",
            ])
            self.spawn("writer-new", [
                py, "-m", "drill.manual_writer",
                "--role", "new", "--interval", "2.0",
                "--start-epoch", str(cut_epoch - 8),
                "--end-epoch", str(end_epoch), "--count", "90",
            ])
            self.spawn("writer-conc", [
                py, "-m", "drill.manual_writer",
                "--role", "conc", "--threads", "3", "--interval", "2.0",
                "--start-epoch", str(t0 + 2),
                "--end-epoch", str(end_epoch), "--max-total", "90",
            ])
            self.spawn("writer-burst", [
                py, "-m", "drill.manual_writer",
                "--role", "burst", "--count", "16",
                "--at-epoch", str(fault_start + 0.05),
            ])

            # 6) timeline: cutover marker + precise 500ms reply pause --------
            pause_fired = False
            cut_marked = False
            while time.time() < end_epoch + 2:
                now = time.time()
                if not cut_marked and now >= cut_epoch:
                    cut_marked = True
                    self.ledger.event("cutover", "controller",
                                      f"cut boundary reached cut_epoch={cut_epoch}")
                    self.log("cutover boundary reached")
                if not pause_fired and now >= fault_start:
                    pause_fired = True
                    fired_ms = config.now_ms()
                    try:
                        response = self.proxy_control(f"PAUSE {config.FAULT_PAUSE_MS}")
                    except Exception as exc:  # noqa: BLE001
                        response = f"ERR {exc!r}"
                    self.ledger.event(
                        "fault-pause", "controller",
                        f"pause_request_ms={fired_ms} "
                        f"window=[{self.state['fault_start_ms']},"
                        f"{self.state['fault_end_ms']}] response={response[:300]}")
                    self.log(f"FAULT PAUSE requested: {response[:200]}")
                for name in ("fault-proxy", "worker-old", "worker-new",
                             "beat-old", "beat-new"):
                    if not self.alive(name) and name not in self._death_warned:
                        self._death_warned.add(name)
                        self.log(f"WARNING: role {name} exited early "
                                 f"(rc={next(c['proc'].returncode for c in self.children if c['name'] == name)})")
                time.sleep(0.05)

            # 7) handover complete: stop Beats, let writers finish -------------
            self.log("timeline complete; stopping Beats")
            self.stop_child("beat-old", grace=10)
            self.stop_child("beat-new", grace=10)
            for name in ("writer-old", "writer-new", "writer-conc", "writer-burst"):
                proc = next(c["proc"] for c in self.children if c["name"] == name)
                try:
                    proc.wait(timeout=45)
                    self.log(f"{name} exited rc={proc.returncode}")
                except subprocess.TimeoutExpired:
                    self.log(f"{name} did not finish in time; terminating")
                    self.stop_child(name, grace=8)

            # 8) drain all slot + manual results ------------------------------
            expected_keys = {s["slot_key"] for s in config.expected_slots(self.state)}
            drain_deadline = time.time() + 45
            while time.time() < drain_deadline:
                slots = {r["slot_key"]: r for r in self.ledger.all_slots()}
                pending_slots = [k for k in expected_keys
                                 if k not in slots or slots[k]["status"] != "done"]
                manual = self.ledger.all_manual()
                pending_manual = [m["task_id"] for m in manual
                                  if m["status"] in ("submitted", "claimed")]
                if not pending_slots and not pending_manual:
                    self.log(f"drain complete: {len(expected_keys)} slots done, "
                             f"{len(manual)} manual rows settled")
                    break
                time.sleep(1.0)
            else:
                self.log("WARNING: drain deadline reached with pending work")

            # 9) stop workers and proxy ---------------------------------------
            self.stop_child("worker-old", grace=20)
            self.stop_child("worker-new", grace=20)
            try:
                self.proxy_control("SHUTDOWN", timeout=3)
            except OSError:
                pass
            self.stop_child("fault-proxy", grace=8)

            self.ledger.event("run-finish", "controller",
                              f"counts={json.dumps(self.ledger.counts(), ensure_ascii=False)}")
        finally:
            self.stop_all()
            self._persist_artifacts()
            if self.ledger is not None:
                try:
                    self.ledger.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                    self.ledger.close()
                except Exception:
                    pass

        # 10) verify + render report ------------------------------------------
        report = evaluate(self.runtime, self.out)
        summary = (
            f"DRILL_VERDICT={report['verdict']} "
            f"checks={sum(1 for c in report['checks'] if c['ok'])}/{len(report['checks'])} "
            f"slots={report['totals']['slots_done']}/{report['totals']['expected_slots']} "
            f"manual={report['totals']['manual_done']}/{report['totals']['manual_rows']} "
            f"manual_failed={report['totals']['manual_failed']}")
        (self.out / "SUMMARY.txt").write_text(summary + "\n", encoding="utf-8")
        self.log(summary)
        for check in report["checks"]:
            self.log(f"[{'PASS' if check['ok'] else 'FAIL'}] {check['id']}: {check['detail']}")
        return 0 if report["verdict"] == "PASS" else 1

    def _persist_artifacts(self) -> None:
        for name in ("ledger.sqlite", "ledger.sqlite-wal", "ledger.sqlite-shm",
                     "state.json", "proxy_stats.json"):
            src = self.runtime / name
            if src.exists():
                try:
                    shutil.copy2(src, self.out / name)
                except OSError:
                    pass
        for path in self.runtime.glob("writer-*.json"):
            try:
                shutil.copy2(path, self.out / path.name)
            except OSError:
                pass
        for role in ("worker-old", "worker-new"):
            marker = self.runtime / "ready" / role
            if marker.exists():
                (self.out / f"ready-{role}").write_text(marker.read_text(), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-id", default="")
    args = parser.parse_args()
    drill = Drill()
    if args.run_id:
        drill.run_id = args.run_id
    try:
        return drill.run()
    except Exception as exc:  # noqa: BLE001 - always leave a report trail
        import traceback
        traceback.print_exc()
        try:
            drill.log(f"FATAL orchestrator exception: {exc!r}")
            (drill.out / "SUMMARY.txt").write_text(
                f"DRILL_VERDICT=ERROR error={exc!r}\n", encoding="utf-8")
        except Exception:
            pass
        return 4


if __name__ == "__main__":
    raise SystemExit(main())
