"""End-to-end acceptance drill for SS-261208-T14.

Runs in ONE lab invocation against the freshly provisioned old/new PostgreSQL
pair and keeps three independent long-lived processes alive for the whole
exercise:

  * broker   - notification ingress with a durable queue (port 18081);
  * consumer - independent notification consumer + cross-DB outbox relay;
  * writer   - the Django write service over HTTP (port 18082), restarted once
                as the controlled service reload around the authority cutover.

Workload mixes inner savepoint rollbacks, duplicate submission credentials and
one persistence op immediately before/after the reload. Finally it reconciles
actual rows in both PostgreSQL databases with the consumer ledger and checks
the P99 latency budget against a no-cutover baseline.
"""
import argparse
import json
import os
import platform
import signal
import subprocess
import sys
import time
from pathlib import Path

from .bootstrap import setup_django
from .httpio import request_json, wait_health
from .ledger import NotificationLedger, latency_summary
from .loadgen import Expectations, run_phase
from .paths import RunPaths
from .reconcile import reconcile
from . import service

CUTOVER_DIR = Path(__file__).resolve().parents[1]
ENTRY_SCRIPTS = {
    "broker": CUTOVER_DIR / "run_broker.py",
    "consumer": CUTOVER_DIR / "run_consumer.py",
    "writer": CUTOVER_DIR / "run_writer.py",
}


class ProcessSupervisor:
    def __init__(self, paths):
        self.paths = paths
        self.processes = {}
        self.log_handles = {}

    def start(self, name, append_log=False):
        script = ENTRY_SCRIPTS[name]
        log_path = self.paths.logs / f"{name}.log"
        mode = "a" if append_log and log_path.exists() else "w"
        handle = log_path.open(mode, encoding="utf-8")
        self.log_handles[name] = handle
        env = os.environ.copy()
        env.setdefault("PYTHONUNBUFFERED", "1")
        proc = subprocess.Popen(
            [sys.executable, str(script), "--run-dir", str(self.paths.dir)],
            stdout=handle, stderr=subprocess.STDOUT, cwd=str(CUTOVER_DIR),
            env=env, start_new_session=True,
        )
        self.processes[name] = proc
        print(f"[drill] started {name} pid={proc.pid} log={log_path}", flush=True)
        return proc

    def stop(self, name, timeout=8.0):
        proc = self.processes.get(name)
        if proc is None or proc.poll() is not None:
            return
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except ProcessLookupError:
            return
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and proc.poll() is None:
            time.sleep(0.1)
        if proc.poll() is None:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait(timeout=5)
        print(f"[drill] stopped {name} rc={proc.returncode}", flush=True)

    def alive(self, name):
        proc = self.processes.get(name)
        return proc is not None and proc.poll() is None

    def stop_all(self):
        for name in list(self.processes):
            self.stop(name)
        for handle in self.log_handles.values():
            with _suppress():
                handle.close()


class _suppress:
    def __enter__(self):
        return None

    def __exit__(self, *exc):
        return True


def env_snapshot():
    info = {
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "django": None,
        "django_file": None,
        "psycopg": None,
        "lab_old_host": os.environ.get("LAB_OLD_HOST"),
        "lab_new_host": os.environ.get("LAB_NEW_HOST"),
        "lab_old_port": os.environ.get("LAB_OLD_PORT"),
        "lab_new_port": os.environ.get("LAB_NEW_PORT"),
        "lab_db": os.environ.get("LAB_DB"),
        "lab_experiment": os.environ.get("LAB_EXPERIMENT"),
        "pid": os.getpid(),
    }
    try:
        import django

        info["django"] = django.get_version()
        info["django_file"] = django.__file__
    except Exception as exc:  # noqa: BLE001
        info["django_error"] = str(exc)
    try:
        import psycopg

        info["psycopg"] = psycopg.__version__
    except Exception as exc:  # noqa: BLE001
        info["psycopg_error"] = str(exc)
    return info


def wait_for_delivery(ledger, run_id, expectations, timeout=45.0):
    deadline = time.monotonic() + timeout
    last_missing = None
    while time.monotonic() < deadline:
        notified = {row["credential"] for row in ledger.rows(run_id=run_id)}
        missing = [c for c in expectations.committed if c not in notified]
        if not missing:
            return True, []
        last_missing = missing
        time.sleep(0.25)
    return False, last_missing or []


def phase_latency(ledger, run_id, phase, source=None):
    samples = []
    for row in ledger.rows(run_id=run_id):
        if row["phase"] != phase or row["latency_ms"] is None:
            continue
        if source is not None and row["source"] != source:
            continue
        samples.append(row["latency_ms"])
    return latency_summary(samples)


def post_event(url, payload, timeout=20):
    status, body = request_json("POST", url + "/events", payload=payload,
                                timeout=timeout)
    if status != 200 or not body.get("ok"):
        raise RuntimeError(f"writer event failed status={status} body={body}")
    return body


def run(args):
    paths = RunPaths(root=args.run_root)
    paths.dir.mkdir(parents=True, exist_ok=True)
    paths.write_authority("old")
    run_id = paths.run_id
    paths.run_config_path.write_text(json.dumps({
        "run_id": run_id, "args": vars(args),
        "env": {k: v for k, v in os.environ.items() if k.startswith("LAB_")},
    }, ensure_ascii=False, indent=2), encoding="utf-8")

    print("=" * 78)
    print(f"[T14] cutover notification drill run_id={run_id}")
    print(f"[T14] run dir: {paths.dir}")
    print(f"[T14] environment: {json.dumps(env_snapshot(), ensure_ascii=False)}")
    print("=" * 78, flush=True)

    setup_django()
    provision = service.provision_schema()
    print(f"[T14] schema provisioned on both sides: {json.dumps(provision)}",
          flush=True)

    expectations = Expectations(run_id)
    supervisor = ProcessSupervisor(paths)
    phase_stats = []
    report_lines = []

    def log(line=""):
        print(line, flush=True)
        report_lines.append(line)

    verdict = {"run_id": run_id, "env": env_snapshot(), "phases": {}}
    hard_failures = []

    try:
        # ---- topology: broker, consumer, writer all long-lived -------------
        supervisor.start("broker")
        wait_health(paths.broker_url, timeout=20)
        log("[T14] broker healthy")

        supervisor.start("consumer")
        consumer_ready_deadline = time.monotonic() + 25
        while time.monotonic() < consumer_ready_deadline:
            if paths.consumer_ready.exists():
                break
            if not supervisor.alive("consumer"):
                raise RuntimeError("consumer process exited early")
            time.sleep(0.2)
        else:
            raise RuntimeError("consumer did not become ready")
        log("[T14] consumer ready (queue tail + cross-DB outbox scan)")

        ledger = NotificationLedger(paths.ledger_db)

        supervisor.start("writer")
        wait_health(paths.writer_url, timeout=25)
        log(f"[T14] writer healthy authority={paths.read_authority()}")
        verdict["topology"] = {
            "broker_pid": supervisor.processes["broker"].pid,
            "consumer_pid": supervisor.processes["consumer"].pid,
            "writer_pid_before_reload": supervisor.processes["writer"].pid,
            "ports": {"broker": paths.broker_port, "writer": paths.writer_port},
        }

        # ---- phase 0: direct Django core savepoint/alias probe -------------
        core = service.core_savepoint_probe()
        log(f"[T14] core on_commit savepoint isolation probe: {core}")
        verdict["core_probe"] = core

        # ---- phase 1: reproduce the original buggy inline wiring -----------
        naive = service.naive_inline_notification_repro(run_id, count=6)
        log(f"[T14] naive buggy-wiring reproduction: "
            f"{naive['false_notification_count']} false notifications for "
            f"rolled-back segments (rows absent)")
        verdict["naive_reproduction"] = {
            "false_notification_count": naive["false_notification_count"]
        }
        if naive["false_notification_count"] != 6:
            hard_failures.append("naive reproduction did not show the defect")

        # ---- phase 2: baseline (no cutover), authority=old ------------------
        paths.write_authority("old")
        request_json("POST", paths.writer_url + "/authority",
                     payload={"authority": "old"}, timeout=10)
        log(f"[T14] BASELINE phase: {args.base_seconds}s mixed load on old-only")
        base_stats = run_phase(
            paths.writer_url, run_id, "baseline", "baseline",
            seconds=args.base_seconds, concurrency=args.concurrency,
            seed=101, expectations=expectations, rate_per_sec=args.rate,
        )
        phase_stats.append(base_stats)
        ok, missing = wait_for_delivery(ledger, run_id, expectations, timeout=30)
        if not ok:
            hard_failures.append(f"baseline delivery timeout missing={missing[:5]}")
        base_lat = phase_latency(ledger, run_id, "baseline")
        base_lat_queue = phase_latency(ledger, run_id, "baseline", source="queue")
        log(f"[T14] baseline requests={base_stats.logical_requests} "
            f"attempts={base_stats.http_attempts} "
            f"failures={len(base_stats.business_failures)} "
            f"replays={base_stats.replay_responses} latency={base_lat}")
        verdict["phases"]["baseline"] = {
            "stats": _stats_dict(base_stats), "latency": base_lat,
            "latency_queue_only": base_lat_queue,
        }

        # ---- phase 3: cutover with one real writer reload ------------------
        log("[T14] CUTOVER phase: old-side load, then reload+switch to new")
        # One persistence operation BEFORE the reload, on the old authority.
        before = post_event(paths.writer_url, {
            "run_id": run_id, "credential": f"{run_id}-reload-before",
            "kind": "reload_before", "phase": "cutover", "alias": "old",
            "payload": {"milestone": "before-reload"},
        })
        expectations.add_committed(
            before["credential"], before["alias"], "reload_before", "cutover",
            before["event_id"], origin="milestone")
        log(f"[T14] reload-before persisted: {before['credential']} @ {before['alias']}")

        cut_old = run_phase(
            paths.writer_url, run_id, "cutover_old", "cutover",
            seconds=args.cut_window_seconds, concurrency=args.concurrency,
            seed=202, expectations=expectations, rate_per_sec=args.rate,
        )
        phase_stats.append(cut_old)
        log(f"[T14] cutover/old window requests={cut_old.logical_requests} "
            f"failures={len(cut_old.business_failures)}")

        # Controlled service reload = restart the independent writer process;
        # simultaneously move authority to the new database. Broker/consumer
        # are never restarted, so the notification pipeline stays continuous.
        supervisor.stop("writer")
        paths.write_authority("new")
        supervisor.start("writer", append_log=True)
        wait_health(paths.writer_url, timeout=25)
        writer_pid_after = supervisor.processes["writer"].pid
        verdict["topology"]["writer_pid_after_reload"] = writer_pid_after
        log(f"[T14] writer reloaded pid={writer_pid_after} authority=new "
            f"(broker/consumer still running)")

        after = post_event(paths.writer_url, {
            "run_id": run_id, "credential": f"{run_id}-reload-after",
            "kind": "reload_after", "phase": "cutover", "alias": "new",
            "payload": {"milestone": "after-reload"},
        })
        expectations.add_committed(
            after["credential"], after["alias"], "reload_after", "cutover",
            after["event_id"], origin="milestone")
        # Explicit duplicate submission credential for the reload-after write.
        dup_after = post_event(paths.writer_url, {
            "run_id": run_id, "credential": after["credential"],
            "kind": "reload_after", "phase": "cutover", "alias": "new",
        })
        log(f"[T14] reload-after persisted: {after['credential']} @ {after['alias']} "
            f"duplicate submit outcome={dup_after['outcome']}")
        if dup_after.get("outcome") != "replayed":
            hard_failures.append("duplicate reload-after credential was not replayed")

        cut_new = run_phase(
            paths.writer_url, run_id, "cutover_new", "cutover",
            seconds=args.cut_window_seconds, concurrency=args.concurrency,
            seed=303, expectations=expectations, rate_per_sec=args.rate,
        )
        phase_stats.append(cut_new)
        log(f"[T14] cutover/new window requests={cut_new.logical_requests} "
            f"failures={len(cut_new.business_failures)}")

        # Lost-hint / stranded-commit recovery seeds on BOTH sides. These have
        # no on_commit hook; only the cross-alias outbox scan can deliver them.
        for alias in ("old", "new"):
            seed_cred = f"{run_id}-orphan-{alias}"
            seeded = request_json(
                "POST", paths.writer_url + "/seed",
                payload={"run_id": run_id, "credential": seed_cred,
                         "alias": alias, "phase": "recovery"}, timeout=15,
            )[1]
            if seeded.get("ok"):
                expectations.add_committed(
                    seed_cred, alias, "recovery_orphan", "recovery",
                    seeded["event_id"], origin="outbox_recovery_seed")
                log(f"[T14] orphan committed row seeded on {alias}: {seed_cred}")
            else:
                hard_failures.append(f"orphan seed failed on {alias}: {seeded}")

        # ---- drain ----------------------------------------------------------
        ok, missing = wait_for_delivery(ledger, run_id, expectations, timeout=50)
        if not ok:
            hard_failures.append(f"final delivery timeout missing={missing[:8]}")
        # Give the outbox scanner a couple of extra passes to mark states.
        time.sleep(1.0)

        cut_lat = phase_latency(ledger, run_id, "cutover")
        cut_lat_queue = phase_latency(ledger, run_id, "cutover", source="queue")
        recovery_lat = phase_latency(ledger, run_id, "recovery")
        log(f"[T14] cutover latency={cut_lat} queue_only={cut_lat_queue} "
            f"recovery_scan={recovery_lat}")
        verdict["phases"]["cutover"] = {
            "old_window": _stats_dict(cut_old),
            "new_window": _stats_dict(cut_new),
            "latency": cut_lat,
            "latency_queue_only": cut_lat_queue,
            "recovery_latency": recovery_lat,
        }

        # ---- zero-failure + process continuity evidence ---------------------
        total_failures = sum(len(s.business_failures) for s in phase_stats)
        total_requests = sum(s.logical_requests for s in phase_stats)
        total_attempts = sum(s.http_attempts for s in phase_stats)
        total_retries = sum(s.transport_retries for s in phase_stats)
        total_replays = sum(s.replay_responses for s in phase_stats)
        writer_status, writer_stats = request_json(
            "GET", paths.writer_url + "/stats", timeout=10)
        writer_errors = (writer_stats or {}).get("stats", {}).get("errors")
        topology_alive = {name: supervisor.alive(name)
                          for name in ("broker", "consumer", "writer")}
        log(f"[T14] workload totals: logical_requests={total_requests} "
            f"http_attempts={total_attempts} transport_retries={total_retries} "
            f"business_failures={total_failures} replay_responses={total_replays}")
        log(f"[T14] final writer stats: {writer_stats.get('stats')}")
        log(f"[T14] process alive at reconciliation: {topology_alive}")

        if total_failures != 0:
            hard_failures.append(
                f"{total_failures} business request failures: "
                + "; ".join(d for s in phase_stats for d in s.business_failures[:3]))
        if writer_errors not in (0, None):
            hard_failures.append(f"writer reported {writer_errors} errors")
        if not all(topology_alive.values()):
            hard_failures.append(f"topology process not alive: {topology_alive}")

        # ---- reconciliation oracle -----------------------------------------
        reconciliation = reconcile(
            run_id, expectations, ledger,
            latency_base=base_lat_queue if base_lat_queue.get("count") >= 20
            else base_lat,
            latency_cut=cut_lat_queue if cut_lat_queue.get("count") >= 20
            else cut_lat,
            latency_limit_ms=120.0,
        )
        verdict["reconciliation"] = reconciliation
        for item in reconciliation["checks"]:
            log(f"  [{'PASS' if item['ok'] else 'FAIL'}] {item['name']} :: "
                f"{item['detail']}")
        if not reconciliation["pass"]:
            hard_failures.append("reconciliation criteria failed")

        verdict["workload"] = {
            "logical_requests": total_requests,
            "http_attempts": total_attempts,
            "transport_retries": total_retries,
            "business_failures": total_failures,
            "replay_responses": total_replays,
            "writer_final_stats": writer_stats.get("stats"),
            "topology_alive": topology_alive,
        }
        verdict["expectations"] = {
            "committed": len(expectations.committed),
            "rolled_back": len(expectations.rolled_back),
        }

    except Exception as exc:  # noqa: BLE001
        import traceback

        traceback.print_exc()
        hard_failures.append(f"drill exception: {type(exc).__name__}: {exc}")
        verdict["fatal"] = traceback.format_exc()
    finally:
        try:
            if "ledger" in locals():
                ledger.close()
        except Exception:  # noqa: BLE001
            pass
        supervisor.stop_all()

    verdict["hard_failures"] = hard_failures
    verdict["result"] = "PASS" if not hard_failures else "FAIL"
    paths.verdict_path.write_text(
        json.dumps(verdict, ensure_ascii=False, indent=2, default=str),
        encoding="utf-8")
    report = "\n".join(report_lines) + "\n" + json.dumps(
        verdict["reconciliation"]["counts"] if "reconciliation" in verdict
        else {}, indent=2) + "\n"
    paths.report_path.write_text(report, encoding="utf-8")

    print("\n" + "=" * 78)
    print(f"[T14] VERDICT: {verdict['result']}")
    for failure in hard_failures:
        print(f"[T14] HARD FAILURE: {failure}")
    print(f"[T14] verdict json: {paths.verdict_path}")
    print(f"[T14] logs: {paths.logs}")
    print("=" * 78, flush=True)
    return 0 if verdict["result"] == "PASS" else 1


def _stats_dict(stats):
    return {
        "name": stats.name,
        "tag": stats.tag,
        "logical_requests": stats.logical_requests,
        "http_attempts": stats.http_attempts,
        "transport_retries": stats.transport_retries,
        "business_failures": len(stats.business_failures),
        "failure_samples": stats.business_failures[:5],
        "replay_responses": stats.replay_responses,
        "client_latency": latency_summary(stats.client_latency_ms),
    }


def build_parser():
    parser = argparse.ArgumentParser(description="T14 cutover notification drill")
    parser.add_argument("--run-root", default=None,
                        help="directory under which run ids are created")
    parser.add_argument("--base-seconds", type=float,
                        default=float(os.environ.get("T14_BASE_SECONDS", "12")))
    parser.add_argument("--cut-window-seconds", type=float,
                        default=float(os.environ.get("T14_CUT_WINDOW_SECONDS", "7")))
    parser.add_argument("--concurrency", type=int,
                        default=int(os.environ.get("T14_CONCURRENCY", "4")))
    parser.add_argument("--rate", type=float,
                        default=float(os.environ.get("T14_RATE", "45")),
                        help="paced logical requests/second per phase (0 = max)")
    parser.add_argument("--quick", action="store_true",
                        help="short smoke profile (3s baseline, 2s windows)")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.quick:
        args.base_seconds = 3.0
        args.cut_window_seconds = 2.0
        args.concurrency = 4
        args.rate = 30.0
    return run(args)


if __name__ == "__main__":
    sys.exit(main())
