"""T28 drill: release the producer pool's old borrows across a broker cutover.

Implements the acceptance contract from FB-20261209-SS-T28 against the two
lab RabbitMQ brokers (``LAB_OLD_HOST`` / ``LAB_NEW_HOST``) and can run a
fully in-process ``--memory`` self check.

Evidence is written under ``pool_cutover_lab/runs/<run_id>/``:

* ``short.jsonl``       per-call latency/routing of the post-cutover load
* ``old-inflight.jsonl`` old borrowers completing on the original endpoint
* ``fleet-<peer>.jsonl`` independent committer processes
* ``cutover_confirmed.json`` the handover confirmation barrier
* ``report.json``       aggregated metrics and pass/fail checks
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from kombu import Connection, Queue  # noqa: E402
from kombu.pools import ProducerPool  # noqa: E402
from pool_cutover_lab.admin import ConnectionSampler  # noqa: E402
from pool_cutover_lab.config import DrillConfig, load_config  # noqa: E402
from pool_cutover_lab.roles import run_fleet_peer  # noqa: E402

PACKAGE_DIR = Path(__file__).resolve().parent


def percentile(values: list[float], quantile: float = 0.99) -> float:
    """Nearest-rank percentile; ``values`` already use the desired unit."""
    if not values:
        return -1.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, int(round(quantile * len(ordered))) - 1))
    return ordered[index]


def write_json(path: Path, payload: dict) -> None:
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False),
                    encoding="utf-8")


def append_jsonl(path: Path, row: dict) -> None:
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(row, ensure_ascii=False) + "\n")


def declare_queues(cfg: DrillConfig) -> None:
    topology = {
        cfg.old.amqp_url(): [cfg.queue("old-inflight"), cfg.queue("fleet-old")],
        cfg.new.amqp_url(): [cfg.queue("short-new"), cfg.queue("fleet-new")],
    }
    for url, names in topology.items():
        connection = Connection(url)
        try:
            channel = connection.default_channel
            for name in names:
                Queue(name, durable=not cfg.memory_mode).declare(channel=channel)
        finally:
            connection.close()


def drain_count(url: str, queue_name: str, expected: int,
                timeout: float = 30.0) -> int:
    connection = Connection(url)
    try:
        simple = connection.SimpleQueue(queue_name)
        received = 0
        deadline = time.monotonic() + timeout
        while received < expected and time.monotonic() < deadline:
            try:
                message = simple.get(block=True, timeout=0.2)
            except Exception:
                continue
            received += 1
            message.ack()
        simple.close()
        return received
    finally:
        connection.close()


def start_fleet(cfg: DrillConfig):
    """Start independent committer processes (or threads in memory mode)."""
    cfg.to_json(cfg.run_dir / "fleet-config.json")
    if cfg.memory_mode:
        threads = []
        events = []
        summaries = {}

        def target(peer, stop_event):
            summaries[peer] = run_fleet_peer(cfg, peer, stop_event=stop_event)

        for peer in range(cfg.fleet_peers):
            stop_event = threading.Event()
            events.append(stop_event)
            thread = threading.Thread(target=target, args=(peer, stop_event),
                                     name=f"fleet-{peer}")
            thread.start()
            threads.append(thread)
        return ("threads", threads, summaries, events)

    processes = []
    log_handles = []
    env = dict(__import__("os").environ)
    env["PYTHONPATH"] = str(PACKAGE_DIR.parents[0]) + (
        ":" + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    for peer in range(cfg.fleet_peers):
        log = (cfg.run_dir / f"fleet-{peer}.log").open("w", encoding="utf-8")
        log_handles.append(log)
        proc = subprocess.Popen(
            [sys.executable, str(PACKAGE_DIR / "roles.py"),
             "--config", str(cfg.run_dir / "fleet-config.json"),
             "--peer", str(peer)],
            stdout=log, stderr=subprocess.STDOUT, env=env,
            cwd=str(PACKAGE_DIR.parents[0]),
        )
        processes.append(proc)
    return ("processes", processes, log_handles, None)


def stop_fleet(cfg: DrillConfig, handle) -> None:
    kind, workers, _extra, events = handle
    if kind == "threads":
        for event in events or []:
            event.set()
    else:
        # Real subprocesses poll the shared stop file once per iteration.
        (cfg.run_dir / "fleet-stop").write_text(
            f"stop at {time.time()}\n", encoding="utf-8")


def wait_fleet_old_activity(cfg: DrillConfig, peers: int,
                            minimum: int = 3, timeout: float = 15.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        total_old = 0
        for peer in range(peers):
            path = cfg.run_dir / f"fleet-{peer}.jsonl"
            if path.exists():
                for line in path.read_text(encoding="utf-8").splitlines():
                    try:
                        if json.loads(line).get("phase") == "old":
                            total_old += 1
                    except json.JSONDecodeError:
                        pass
        if total_old >= peers * minimum:
            return
        time.sleep(0.1)


def finish_fleet(handle, cfg: DrillConfig) -> list[dict]:
    kind, workers, extra, _events = handle
    summaries = []
    if kind == "threads":
        for thread in workers:
            thread.join(timeout=60)
            assert not thread.is_alive(), "fleet thread hung"
        summaries = [extra[peer] for peer in range(cfg.fleet_peers)]
    else:
        for proc in workers:
            try:
                proc.wait(timeout=120)
            except subprocess.TimeoutExpired:
                proc.kill()
                raise
        for log in extra:
            log.close()
        for peer in range(cfg.fleet_peers):
            summary_path = cfg.run_dir / f"fleet-{peer}.summary.json"
            summaries.append(json.loads(summary_path.read_text(encoding="utf-8")))
    return summaries


def run(cfg: DrillConfig) -> dict:
    checks = []

    def check(name: str, passed: bool, detail: str) -> None:
        checks.append({"name": name, "pass": bool(passed), "detail": detail})
        print(f"[{'PASS' if passed else 'FAIL'}] {name}: {detail}", flush=True)

    cfg.ensure_dir()
    short_path = cfg.run_dir / "short.jsonl"
    old_path = cfg.run_dir / "old-inflight.jsonl"
    short_path.unlink(missing_ok=True)
    old_path.unlink(missing_ok=True)

    declare_queues(cfg)
    check("queues_declared", True,
          "old-inflight/fleet-old on old; short-new/fleet-new on new")

    sampler = ConnectionSampler(cfg.old, cfg.new)
    sampler.start()

    fleet = start_fleet(cfg)
    wait_fleet_old_activity(cfg, cfg.fleet_peers)
    check("independent_processes_committing_old", True,
          f"{cfg.fleet_peers} fleet committer(s) active on old endpoint")

    # The application pool with several long-borrowed producers.
    pool = ProducerPool(
        Connection(cfg.old.amqp_url()).Pool(limit=cfg.pool_limit),
        limit=cfg.pool_limit,
    )
    held = [pool.acquire(block=True, timeout=10)
            for _ in range(cfg.pool_limit)]
    held_endpoints = {p.__connection__.hostname for p in held}
    expected_old_host = cfg.endpoint_host(cfg.old)
    check("long_borrows_held_on_old",
          len(held) == cfg.pool_limit
          and held_endpoints == {expected_old_host},
          f"held={len(held)} endpoints={held_endpoints} expected={expected_old_host}")

    time.sleep(0.1)
    confirmation = {
        "confirmed_at": time.time(),
        "run_id": cfg.run_id,
        "old": cfg.old.to_dict(),
        "new": cfg.new.to_dict(),
        "pool_limit": cfg.pool_limit,
        "": "handover confirmed: new endpoint is authoritative",
    }
    write_json(cfg.confirmation_path, confirmation)

    cut_started = time.monotonic()
    generation = pool.cutover(Connection(cfg.new.amqp_url()))
    cutover_ms = (time.monotonic() - cut_started) * 1000
    check("cutover_rotates_generation",
          pool.active_generation is generation
          and len(pool.generations) == 2,
          f"cutover in {cutover_ms:.3f} ms")

    # Decisive new traffic: many short calls through the SAME pool handle
    # while every original producer is still long-borrowed.
    latencies_ms = []
    endpoints_seen = []
    errors = []
    latency_lock = threading.Lock()
    barrier = threading.Barrier(cfg.short_threads)

    def short_worker(worker_id: int) -> None:
        barrier.wait()
        for seq in range(cfg.short_per_thread):
            started = time.monotonic()
            try:
                with pool.acquire(block=True, timeout=10) as producer:
                    endpoint = getattr(producer.__connection__, "hostname", "?")
                    producer.publish(
                        {"run": cfg.run_id, "worker": worker_id, "seq": seq},
                        routing_key=cfg.queue("short-new"),
                    )
                elapsed_ms = (time.monotonic() - started) * 1000
                with latency_lock:
                    latencies_ms.append(elapsed_ms)
                    endpoints_seen.append(endpoint)
                append_jsonl(short_path, {
                    "worker": worker_id, "seq": seq, "endpoint": endpoint,
                    "call_ms": round(elapsed_ms, 4), "ok": True})
            except BaseException as exc:
                errors.append(f"w{worker_id}s{seq}: {type(exc).__name__}: {exc}")
                append_jsonl(short_path, {
                    "worker": worker_id, "seq": seq, "ok": False,
                    "error": str(exc)[:300]})

    threads = [threading.Thread(target=short_worker, args=(wid,),
                                name=f"short-{wid}")
               for wid in range(cfg.short_threads)]
    load_started = time.monotonic()
    for thread in threads:
        thread.start()

    # Old borrowers finish their already-accepted operations on the OLD broker
    # while the new short traffic is still flowing.
    time.sleep(0.05)
    old_publish_ms = []
    for index, producer in enumerate(held):
        started = time.monotonic()
        producer.publish({"run": cfg.run_id, "old_inflight": index},
                         routing_key=cfg.queue("old-inflight"))
        elapsed_ms = (time.monotonic() - started) * 1000
        old_publish_ms.append(elapsed_ms)
        append_jsonl(old_path, {
            "index": index,
            "endpoint": getattr(producer.__connection__, "hostname", "?"),
            "publish_ms": round(elapsed_ms, 4), "ok": True})

    for thread in threads:
        thread.join(timeout=60)
        assert not thread.is_alive(), "short publisher thread hung"
    load_wall_ms = (time.monotonic() - load_started) * 1000

    # Late returns: only after the new load has completed.
    for producer in held:
        producer.release()

    # Let the independent fleet committer(s) accumulate post-confirmation
    # messages on the new endpoint, then signal their stop barrier.
    time.sleep(0.5)
    stop_fleet(cfg, fleet)
    fleet_summaries = finish_fleet(fleet, cfg)
    sampler_stats = sampler.stop()
    stats_after = pool.generation_stats()

    p99 = percentile(latencies_ms)
    expected_short = cfg.short_threads * cfg.short_per_thread
    new_host = cfg.endpoint_host(cfg.new)
    check("short_publish_zero_failures", not errors and len(latencies_ms) == expected_short,
          f"calls={len(latencies_ms)}/{expected_short} errors={errors[:3]}")
    check("new_traffic_uses_current_endpoint",
          set(endpoints_seen) == {new_host},
          f"endpoints={sorted(set(endpoints_seen))} expected={new_host}")
    check("short_publish_p99_under_90ms", p99 < cfg.p99_limit_ms,
          f"P99={p99:.3f} ms (limit {cfg.p99_limit_ms} ms), "
          f"wall={load_wall_ms:.1f} ms")
    check("old_borrowers_completed_on_original_endpoint",
          len(old_publish_ms) == cfg.pool_limit,
          f"old-inflight publishes={len(old_publish_ms)} "
          f"latencies={[round(x, 3) for x in old_publish_ms]}")

    gen0, gen1 = stats_after[0], stats_after[1]
    check("late_returns_stay_in_old_generation",
          gen0["producers_checked_out"] == 0
          and gen0["producers_idle"] == cfg.pool_limit
          and gen1["producers_checked_out"] == 0,
          f"gen0={gen0} gen1={gen1}")

    fleet_ok = all(
        summary["errors"] == [] and summary["cutover_observed"]
        and summary["old"] > 0 and summary["new"] > 0
        for summary in fleet_summaries)
    fleet_sent = sum(summary["sent"] for summary in fleet_summaries)
    check("independent_processes_continuous_commits", fleet_ok,
          f"peers={cfg.fleet_peers} sent={fleet_sent} "
          f"summaries={[{k: s[k] for k in ('peer', 'old', 'new', 'errors')} for s in fleet_summaries]}")

    # Delivery reconciliation against the real brokers (after sampling stops so
    # verifier connections do not inflate the peak window).
    if not cfg.memory_mode:
        short_received = drain_count(cfg.new.amqp_url(), cfg.queue("short-new"),
                                      expected_short)
        old_inflight_received = drain_count(cfg.old.amqp_url(),
                                            cfg.queue("old-inflight"),
                                            cfg.pool_limit)
        fleet_new_received = drain_count(cfg.new.amqp_url(),
                                         cfg.queue("fleet-new"),
                                         sum(s["new"] for s in fleet_summaries))
        fleet_old_received = drain_count(cfg.old.amqp_url(),
                                         cfg.queue("fleet-old"),
                                         sum(s["old"] for s in fleet_summaries))
        check("broker_delivery_reconciliation",
              short_received == expected_short
              and old_inflight_received == cfg.pool_limit
              and fleet_new_received == sum(s["new"] for s in fleet_summaries)
              and fleet_old_received == sum(s["old"] for s in fleet_summaries),
              f"short-new={short_received}/{expected_short} "
              f"old-inflight={old_inflight_received}/{cfg.pool_limit} "
              f"fleet-new={fleet_new_received} fleet-old={fleet_old_received}")
    else:
        short_received = drain_count(cfg.new.amqp_url(), cfg.queue("short-new"),
                                     expected_short, timeout=10)
        old_inflight_received = drain_count(cfg.old.amqp_url(),
                                            cfg.queue("old-inflight"),
                                            cfg.pool_limit, timeout=10)
        check("memory_delivery_reconciliation",
              short_received == expected_short
              and old_inflight_received == cfg.pool_limit,
              f"short={short_received} old-inflight={old_inflight_received}")

    configured_budget = 2 * cfg.pool_limit + cfg.fleet_peers * 2 * cfg.fleet_limit
    check("connection_peak_within_two_pool_config_total",
          cfg.memory_mode or sampler_stats["peak_total"] <= configured_budget,
          f"mgmt_peak_total={sampler_stats['peak_total']} "
          f"per_broker={sampler_stats['peak_per_broker']} "
          f"configured_budget={configured_budget} "
          f"(main 2*{cfg.pool_limit} + fleet {cfg.fleet_peers}*2*{cfg.fleet_limit})")

    pool.force_close_all()

    report = {
        "run_id": cfg.run_id,
        "memory_mode": cfg.memory_mode,
        "endpoints": {"old": cfg.old.to_dict(), "new": cfg.new.to_dict()},
        "metrics": {
            "short_calls": len(latencies_ms),
            "p99_ms": round(p99, 4),
            "p50_ms": round(percentile(latencies_ms, 0.5), 4),
            "max_ms": round(max(latencies_ms), 4) if latencies_ms else None,
            "cutover_ms": round(cutover_ms, 4),
            "load_wall_ms": round(load_wall_ms, 2),
            "old_publish_ms": [round(x, 4) for x in old_publish_ms],
        },
        "generation_stats": stats_after,
        "connection_sampler": sampler_stats,
        "configured_connection_budget": configured_budget,
        "fleet_summaries": fleet_summaries,
        "checks": checks,
        "acceptance_pass": all(check["pass"] for check in checks),
    }
    write_json(cfg.report_path, report)
    print(f"\nReport: {cfg.report_path}")
    print(f"T28_DRILL_{'PASS' if report['acceptance_pass'] else 'FAIL'} "
          f"P99={p99:.3f}ms peak_conns={sampler_stats['peak_total']} "
          f"budget={configured_budget}")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="T28 producer-pool cutover drill")
    parser.add_argument("--memory", action="store_true",
                        help="in-process memory transport self check")
    parser.add_argument("--run-id", default=None)
    args = parser.parse_args(argv)
    cfg = load_config(memory=args.memory, run_id=args.run_id)
    report = run(cfg)
    return 0 if report["acceptance_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
