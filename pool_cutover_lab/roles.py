"""Independent committer process/thread role for the T28 drill.

Each fleet peer owns its own :class:`~kombu.pools.ProducerPool` and follows
the same handover protocol: it keeps publishing to the old endpoint until the
orchestrator writes ``cutover_confirmed.json``, then rotates its pool with
``ProducerPool.cutover`` and publishes the rest to the new endpoint.  The peer
runs until the orchestrator signals ``fleet-stop`` (a file for real
subprocesses, a threading.Event for the in-process memory self check) or its
time budget expires.  Running this module as a script spawns a real
independent OS process; :func:`run_fleet_peer` is also used in-process by the
``--memory`` self check.
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from kombu import Connection  # noqa: E402
from kombu.pools import ProducerPool  # noqa: E402
from pool_cutover_lab.config import DrillConfig  # noqa: E402


def _append_jsonl(path: Path, row: dict) -> None:
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(row, ensure_ascii=False) + "\n")


def run_fleet_peer(cfg: DrillConfig, peer: int, stop_event=None) -> dict:
    record_path = cfg.run_dir / f"fleet-{peer}.jsonl"
    summary_path = cfg.run_dir / f"fleet-{peer}.summary.json"
    stop_path = cfg.run_dir / "fleet-stop"
    record_path.unlink(missing_ok=True)
    stop_path.unlink(missing_ok=True)

    pool = ProducerPool(
        Connection(cfg.old.amqp_url()).Pool(limit=cfg.fleet_limit),
        limit=cfg.fleet_limit,
    )
    started_at = time.monotonic()
    cut_at = None
    phase = "old"
    counts = {"old": 0, "new": 0}
    latencies_ms = []
    errors = []
    seq = 0

    def stopping() -> bool:
        if stop_event is not None and stop_event.is_set():
            return True
        return stop_path.exists() or (
            time.monotonic() - started_at > cfg.fleet_duration_s)

    while not stopping():
        if cut_at is None and cfg.confirmation_path.exists():
            pool.cutover(Connection(cfg.new.amqp_url()))
            cut_at = time.monotonic()
            phase = "new"

        queue = cfg.queue("fleet-old" if phase == "old" else "fleet-new")
        call_started = time.monotonic()
        try:
            with pool.acquire(block=True, timeout=10) as producer:
                endpoint = getattr(producer.__connection__, "hostname", "?")
                producer.publish(
                    {"run": cfg.run_id, "role": "fleet", "peer": peer,
                     "seq": seq, "phase": phase},
                    routing_key=queue,
                )
            elapsed_ms = (time.monotonic() - call_started) * 1000
            latencies_ms.append(elapsed_ms)
            counts[phase] += 1
            _append_jsonl(record_path, {
                "ts": time.time(), "peer": peer, "seq": seq,
                "phase": phase, "endpoint": endpoint,
                "call_ms": round(elapsed_ms, 4), "ok": True,
            })
        except BaseException as exc:
            errors.append(f"seq={seq}: {type(exc).__name__}: {exc}")
            _append_jsonl(record_path, {
                "ts": time.time(), "peer": peer, "seq": seq,
                "phase": phase, "ok": False, "error": str(exc)[:300],
            })
        seq += 1
        time.sleep(0.002)

    pool.force_close_all()
    ordered = sorted(latencies_ms)
    p99 = ordered[min(len(ordered) - 1, int(0.99 * len(ordered)))] \
        if ordered else -1.0
    summary = {
        "peer": peer, "sent": sum(counts.values()), **counts,
        "errors": errors[:10], "p99_ms": round(p99, 4),
        "cutover_observed": cut_at is not None,
    }
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="T28 fleet committer role")
    parser.add_argument("--config", required=True)
    parser.add_argument("--peer", type=int, required=True)
    args = parser.parse_args(argv)

    cfg = DrillConfig.from_json(Path(args.config))
    summary = run_fleet_peer(cfg, args.peer)
    print(json.dumps(summary, ensure_ascii=False))
    return 0 if not summary["errors"] and summary["cutover_observed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
