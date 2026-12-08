"""Dual-write operations-event producer.

Runs as an independent process (``python -m cutover_lab.roles producer``) so
the 500 numbered events come from a separate load generator with its own
Kombu connections to both RabbitMQ generations.  Every event is published to
the same durable fanout exchange on old and new with the *same* business
identity (``x-event-uid`` / body ``uid``), so cross-broker mirror copies are
recognisable downstream.

Control protocol on stdin (one JSON object per line):

* ``{"cmd": "start"}``          -> begin the numbered run;
* ``{"cmd": "resume"}``         -> release a configured barrier pause.

Configured ``barriers`` are exact sequence numbers at which the producer
pauses after publishing that event and emits ``barrier_reached`` on stdout.
Stdout carries one JSON event per line: ``ready``, ``barrier_reached``,
``done``.  Per-event records go to ``publish.jsonl`` and latency percentiles
to ``producer_report.json`` in the run directory.
"""
from __future__ import annotations

import json
import sys
import threading
import time
from pathlib import Path

from kombu import Connection, Producer

from .config import BrokerEndpoint
from .metrics import LatencyStats
from .topology import declare_exchange


def _emit(payload: dict) -> None:
    sys.stdout.write(json.dumps(payload, ensure_ascii=False) + "\n")
    sys.stdout.flush()


class DualWriteProducer:
    def __init__(self, config: dict):
        self.config = config
        self.run_dir = Path(config["run_dir"])
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.exchange_name = config["exchange"]
        self.run_id = config["run_id"]
        self.events = int(config.get("events", 500))
        self.pace_ms = float(config.get("pace_ms", 20.0))
        self.barriers = set(int(seq) for seq in config.get("barriers", []))

        self.old_ep = BrokerEndpoint(**config["old"])
        self.new_ep = BrokerEndpoint(**config["new"])
        self._pause = threading.Event()  # set == paused at a barrier
        self._start = threading.Event()
        self._lat_total: list[float] = []
        self._lat_old: list[float] = []
        self._lat_new: list[float] = []
        self._publish_path = self.run_dir / "publish.jsonl"
        self._publish_lock = threading.Lock()

    def open(self) -> None:
        declare_exchange(self.old_ep, self.exchange_name)
        declare_exchange(self.new_ep, self.exchange_name)
        self.old_conn = Connection(heartbeat=60, **self.old_ep.amqp_kwargs())
        self.new_conn = Connection(heartbeat=60, **self.new_ep.amqp_kwargs())
        self.old_channel = self.old_conn.channel()
        self.new_channel = self.new_conn.channel()
        self.old_producer = Producer(self.old_channel)
        self.new_producer = Producer(self.new_channel)

    def close(self) -> None:
        for conn in (getattr(self, "old_conn", None), getattr(self, "new_conn", None)):
            try:
                if conn is not None:
                    conn.close()
            except Exception:
                pass

    def _publish_one(self, seq: int) -> dict:
        uid = f"{self.run_id}-{seq:06d}"
        payload = {"seq": seq, "uid": uid, "run_id": self.run_id}
        headers = {
            "x-event-uid": uid,
            "x-event-seq": seq,
            "x-run-id": self.run_id,
        }
        started = time.perf_counter()
        t_old = time.perf_counter()
        self.old_producer.publish(
            payload,
            exchange=self.exchange_name,
            routing_key="",
            serializer="json",
            headers=headers,
            delivery_mode=2,
        )
        old_ms = (time.perf_counter() - t_old) * 1000.0
        t_new = time.perf_counter()
        self.new_producer.publish(
            payload,
            exchange=self.exchange_name,
            routing_key="",
            serializer="json",
            headers=headers,
            delivery_mode=2,
        )
        new_ms = (time.perf_counter() - t_new) * 1000.0
        total_ms = (time.perf_counter() - started) * 1000.0
        return {"total_ms": total_ms, "old_ms": old_ms, "new_ms": new_ms}

    def _record(self, seq: int, timings: dict) -> None:
        record = {
            "seq": seq,
            "uid": f"{self.run_id}-{seq:06d}",
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())
            + f".{int(time.time() * 1000) % 1000:03d}Z",
            **{key: round(value, 4) for key, value in timings.items()},
        }
        with self._publish_lock:
            with self._publish_path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, ensure_ascii=False) + "\n")
                handle.flush()
        self._lat_total.append(timings["total_ms"])
        self._lat_old.append(timings["old_ms"])
        self._lat_new.append(timings["new_ms"])

    def _stdin_loop(self) -> None:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                command = json.loads(line)
            except json.JSONDecodeError:
                continue
            if command.get("cmd") == "start":
                self._start.set()
            elif command.get("cmd") == "resume":
                self._pause.clear()

    def run(self) -> int:
        reader = threading.Thread(target=self._stdin_loop, name="producer-stdin", daemon=True)
        reader.start()
        try:
            self.open()
        except Exception as exc:
            _emit({"type": "error", "stage": "open", "error": f"{type(exc).__name__}: {exc}"})
            return 2
        _emit({"type": "ready", "events": self.events, "barriers": sorted(self.barriers)})
        if not self._start.wait(timeout=60):
            _emit({"type": "error", "stage": "wait-start", "error": "orchestrator never sent start"})
            return 2

        started_at = time.monotonic()
        for seq in range(1, self.events + 1):
            if self.pace_ms > 0:
                time.sleep(self.pace_ms / 1000.0)
            timings = self._publish_one(seq)
            self._record(seq, timings)
            if seq in self.barriers:
                self._pause.set()
                _emit({"type": "barrier_reached", "seq": seq})
                while self._pause.is_set():
                    time.sleep(0.02)
        elapsed = time.monotonic() - started_at

        report = {
            "events": self.events,
            "elapsed_s": round(elapsed, 3),
            "pace_ms": self.pace_ms,
            "publish_response": LatencyStats.from_values(self._lat_total).report(),
            "old_broker_publish": LatencyStats.from_values(self._lat_old).report(),
            "new_broker_publish": LatencyStats.from_values(self._lat_new).report(),
        }
        report_path = self.run_dir / "producer_report.json"
        report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        _emit({"type": "done", "report_path": str(report_path), "report": report})
        self.close()
        return 0


def producer_main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Dual-write event producer role")
    parser.add_argument("--config", required=True, help="path to producer config JSON")
    args = parser.parse_args(argv)
    config = json.loads(Path(args.config).read_text(encoding="utf-8"))
    return DualWriteProducer(config).run()
