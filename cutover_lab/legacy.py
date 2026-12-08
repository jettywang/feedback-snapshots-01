"""Naive cutover reproduction (the pre-fix behaviour described in T10).

This drill deliberately implements the anti-pattern behind the incident:

* the smooth reload points subscribers at the NEW generation and starts fresh
  consumers there, but never fences/retiresthe OLD consumers and never
  reconciles the two broker generations;
* independent subscriptions therefore consume the same dual-written event
  from both broker queues during the overlap -> some sequences delivered twice;
* the backlogged shared group on OLD is abandoned: its OLD queue keeps the
  whole prefix while the reloaded group only sees the suffix that arrived
  after the NEW queue was declared -> the group has gaps.

The run is expected to *reproduce the symptoms*; its report carries
``symptoms_reproduced: true`` and the same accounting the aligned drill is
judged on.  It is the red test that proves the acceptance harness has teeth.
"""
from __future__ import annotations

import json
import threading
import time
from collections import Counter
from pathlib import Path

from kombu import Connection, Consumer, Producer

from .admin import BrokerAdmin
from .config import DrillConfig
from .ledger import Timeline, now_ts
from .topology import QueueProbe, declare_exchange, declare_queue, durable_queue


class RawCollector:
    """One Kombu consumer thread that records every delivered seq raw."""

    def __init__(self, name: str, endpoint, queue_name: str, exchange_name: str):
        self.name = name
        self.endpoint = endpoint
        self.queue_name = queue_name
        self.exchange_name = exchange_name
        self.received: list[int] = []
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._ready = threading.Event()
        self._thread: threading.Thread | None = None
        self.error: str | None = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, name=f"raw-{self.name}", daemon=True)
        self._thread.start()
        if not self._ready.wait(20):
            raise RuntimeError(f"raw collector {self.name} not ready: {self.error}")

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=15)

    def _on_message(self, body: dict, message) -> None:
        with self._lock:
            self.received.append(int(body["seq"]))
        message.ack()

    def _run(self) -> None:
        conn = None
        try:
            conn = Connection(heartbeat=60, **self.endpoint.amqp_kwargs())
            channel = conn.channel()
            consumer = Consumer(
                channel,
                queues=[durable_queue(self.queue_name, self.exchange_name)],
                callbacks=[self._on_message],
                prefetch_count=32,
                auto_declare=True,
            )
            consumer.consume()
            self._ready.set()
            while not self._stop.is_set():
                try:
                    conn.drain_events(timeout=0.2)
                except TimeoutError:
                    continue
                except OSError:
                    if self._stop.is_set():
                        break
                    time.sleep(0.2)
        except Exception as exc:
            self.error = f"{type(exc).__name__}: {exc}"
            self._ready.set()
        finally:
            try:
                if conn is not None:
                    conn.close()
            except Exception:
                pass

    def seq_list(self) -> list[int]:
        with self._lock:
            return list(self.received)


class LegacyDrill:
    def __init__(self, config: DrillConfig):
        self.config = config
        self.timeline = Timeline(config.run_dir / "timeline-legacy.jsonl")
        self.admin_old = BrokerAdmin(config.old)
        self.admin_new = BrokerAdmin(config.new)
        self.probe_old = QueueProbe(config.old)
        self.collectors: list[RawCollector] = []
        self._publish_counter = 0
        self._counter_lock = threading.Lock()
        self._stop_producer = threading.Event()

    def _latest_seq(self) -> int:
        with self._counter_lock:
            return self._publish_counter

    def _produce(self) -> None:
        cfg = self.config
        old_conn = Connection(heartbeat=60, **cfg.old.amqp_kwargs())
        new_conn = Connection(heartbeat=60, **cfg.new.amqp_kwargs())
        old_producer = Producer(old_conn.channel())
        new_producer = Producer(new_conn.channel())
        publish_path = cfg.run_dir / "publish-legacy.jsonl"
        try:
            for seq in range(1, cfg.events + 1):
                if self._stop_producer.is_set():
                    break
                time.sleep(cfg.pace_ms / 1000.0 * 2.0)  # slower pace for control window
                uid = f"{cfg.run_id}-{seq:06d}"
                payload = {"seq": seq, "uid": uid, "run_id": cfg.run_id}
                headers = {"x-event-uid": uid, "x-event-seq": seq, "x-run-id": cfg.run_id}
                old_producer.publish(payload, exchange=cfg.exchange_name, routing_key="",
                                     serializer="json", headers=headers, delivery_mode=2)
                new_producer.publish(payload, exchange=cfg.exchange_name, routing_key="",
                                     serializer="json", headers=headers, delivery_mode=2)
                with self._counter_lock:
                    self._publish_counter = seq
                with publish_path.open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps({"seq": seq, "uid": uid}) + "\n")
        finally:
            for conn in (old_conn, new_conn):
                try:
                    conn.close()
                except Exception:
                    pass

    def _add_collector(self, name: str, endpoint, queue: str) -> RawCollector:
        collector = RawCollector(name, endpoint, queue, self.config.exchange_name)
        collector.start()
        self.collectors.append(collector)
        return collector

    def run(self) -> dict:
        cfg = self.config
        prefix = f"t10-{cfg.run_id}-"
        report_path = cfg.run_dir / "report-legacy.json"
        try:
            for admin in (self.admin_old, self.admin_new):
                try:
                    admin.reset_prefix(prefix)
                except Exception:
                    pass
            declare_exchange(cfg.old, cfg.exchange_name)
            declare_exchange(cfg.new, cfg.exchange_name)
            self.timeline.add("legacy_setup", note="only OLD subscriber topology exists before reload")

            qa = cfg.indep_queue("indep-a")
            qb = cfg.indep_queue("indep-b")
            qbacklog = cfg.group_queue("backlog")
            for queue in (qa, qb, qbacklog):
                declare_queue(cfg.old, queue, cfg.exchange_name)

            old_a = self._add_collector("old-indep-a", cfg.old, qa)
            old_b = self._add_collector("old-indep-b", cfg.old, qb)
            self.timeline.add("legacy_old_consumers_started", independent=["indep-a", "indep-b"],
                              backlog_group="bound_without_consumers")

            producer_thread = threading.Thread(target=self._produce, name="legacy-producer", daemon=True)
            producer_thread.start()
            self.timeline.add("legacy_producer_started", events=cfg.events)

            checkpoint = cfg.reload_at_seq
            deadline = time.monotonic() + 60
            while self._latest_seq() < checkpoint and time.monotonic() < deadline:
                time.sleep(0.05)
            time.sleep(0.2)
            backlog_stats = self.probe_old.stats(qbacklog) or (-1, -1)
            stranded_ready = backlog_stats[0]
            stranded_unacked = 0
            self.timeline.add("legacy_backlog_observed", seq=self._latest_seq(),
                              old_backlog_ready=stranded_ready,
                              old_backlog_consumers=backlog_stats[1])

            # ---- naive "smooth reload": add NEW generation, never retire OLD
            new_a = self._add_collector("new-indep-a", cfg.new, qa)
            new_b = self._add_collector("new-indep-b", cfg.new, qb)
            new_bl1 = self._add_collector("new-backlog-r1", cfg.new, qbacklog)
            new_bl2 = self._add_collector("new-backlog-r2", cfg.new, qbacklog)
            self.timeline.add("legacy_naive_reload",
                              bug="new consumers added; OLD independent consumers kept; OLD backlog abandoned",
                              reload_seq=self._latest_seq())

            producer_thread.join(timeout=90)
            time.sleep(4.0)  # let the NEW collectors drain the suffix
            for collector in self.collectors:
                collector.stop()

            old_backlog_stats = self.probe_old.stats(qbacklog) or (-1, -1)
            old_stranded_ready = int(old_backlog_stats[0])
            old_stranded_unacked = 0

            def independent_accounting(old_collector: RawCollector, new_collector: RawCollector) -> dict:
                old_seqs = old_collector.seq_list()
                new_seqs = new_collector.seq_list()
                combined = old_seqs + new_seqs
                counts = Counter(combined)
                duplicated = sorted(seq for seq, count in counts.items() if count >= 2)
                return {
                    "old_broker_deliveries": len(old_seqs),
                    "new_broker_deliveries": len(new_seqs),
                    "raw_deliveries_total": len(combined),
                    "unique_seqs_observed": len(set(combined)),
                    "duplicated_seq_count": len(duplicated),
                    "max_copies": max(counts.values(), default=0),
                    "duplicated_seq_range": [duplicated[0], duplicated[-1]] if duplicated else None,
                }

            indep_accounting = {
                "indep-a": independent_accounting(old_a, new_a),
                "indep-b": independent_accounting(old_b, new_b),
            }
            group_seqs = new_bl1.seq_list() + new_bl2.seq_list()
            group_counts = Counter(group_seqs)
            group_received = set(group_counts)
            expected = set(range(1, cfg.events + 1))
            missing = sorted(expected - group_received)
            group_accounting = {
                "new_group_deliveries": len(group_seqs),
                "group_unique_processed_without_dedup": len(group_received),
                "missing_seq_count": len(missing),
                "missing_sample": missing[:20],
                "received_range": [min(group_received), max(group_received)] if group_received else None,
                "duplicated_within_group": sum(1 for count in group_counts.values() if count > 1),
            }

            symptoms = {
                "independent_duplicates": any(
                    item["duplicated_seq_count"] > 0 for item in indep_accounting.values()
                ),
                "shared_group_loss": group_accounting["missing_seq_count"] > 0,
                "old_backlog_stranded": (old_stranded_ready + old_stranded_unacked) >= cfg.backlog_min_depth,
            }
            reproduced = all(symptoms.values()) or (
                symptoms["independent_duplicates"] and symptoms["shared_group_loss"]
            )
            report = {
                "task": "SS-261208-T10",
                "mode": "legacy",
                "run_id": cfg.run_id,
                "acceptance_pass": False,
                "symptoms_reproduced": reproduced,
                "symptoms": symptoms,
                "independent_accounting": indep_accounting,
                "shared_backlog_accounting": group_accounting,
                "old_backlog_stranded": {
                    "queue": qbacklog,
                    "messages_ready": old_stranded_ready,
                    "messages_unacknowledged": old_stranded_unacked,
                },
                "broker_topology": {
                    "old": self.admin_old.snapshot(prefix, cfg.exchange_name),
                    "new": self.admin_new.snapshot(prefix, cfg.exchange_name),
                },
                "timeline_phases": self.timeline.phases(),
                "generated_at": now_ts(),
            }
            report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
            print(json.dumps({
                "mode": "legacy",
                "symptoms_reproduced": reproduced,
                "symptoms": symptoms,
                "indep": indep_accounting,
                "backlog_group": group_accounting,
                "old_stranded": report["old_backlog_stranded"],
                "report": str(report_path),
            }, indent=2, ensure_ascii=False))
            return report
        finally:
            self._stop_producer.set()
            for collector in self.collectors:
                collector.stop()
            self.probe_old.close()
