"""Aligned cutover drill: the reference solution's end-to-end scenario.

Choreography (all timings are sequence checkpoints against the 500 events):

1. Provision durable fanout exchange on both RabbitMQ generations and declare
   every existing subscription queue on OLD *before* traffic, so the
   backlogged shared group really accumulates an old-side backlog.
2. Start independent subscriptions ``indep-a``/``indep-b`` (one durable queue
   each) and the healthy shared group ``workers`` (two competing replicas) on
   OLD.  The shared group ``backlog`` is bound but has no consumers yet.
3. An independent producer process dual-writes 500 numbered events to both
   brokers.
4. At seq ~180 the fleet performs a graceful smooth reload; the backlog
   group's two replicas come online and drain the old-side backlog.
5. At the exact seq-320 barrier the producer pauses; OLD ledgers are drained
   through the boundary; ownership is fenced OLD -> NEW with drain-before-
   handoff; NEW queues/consumers are established; cutover is *confirmed* and
   recorded; production resumes.
6. At the seq-400 barrier (strictly after confirmation) the new independent
   subscription ``late`` is declared and consumed on NEW only; it must see
   exactly 401..500.
7. After the stream completes and NEW catches up, the fleet switches back to
   OLD: OLD mirrored tails are drained through the same idempotent ledgers,
   followed by a final smooth reload.  NEW consumers of the existing roles
   are retired; the late subscription stays on NEW.
8. Broker management API snapshots + ledgers + producer metrics are evaluated
   by :mod:`cutover_lab.verify`.
"""
from __future__ import annotations

import json
import time
from pathlib import Path

from .admin import BrokerAdmin
from .config import DrillConfig
from .ledger import Timeline, now_ts
from .producer_process import ProducerProcess
from .runtime import ConsumerFleet
from .topology import QueueProbe, declare_exchange, declare_queue
from .verify import evaluate_aligned, write_report

EXISTING_KEYS = ["indep-a", "indep-b", "workers", "backlog"]
INDEPENDENT_KEYS = ["indep-a", "indep-b"]
SHARED_KEYS = ["workers", "backlog"]
REPLICA_COUNTS = {"indep-a": 1, "indep-b": 1, "workers": 2, "backlog": 2}


class AlignedDrill:
    def __init__(self, config: DrillConfig):
        self.config = config
        self.timeline = Timeline(config.run_dir / "timeline.jsonl")
        self.admin_old = BrokerAdmin(config.old)
        self.admin_new = BrokerAdmin(config.new)
        self.probe_old = QueueProbe(config.old)
        self.probe_new = QueueProbe(config.new)
        self.fleet = ConsumerFleet(config.run_dir, config.exchange_name)
        self.producer: ProducerProcess | None = None
        self.report_path = config.run_dir / "report-aligned.json"

    def _probe_for(self, endpoint) -> QueueProbe:
        return self.probe_old if endpoint.label == "old" else self.probe_new

    # ------------------------------------------------------------- helpers
    def _prefix(self) -> str:
        return f"t10-{self.config.run_id}-"

    def _queue_name(self, key: str) -> str:
        if key in INDEPENDENT_KEYS:
            return self.config.indep_queue(key)
        if key in SHARED_KEYS:
            return self.config.group_queue(key)
        if key == "late":
            return self.config.indep_queue("late")
        raise KeyError(key)

    def _latest_publish_seq(self) -> int:
        path = self.config.run_dir / "publish.jsonl"
        latest = 0
        if path.exists():
            for line in path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    latest = max(latest, int(json.loads(line)["seq"]))
        return latest

    def _wait_publish_seq(self, target: int, timeout: float = 60.0) -> int:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            latest = self._latest_publish_seq()
            if latest >= target:
                return latest
            time.sleep(0.05)
        raise TimeoutError(f"publish seq {target} not reached (latest={self._latest_publish_seq()})")

    def _wait_consumer_count(self, endpoint, queue: str, count: int) -> None:
        probe = self._probe_for(endpoint)
        if not probe.wait_consumers(queue, count, timeout=25):
            stats = probe.stats(queue)
            replica_errors = []
            for role in self.fleet.roles.values():
                for replica in role.replicas:
                    if getattr(replica, "error", None):
                        replica_errors.append(f"{role.key}/{replica.replica_id}: {replica.error}")
            raise RuntimeError(
                f"queue {queue} on {endpoint.label} expected {count} consumers via AMQP, "
                f"probe_stats={stats}, replica_errors={replica_errors}"
            )

    def _start_role(self, key: str, endpoint, replica_count: int) -> None:
        self.fleet.start_role(key, endpoint, replica_count=replica_count)
        self._wait_consumer_count(endpoint, self._queue_name(key), replica_count)

    # --------------------------------------------------------------- run
    def run(self) -> dict:
        cfg = self.config
        run_dir = cfg.ensure_run_dir()
        try:
            return self._run_inner()
        finally:
            try:
                self.fleet.stop_all()
            except Exception:
                pass
            if self.producer is not None:
                self.producer.terminate()
            self.probe_old.close()
            self.probe_new.close()

    def _run_inner(self) -> dict:
        cfg = self.config
        prefix = self._prefix()
        boundary = cfg.cutover_boundary_seq
        late_boundary = cfg.late_boundary_seq

        # ---- Phase 0: clean same-run leftovers and provision topology ----
        for admin in (self.admin_old, self.admin_new):
            try:
                admin.reset_prefix(prefix)
            except Exception as exc:
                self.timeline.add("cleanup_warning", broker=admin.endpoint.label, error=str(exc))
        declare_exchange(cfg.old, cfg.exchange_name)
        declare_exchange(cfg.new, cfg.exchange_name)
        self.timeline.add("setup_topology", exchange=cfg.exchange_name, run_id=cfg.run_id,
                          old=cfg.old.host, new=cfg.new.host)

        queue_names = {key: self._queue_name(key) for key in EXISTING_KEYS}
        # Existing queues are declared on OLD before the first event so the
        # backlog group genuinely accumulates ready messages.
        for key in EXISTING_KEYS:
            declare_queue(cfg.old, queue_names[key], cfg.exchange_name)
            kind = "independent" if key in INDEPENDENT_KEYS else "shared"
            self.fleet.register_role(key, kind, queue_names[key])

        # ---- Phase 1: initial OLD generation consumers ------------------
        self._start_role("indep-a", cfg.old, REPLICA_COUNTS["indep-a"])
        self._start_role("indep-b", cfg.old, REPLICA_COUNTS["indep-b"])
        self._start_role("workers", cfg.old, REPLICA_COUNTS["workers"])
        # backlog role is registered + bound but its replicas stay down.
        self.timeline.add("initial_old_consumers",
                          active=["indep-a", "indep-b", "workers"],
                          backlog_group_bound_but_stopped="backlog")

        # ---- Phase 2: independent producer process starts dual writing -----
        self.producer = ProducerProcess(cfg)
        self.producer.start()
        self.producer.wait_event("ready", timeout=60)
        self.producer.start_run()
        self.timeline.add("producers_started", events=cfg.events, pace_ms=cfg.pace_ms,
                          barriers=[boundary, late_boundary])

        # ---- Phase 3: reach reload checkpoint; observe old-side backlog ---
        self._wait_publish_seq(cfg.reload_at_seq)
        backlog_queue = queue_names["backlog"]
        backlog_stats = self.probe_old.stats(backlog_queue)
        depth_at_reload = backlog_stats[0] if backlog_stats else -1
        backlog_consumers_at_reload = backlog_stats[1] if backlog_stats else -1
        self.timeline.add("backlog_observed", role="backlog", broker="old",
                          queue=backlog_queue, amqp_messages_ready=depth_at_reload,
                          amqp_consumers=backlog_consumers_at_reload,
                          publish_seq=self._latest_publish_seq())
        if depth_at_reload < cfg.backlog_min_depth:
            raise RuntimeError(
                f"old backlog depth {depth_at_reload} below required "
                f"{cfg.backlog_min_depth} at reload checkpoint (stats={backlog_stats})"
            )

        # ---- Phase 4: graceful smooth reload + backlog group comes online
        self.fleet.reload_role("indep-a", cfg.old, REPLICA_COUNTS["indep-a"])
        self._wait_consumer_count(cfg.old, queue_names["indep-a"], 1)
        self.fleet.reload_role("indep-b", cfg.old, REPLICA_COUNTS["indep-b"])
        self._wait_consumer_count(cfg.old, queue_names["indep-b"], 1)
        self.fleet.reload_role("workers", cfg.old, REPLICA_COUNTS["workers"])
        self._wait_consumer_count(cfg.old, queue_names["workers"], 2)
        self._start_role("backlog", cfg.old, REPLICA_COUNTS["backlog"])
        self.timeline.add("smooth_reload", reloaded=["indep-a", "indep-b", "workers"],
                          brought_online=["backlog"])

        drained = self.probe_old.wait_messages_drained(backlog_queue, timeout=60)
        self.fleet.roles["backlog"].ledger.wait_for_seq(cfg.reload_at_seq, timeout=30)
        drain_seq = self._latest_publish_seq()
        after_stats = self.probe_old.stats(backlog_queue) or (-1, -1)
        self.timeline.add("backlog_drained", drained=drained,
                          amqp_messages_after=after_stats[0],
                          amqp_consumers_after=after_stats[1],
                          drain_observed_at_seq=drain_seq)
        backlog_evidence = {
            "depth_at_reload": depth_at_reload,
            "consumers_at_reload": backlog_consumers_at_reload,
            "depth_after": after_stats[0],
            "consumers_after": after_stats[1],
            "drained": drained and after_stats[0] == 0,
            "drain_observed_at_seq": drain_seq,
        }
        if not backlog_evidence["drained"]:
            raise RuntimeError(f"old backlog group did not drain: {backlog_evidence}")

        # ---- Phase 5: exact cutover barrier at `boundary` -----------------
        barrier = self.producer.wait_event("barrier_reached", seq=boundary, timeout=90)
        self.timeline.add("barrier_cutover", seq=barrier.get("seq", boundary))
        for key in EXISTING_KEYS:
            if not self.fleet.roles[key].ledger.wait_for_seq(boundary, timeout=30):
                raise RuntimeError(f"OLD role {key} did not drain through boundary {boundary}")
            if not self.probe_old.wait_messages_drained(queue_names[key], timeout=15):
                stats = self.probe_old.stats(queue_names[key])
                raise RuntimeError(f"OLD queue {queue_names[key]} not empty at boundary: {stats}")
        self.timeline.add("old_drained_to_boundary", boundary_seq=boundary)
        old_topo_at_cutover = self.admin_old.snapshot(prefix, cfg.exchange_name)

        # ---- Phase 6: fence OLD, provision + start NEW, confirm cutover --
        for key in EXISTING_KEYS:
            qname = queue_names[key]
            expected = REPLICA_COUNTS[key]
            self.fleet.stop_role(key)  # fence/retire the old generation ownership
            declare_queue(cfg.new, qname, cfg.exchange_name)  # empty at barrier
            self.fleet.start_role(key, cfg.new, replica_count=expected)
            self._wait_consumer_count(cfg.new, qname, expected)
            self.timeline.add("cutover_handoff", role=key, from_generation="old",
                              to_generation="new", replicas=expected, boundary_seq=boundary)
        new_topo_at_cutover = self.admin_new.snapshot(prefix, cfg.exchange_name)

        confirmation = {
            "confirmed": True,
            "run_id": cfg.run_id,
            "confirmed_at": now_ts(),
            "boundary_seq": boundary,
            "active_generation": "new",
            "roles": EXISTING_KEYS,
            "protocol": "drain-through-boundary -> fence-old -> declare-new -> start-new -> confirm",
        }
        cfg.write_json("cutover_confirmation.json", confirmation)
        self.timeline.add("cutover_confirmed", **{k: v for k, v in confirmation.items() if k != "confirmed_at"})
        self.producer.resume()
        self.timeline.add("producer_resumed_after_cutover")

        # ---- Phase 7: late subscription strictly after confirmation ------
        self.producer.wait_event("barrier_reached", seq=late_boundary, timeout=90)
        self.timeline.add("barrier_late", seq=late_boundary)
        late_queue = cfg.indep_queue("late")
        declare_queue(cfg.new, late_queue, cfg.exchange_name)
        self.fleet.register_role("late", "independent", late_queue)
        self._start_role("late", cfg.new, 1)
        late_registration = {
            "subscription_id": "late",
            "queue": late_queue,
            "broker": "new",
            "boundary_seq": late_boundary,
            "declared_at": now_ts(),
            "after_confirmation": True,
            "confirmation_boundary_seq": boundary,
        }
        cfg.write_json("late_subscription.json", late_registration)
        self.timeline.add("late_subscription_declared", **late_registration)
        self.producer.resume()

        # ---- Phase 8: wait for the full 500-event stream and NEW catchup --
        done_event = self.producer.wait_done(timeout=120)
        producer_report = done_event.get("report")
        report_file = cfg.run_dir / "producer_report.json"
        if producer_report is None and report_file.exists():
            producer_report = json.loads(report_file.read_text(encoding="utf-8"))
        self.timeline.add("producer_done", events=(producer_report or {}).get("events"))

        for key in EXISTING_KEYS:
            if not self.fleet.roles[key].ledger.wait_for_seq(cfg.events, timeout=60):
                raise RuntimeError(f"NEW role {key} did not reach seq {cfg.events}")
        late_ledger = self.fleet.roles["late"].ledger
        if not late_ledger.wait_for_count(cfg.events - late_boundary, timeout=60):
            raise RuntimeError("late subscription did not receive its full suffix")
        for key in EXISTING_KEYS:
            if not self.probe_new.wait_messages_drained(queue_names[key], timeout=45):
                raise RuntimeError(f"NEW queue {queue_names[key]} did not drain")
        if not self.probe_new.wait_messages_drained(late_queue, timeout=45):
            raise RuntimeError("late queue did not drain")
        self.timeline.add("new_catchup_complete", last_publish_seq=self._latest_publish_seq())

        # ---- Phase 9: switch back to OLD; drain mirrored OLD tails --------
        switchback_tails: dict[str, dict] = {}
        for key in EXISTING_KEYS:
            qname = queue_names[key]
            old_stats = self.probe_old.stats(qname) or (-1, -1)
            switchback_tails[key] = {"old_tail_ready_before": old_stats[0],
                                     "old_tail_consumers_before": old_stats[1]}
            self._start_role(key, cfg.old, REPLICA_COUNTS[key])  # stops NEW replicas first
        self.timeline.add("switchback_start", tails=switchback_tails)
        for key in EXISTING_KEYS:
            qname = queue_names[key]
            drained_ok = self.probe_old.wait_messages_drained(qname, timeout=60)
            switchback_tails[key]["drained"] = drained_ok
        self.timeline.add("switchback_tail_drained", tails=switchback_tails)

        # ---- Phase 10: final graceful reload on the OLD authoritative fleet
        for key in EXISTING_KEYS:
            self.fleet.reload_role(key, cfg.old, REPLICA_COUNTS[key])
            self._wait_consumer_count(cfg.old, queue_names[key], REPLICA_COUNTS[key])
        self.timeline.add("final_reload", generation="old")
        time.sleep(1.0)

        # ---- Phase 11: broker-side snapshots + evaluation ----------------
        old_final = self.admin_old.snapshot(prefix, cfg.exchange_name)
        new_final = self.admin_new.snapshot(prefix, cfg.exchange_name)

        # Authoritative AMQP runtime stats for every queue on both generations.
        amqp_stats: dict[str, dict[str, dict | None]] = {"old": {}, "new": {}}
        all_role_keys = list(EXISTING_KEYS) + ["late"]
        for key in all_role_keys:
            qname = self._queue_name(key)
            old_stat = self.probe_old.stats(qname)
            new_stat = self.probe_new.stats(qname)
            amqp_stats["old"][qname] = (
                {"messages": old_stat[0], "consumers": old_stat[1]} if old_stat else None
            )
            amqp_stats["new"][qname] = (
                {"messages": new_stat[0], "consumers": new_stat[1]} if new_stat else None
            )
        self.timeline.add("settled")

        role_snapshots = {key: self.fleet.roles[key].ledger.snapshot() for key in list(EXISTING_KEYS) + ["late"]}
        publish_seqs = []
        publish_path = cfg.run_dir / "publish.jsonl"
        for line in publish_path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                publish_seqs.append(int(json.loads(line)["seq"]))

        evidence = {
            "producer_report": producer_report,
            "publish_seqs": publish_seqs,
            "role_snapshots": role_snapshots,
            "backlog": backlog_evidence,
            "cutover_confirmation": confirmation,
            "late_registration": late_registration,
            "broker_topology": {
                "old_final": old_final,
                "new_final": new_final,
                "old_at_cutover": old_topo_at_cutover,
                "new_at_cutover": new_topo_at_cutover,
            },
            "broker_amqp_stats": amqp_stats,
            "timeline_phases": self.timeline.phases(),
            "switchback_tails": switchback_tails,
        }
        report = evaluate_aligned(cfg, evidence)
        write_report(report, self.report_path)
        cfg.write_json("evidence.json", evidence)
        return report
