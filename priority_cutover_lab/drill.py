"""End-to-end T26 drill: priority fairness + dual-Redis cutover + exactly-once.

Runs entirely in one process with independent consumer threads (each its own
Kombu connection/channel); the same entry point is used inside the Linux lab
against ``LAB_OLD_*`` / ``LAB_NEW_*`` and on a developer host against two
loopback Redis servers started by :mod:`priority_cutover_lab.acceptance`.
"""
from __future__ import annotations

import json
import logging
import threading
import time
from pathlib import Path
from typing import Any

import redis

from .baseline import LegacyProbe
from .config import LabConfig, load_config
from .consumer import FairConsumerReplica, JsonlSink
from .cutover import CutoverPublisher
from .metrics import now_ms
from .state import StateStore
from .verify import evaluate_run, queue_depths, unacked_depth
from .workload import WorkloadPlan

logger = logging.getLogger('priority_cutover_lab.drill')


def redis_client(endpoint):
    return redis.Redis(**endpoint.redis_kwargs())


def wait_drain(clients, cfg: LabConfig, timeout_s: float = 75.0,
               settle_s: float = 0.25) -> bool:
    deadline = time.monotonic() + timeout_s
    idle_since: float | None = None
    while time.monotonic() < deadline:
        depths = [sum(queue_depths(client, cfg).values()) for client in clients]
        unacked = [unacked_depth(client) for client in clients]
        if all(d == 0 for d in depths) and all(u == 0 for u in unacked):
            if idle_since is None:
                idle_since = time.monotonic()
            elif time.monotonic() - idle_since >= settle_s:
                return True
        else:
            idle_since = None
        time.sleep(0.1)
    return False


class Timeline:
    def __init__(self, path: Path):
        self.path = path
        self.rows: list[dict[str, Any]] = []
        self._lock = threading.Lock()

    def add(self, phase: str, **detail) -> dict[str, Any]:
        row = {'t_ms': round((time.monotonic() - self._t0) * 1000, 1),
               'wall_ms': round(now_ms(), 3), 'phase': phase, **detail}
        with self._lock:
            self.rows.append(row)
            with self.path.open('a', encoding='utf-8') as handle:
                handle.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + '\n')
        return row

    _t0 = time.monotonic()


def build_plan(cfg: LabConfig) -> WorkloadPlan:
    import os
    kwargs = {'run_id': cfg.run_id}
    for field_name, env_name in (
            ('seed_low', 'PCL_SEED_LOW'), ('urgent_bench', 'PCL_URGENT_BENCH'),
            ('urgent_mixed', 'PCL_URGENT_MIXED'), ('normal_slow', 'PCL_NORMAL_SLOW')):
        if os.environ.get(env_name):
            kwargs[field_name] = int(os.environ[env_name])
    return WorkloadPlan(**kwargs).build()


def _start_fleet(cfg: LabConfig, store: StateStore, old_client, new_client,
                  run_dir: Path) -> list[FairConsumerReplica]:
    fleet: list[FairConsumerReplica] = []
    specs = [
        ('old-a', cfg.old, old_client),
        ('old-b', cfg.old, old_client),
        ('new-a', cfg.new, new_client),
        ('new-b', cfg.new, new_client),
    ]
    for role, endpoint, side_client in specs:
        sink_starts = JsonlSink(run_dir / f'starts-{role}.jsonl')
        sink_ledger = JsonlSink(run_dir / f'ledger-{role}.jsonl')
        replica = FairConsumerReplica(
            cfg, role=role, side=endpoint, store=store,
            side_client=side_client, starts_sink=sink_starts,
            ledger_sink=sink_ledger)
        replica.start()
        fleet.append(replica)
    return fleet


def run_full(cfg: LabConfig | None = None, *, plan: WorkloadPlan | None = None,
             run_baseline: bool = True) -> dict[str, Any]:
    logging.basicConfig(level=logging.INFO,
                        format='%(asctime)s %(levelname)s %(name)s: %(message)s')
    cfg = cfg or load_config()
    run_dir = cfg.ensure_dirs()
    timeline = Timeline(run_dir / 'timeline.jsonl')
    timeline.add('run_start', run_id=cfg.run_id,
                old=f'{cfg.old.host}:{cfg.old.port}',
                new=f'{cfg.new.host}:{cfg.new.port}')

    old_client = redis_client(cfg.old)
    new_client = redis_client(cfg.new)
    old_client.ping()
    new_client.ping()

    store = StateStore(authority=new_client, prefix=cfg.prefix, mirror=old_client)
    # Unique run id makes a full prefix sweep safe; also sweep dash-encoded
    # Kombu queue keys and binding tables carrying the run id.
    store.purge()
    for client in (old_client, new_client):
        for key in client.scan_iter(match=f'*{cfg.run_id}*', count=500):
            client.delete(key)

    plan = plan or build_plan(cfg)
    timeline.add('plan_built', tasks=len(plan.tasks),
                unique=len(plan.unique_bizs), duplicates=len(plan.duplicate_bizs))

    baseline = None
    if run_baseline:
        timeline.add('baseline_start')
        probe = LegacyProbe(cfg, old_client)
        baseline = probe.run()
        timeline.add('baseline_done', **{k: v for k, v in baseline.items()
                                         if isinstance(v, (int, float, str, bool))})
        # Baseline keys carry the same run id; sweep them so drain audit is clean.
        for client in (old_client, new_client):
            for key in client.scan_iter(match=f'*{cfg.run_id}*legacy*', count=500):
                client.delete(key)
        # The baseline consumer shared the default unacked emulation keys on
        # the old generation; no main consumer exists yet, so clear any
        # bookkeeping the closed baseline channel left behind.
        old_client.delete('unacked', 'unacked_index', 'unacked_mutex')

    publisher = CutoverPublisher(cfg)
    publisher.declare_topology()
    timeline.add('topology_declared')

    stop_events: list[threading.Event] = []
    fleet: list[FairConsumerReplica] = []
    # The cutover target gets more independent replicas so the dedicated
    # healthy-urgent burst drains with a short queueing tail (P99 < 150 ms).
    replica_counts = {'old': 2, 'new': 4}

    def start_side(side_name: str) -> None:
        nonlocal fleet
        endpoints = {'old': (cfg.old, old_client),
                     'new': (cfg.new, new_client)}
        endpoint, client = endpoints[side_name]
        for index in range(replica_counts[side_name]):
            suffix = chr(ord('a') + index)
            role = f'{side_name}-{suffix}'
            stop = threading.Event()
            stop_events.append(stop)
            replica = FairConsumerReplica(
                cfg, role=role, side=endpoint, store=store,
                side_client=client,
                starts_sink=JsonlSink(run_dir / f'starts-{role}.jsonl'),
                ledger_sink=JsonlSink(run_dir / f'ledger-{role}.jsonl'),
                stop_event=stop)
            replica.start()
            fleet.append(replica)
        time.sleep(0.6)  # let connections/declares settle

    try:
        # ---- Phase OLD: pre-cutover low-priority backlog on the old Redis.
        start_side('old')
        publisher.set_phase('old')
        seed_specs = plan.by_kind('low-seed')
        for spec in seed_specs:
            publisher.publish_task(spec.body(), biz=spec.biz,
                                   priority_class=spec.priority_class,
                                   priority=spec.priority, phase='old')
        timeline.add('old_seed_published', count=len(seed_specs),
                     depths=queue_depths(old_client, cfg))
        time.sleep(0.4)

        # ---- Phase DUAL: migration window, both generations receive writes.
        publisher.set_phase('dual')
        store.set_phase('dual')
        start_side('new')
        timeline.add('dual_window_start', new_consumers=4)

        dual_kinds = ('low', 'normal-slow', 'fail-once', 'poison')
        dual_bg = [t for t in plan.tasks if t.kind in dual_kinds]
        for spec in dual_bg:
            publisher.publish_task(spec.body(), biz=spec.biz,
                                   priority_class=spec.priority_class,
                                   priority=spec.priority, phase='dual')
            time.sleep(0.012)

        urgent_mixed = plan.by_kind('urgent')
        for burst_start in range(0, len(urgent_mixed), 12):
            burst = urgent_mixed[burst_start:burst_start + 12]
            for spec in burst:
                publisher.publish_task(spec.body(), biz=spec.biz,
                                       priority_class=spec.priority_class,
                                       priority=spec.priority, phase='dual')
            # Extra duplicate business-number sends inside the migration window.
            for dup_biz in _duplicate_bizs(plan, dual_bg, burst_start):
                dup_spec = next(t for t in dual_bg if t.biz == dup_biz)
                publisher.publish_task(
                    dup_spec.body(), biz=dup_spec.biz,
                    priority_class=dup_spec.priority_class,
                    priority=dup_spec.priority, phase='dual',
                    extra_headers={'x-duplicate-send': '1'})
            time.sleep(0.12)

        timeline.add('dual_window_published',
                     outcomes=len(publisher.outcomes),
                     failures=publisher.failure_count(),
                     old_depths=queue_depths(old_client, cfg),
                     new_depths=queue_depths(new_client, cfg))
        drained_dual = wait_drain([old_client, new_client], cfg, timeout_s=60)
        timeline.add('dual_drained', drained=drained_dual)

        # ---- Phase NEW: settled cutover, dedicated healthy urgent P99 stream.
        publisher.set_phase('new')
        store.set_phase('new')
        time.sleep(0.6)
        bench_specs = plan.by_kind('urgent-bench')
        bench_started = time.monotonic()
        for spec in bench_specs:
            publisher.publish_task(spec.body(), biz=spec.biz,
                                   priority_class=spec.priority_class,
                                   priority=spec.priority, phase='new')
        bench_publish_s = round(time.monotonic() - bench_started, 3)
        timeline.add('urgent_bench_published', count=len(bench_specs),
                     publish_seconds=bench_publish_s)
        wait_drain([old_client, new_client], cfg, timeout_s=60)

        # ---- Phase ROLLBACK: dual write then old-authoritative tail.
        rollback = plan.by_kind('rollback')
        for spec in rollback[:8]:
            publisher.publish_task(spec.body(), biz=spec.biz,
                                   priority_class=spec.priority_class,
                                   priority=spec.priority, phase='rollback')
        for spec in rollback[8:]:
            publisher.publish_task(spec.body(), biz=spec.biz,
                                   priority_class=spec.priority_class,
                                   priority=spec.priority, phase='old-rollback')
        store.set_phase('old-rollback')
        timeline.add('rollback_published')
        wait_drain([old_client, new_client], cfg, timeout_s=45)
    finally:
        timeline.add('stop_consumers')
        for replica in fleet:
            replica.stop(timeout=20)
        publisher.close()

    # Give channel-close restore/ack bookkeeping a moment to settle.
    time.sleep(0.5)
    final_drain = wait_drain([old_client, new_client], cfg, timeout_s=20,
                             settle_s=0.2)
    timeline.add('final_drain', drained=final_drain,
                 old_unacked=unacked_depth(old_client),
                 new_unacked=unacked_depth(new_client))

    with (run_dir / 'publish.jsonl').open('w', encoding='utf-8') as handle:
        for outcome in publisher.outcomes:
            handle.write(json.dumps(outcome.as_row(), ensure_ascii=False) + '\n')

    report = evaluate_run(
        cfg, plan, publisher=publisher, store=store,
        old_client=old_client, new_client=new_client, baseline=baseline)
    report['bench_publish_seconds'] = bench_publish_s
    report['final_drain'] = final_drain
    (run_dir / 'report.json').write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
    manifest = {
        'run_id': cfg.run_id, 'run_dir': str(run_dir),
        'endpoints': report['endpoints'], 'counts': report['counts'],
        'acceptance_pass': report['acceptance_pass'],
        'files': ['report.json', 'manifest.json', 'timeline.jsonl',
                  'publish.jsonl', 'baseline.json',
                  *[p.name for p in sorted(run_dir.glob('starts-*.jsonl'))],
                  *[p.name for p in sorted(run_dir.glob('ledger-*.jsonl'))]],
    }
    (run_dir / 'manifest.json').write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2), encoding='utf-8')

    print(f"PCL_REPORT {run_dir / 'report.json'}")
    for check in report['checks']:
        print(f"[{'PASS' if check['ok'] else 'FAIL'}] {check['name']}: {check['detail']}")
    print('PCL_ACCEPTANCE_PASS' if report['acceptance_pass']
          else 'PCL_ACCEPTANCE_FAIL')
    return report


def _duplicate_bizs(plan: WorkloadPlan, dual_specs, burst_index: int):
    """Pick a few deterministic duplicate-send biz values from dual tasks."""
    if not plan.duplicate_bizs:
        return []
    wanted = plan.duplicate_bizs[burst_index % len(plan.duplicate_bizs):]
    dual_biz = {t.biz for t in dual_specs}
    return [b for b in wanted if b in dual_biz][:1]


def main() -> int:
    import argparse
    parser = argparse.ArgumentParser(description='T26 priority cutover drill')
    parser.add_argument('--run-id', default=None)
    parser.add_argument('--no-baseline', action='store_true')
    args = parser.parse_args()
    cfg = load_config(args.run_id)
    report = run_full(cfg, run_baseline=not args.no_baseline)
    return 0 if report['acceptance_pass'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
