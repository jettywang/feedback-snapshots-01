"""Multi-container peer entry point for ``.feedback/lab.py --peers 3``.

Peer index -> role (``LAB_PEER``):

* 0 ``coordinator``  : runs the publish/cutover timeline against both Redis,
                       waits for the consumer fleets to drain, evaluates the
                       shared evidence and writes ``report.json``.
* 1 ``consumer-old`` : two fair consumer replicas on ``LAB_OLD_*``.
* 2 ``consumer-new`` : two fair consumer replicas on ``LAB_NEW_*``.

All peers share the bind-mounted ``/work`` run directory (run id is
``LAB_EXPERIMENT``) and coordinate readiness/stop through Redis keys.
For the single-container path use ``python -m priority_cutover_lab.acceptance
live`` instead (four consumer threads in one process).
"""
from __future__ import annotations

import json
import logging
import os
import threading
import time

from .config import LabConfig, load_config
from .consumer import FairConsumerReplica, JsonlSink
from .cutover import CutoverPublisher
from .drill import Timeline, build_plan, redis_client, wait_drain
from .state import StateStore
from .verify import evaluate_run

logger = logging.getLogger('priority_cutover_lab.peer')

ROLE_BY_PEER = {0: 'coordinator', 1: 'consumer-old', 2: 'consumer-new'}
CONSUMER_ROLES = {
    'consumer-old': ('old', ('old-a', 'old-b')),
    'consumer-new': ('new', ('new-a', 'new-b', 'new-c', 'new-d')),
}
READY_TIMEOUT_S = 40


def role_name() -> str:
    explicit = os.environ.get('PCL_ROLE')
    if explicit:
        return explicit
    peer = int(os.environ.get('LAB_PEER', '0') or 0)
    return ROLE_BY_PEER.get(peer, 'coordinator')


def _ready_key(cfg: LabConfig, role: str) -> str:
    return f'{cfg.prefix}:ready:{role}'


def run_consumer_role(cfg: LabConfig, role: str) -> int:
    side_name, role_ids = CONSUMER_ROLES[role]
    endpoint = cfg.old if side_name == 'old' else cfg.new
    client = redis_client(endpoint)
    client.ping()
    authority = redis_client(cfg.new)
    mirror = redis_client(cfg.old)
    store = StateStore(authority, prefix=cfg.prefix, mirror=mirror)
    stop = threading.Event()
    replicas: list[FairConsumerReplica] = []
    for role_id in role_ids:
        replica = FairConsumerReplica(
            cfg, role=role_id, side=endpoint, store=store, side_client=client,
            starts_sink=JsonlSink(cfg.run_dir / f'starts-{role_id}.jsonl'),
            ledger_sink=JsonlSink(cfg.run_dir / f'ledger-{role_id}.jsonl'),
            stop_event=stop)
        replica.start()
        replicas.append(replica)
    # Mark readiness once each replica has declared its queue.
    deadline = time.monotonic() + READY_TIMEOUT_S
    while time.monotonic() < deadline and not all(r.ready.is_set() for r in replicas):
        time.sleep(0.1)
    for role_id in role_ids:
        store.client.set(_ready_key(cfg, role_id), '1')
    logger.info('%s fleet ready: %s', role, role_ids)

    while not store.stop_requested():
        if stop.wait(0.2):
            break
    stop.set()
    for replica in replicas:
        replica.stop(timeout=20)
    stats = {r.role: r.stats for r in replicas}
    (cfg.run_dir / f'peer-stats-{role}.json').write_text(
        json.dumps(stats, ensure_ascii=False, indent=2), encoding='utf-8')
    return 0


def _wait_consumers_ready(cfg: LabConfig, store: StateStore) -> None:
    wanted = [role_id for _, role_ids in CONSUMER_ROLES.values() for role_id in role_ids]
    deadline = time.monotonic() + READY_TIMEOUT_S
    while time.monotonic() < deadline:
        ready = {r for r in wanted if store.client.get(_ready_key(cfg, r)) == '1'}
        if ready == set(wanted):
            print('all four independent consumer replicas ready', flush=True)
            return
        time.sleep(0.2)
    missing = set(wanted) - {r for r in wanted
                             if store.client.get(_ready_key(cfg, r)) == '1'}
    raise RuntimeError(f'consumer readiness timeout; missing {sorted(missing)}')


def run_coordinator(cfg: LabConfig) -> int:
    logging.basicConfig(level=logging.INFO,
                        format='%(asctime)s %(levelname)s %(name)s: %(message)s')
    run_dir = cfg.ensure_dirs()
    timeline = Timeline(run_dir / 'timeline.jsonl')
    timeline.add('peer_run_start', peer=os.environ.get('LAB_PEER'),
                run_id=cfg.run_id)
    old_client = redis_client(cfg.old)
    new_client = redis_client(cfg.new)
    old_client.ping()
    new_client.ping()
    store = StateStore(authority=new_client, prefix=cfg.prefix, mirror=old_client)
    store.purge()
    for client in (old_client, new_client):
        for key in client.scan_iter(match=f'*{cfg.run_id}*', count=500):
            client.delete(key)

    plan = build_plan(cfg)
    timeline.add('plan_built', tasks=len(plan.tasks))

    from .baseline import LegacyProbe
    baseline = LegacyProbe(cfg, old_client).run()
    for client in (old_client, new_client):
        for key in client.scan_iter(match=f'*{cfg.run_id}*legacy*', count=500):
            client.delete(key)
    old_client.delete('unacked', 'unacked_index', 'unacked_mutex')
    timeline.add('baseline_done', urgent_p99=baseline.get('urgent_p99_ms'))

    publisher = CutoverPublisher(cfg)
    publisher.declare_topology()
    _wait_consumers_ready(cfg, store)

    # OLD phase: pre-cutover low backlog.
    publisher.set_phase('old')
    for spec in plan.by_kind('low-seed'):
        publisher.publish_task(spec.body(), biz=spec.biz,
                               priority_class=spec.priority_class,
                               priority=spec.priority, phase='old')
    timeline.add('old_seed_published')
    time.sleep(0.4)

    # DUAL phase migration window.
    publisher.set_phase('dual')
    store.set_phase('dual')
    dual_bg = [t for t in plan.tasks if t.kind in ('low', 'normal-slow',
                                                   'fail-once', 'poison')]
    for spec in dual_bg:
        publisher.publish_task(spec.body(), biz=spec.biz,
                               priority_class=spec.priority_class,
                               priority=spec.priority, phase='dual')
        time.sleep(0.012)
    urgent_mixed = plan.by_kind('urgent')
    for burst_start in range(0, len(urgent_mixed), 12):
        for spec in urgent_mixed[burst_start:burst_start + 12]:
            publisher.publish_task(spec.body(), biz=spec.biz,
                                   priority_class=spec.priority_class,
                                   priority=spec.priority, phase='dual')
        time.sleep(0.12)
    timeline.add('dual_window_published', failures=publisher.failure_count())
    wait_drain([old_client, new_client], cfg, timeout_s=60)

    # NEW phase healthy urgent benchmark.
    publisher.set_phase('new')
    store.set_phase('new')
    time.sleep(0.6)
    for spec in plan.by_kind('urgent-bench'):
        publisher.publish_task(spec.body(), biz=spec.biz,
                               priority_class=spec.priority_class,
                               priority=spec.priority, phase='new')
    timeline.add('urgent_bench_published')
    wait_drain([old_client, new_client], cfg, timeout_s=60)

    # Rollback.
    rollback = plan.by_kind('rollback')
    for spec in rollback[:8]:
        publisher.publish_task(spec.body(), biz=spec.biz,
                               priority_class=spec.priority_class,
                               priority=spec.priority, phase='rollback')
    for spec in rollback[8:]:
        publisher.publish_task(spec.body(), biz=spec.biz,
                               priority_class=spec.priority_class,
                               priority=spec.priority, phase='old-rollback')
    wait_drain([old_client, new_client], cfg, timeout_s=45)

    with (run_dir / 'publish.jsonl').open('w', encoding='utf-8') as handle:
        for outcome in publisher.outcomes:
            handle.write(json.dumps(outcome.as_row(), ensure_ascii=False) + '\n')

    # Let consumer replicas finish their last acks, then ask them to stop.
    time.sleep(1.0)
    store.request_stop()
    deadline = time.monotonic() + 25
    while time.monotonic() < deadline:
        stats_files = list(run_dir.glob('peer-stats-consumer-*.json'))
        if len(stats_files) >= 2:
            break
        time.sleep(0.2)
    time.sleep(0.5)

    report = evaluate_run(cfg, plan, publisher=publisher, store=store,
                          old_client=old_client, new_client=new_client,
                          baseline=baseline)
    (run_dir / 'report.json').write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
    print(f"PCL_REPORT {run_dir / 'report.json'}", flush=True)
    for check in report['checks']:
        print(f"[{'PASS' if check['ok'] else 'FAIL'}] {check['name']}: "
              f"{check['detail']}", flush=True)
    print('PCL_ACCEPTANCE_PASS' if report['acceptance_pass']
          else 'PCL_ACCEPTANCE_FAIL', flush=True)
    publisher.close()
    return 0 if report['acceptance_pass'] else 1


def main() -> int:
    role = role_name()
    cfg = load_config()
    cfg.ensure_dirs()
    if role == 'coordinator':
        return run_coordinator(cfg)
    if role in CONSUMER_ROLES:
        return run_consumer_role(cfg, role)
    raise SystemExit(f'unknown peer role {role!r}')


if __name__ == '__main__':
    raise SystemExit(main())
