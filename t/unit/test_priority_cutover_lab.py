"""Broker-free unit tests for the T26 priority cutover reference package."""
from __future__ import annotations

import json

import pytest

from priority_cutover_lab.metrics import percentile
from priority_cutover_lab.policy import BandView, FairnessPolicy, fair_order
from priority_cutover_lab.state import (
    StateStore, WON_NEW, WON_REACQUIRED, LOST_IN_FLIGHT, LOST_TERMINAL,
)
from priority_cutover_lab.workload import WorkloadPlan
from priority_cutover_lab.fair_transport import FairPriorityChannel


class MemoryRedis:
    """Minimal in-memory Redis implementing the commands the state layer uses."""

    def __init__(self):
        self.hash: dict[str, dict[str, str]] = {}
        self.string: dict[str, str] = {}
        self.list: dict[str, list[str]] = {}
        self.set: dict[str, set[str]] = {}

    def _h(self, key):
        return self.hash.setdefault(key, {})

    def hget(self, key, field):
        return self._h(key).get(field)

    def hset(self, key, field=None, value=None, mapping=None):
        table = self._h(key)
        if mapping:
            table.update(mapping)
            return len(mapping)
        table[field] = value
        return 1

    def hsetnx(self, key, field, value):
        table = self._h(key)
        if field in table:
            return 0
        table[field] = value
        return 1

    def hexists(self, key, field):
        return field in self._h(key)

    def hgetall(self, key):
        return dict(self._h(key))

    def hlen(self, key):
        return len(self._h(key))

    def get(self, key):
        return self.string.get(key)

    def set(self, key, value):
        self.string[key] = str(value)
        return True

    def incr(self, key):
        value = int(self.string.get(key, '0')) + 1
        self.string[key] = str(value)
        return value

    def rpush(self, key, *values):
        self.list.setdefault(key, []).extend(str(v) for v in values)
        return len(self.list[key])

    def lrange(self, key, start, end):
        items = self.list.get(key, [])
        if end == -1:
            end = len(items) - 1
        return items[start:end + 1]

    def sadd(self, key, *members):
        target = self.set.setdefault(key, set())
        before = len(target)
        target.update(str(m) for m in members)
        return len(target) - before

    def sismember(self, key, member):
        return str(member) in self.set.get(key, set())

    def smembers(self, key):
        return set(self.set.get(key, set()))

    def delete(self, *keys):
        count = 0
        for key in keys:
            count += sum(key in store for store in
                         (self.hash, self.string, self.list, self.set))
            self.hash.pop(key, None)
            self.string.pop(key, None)
            self.list.pop(key, None)
            self.set.pop(key, None)
        return count

    def scan_iter(self, match=None, count=None):
        import fnmatch
        keys = list(self.hash) + list(self.string) + list(self.list) + list(self.set)
        for key in keys:
            if match is None or fnmatch.fnmatch(key, match):
                yield key

    def ping(self):
        return True


@pytest.fixture
def stores():
    authority = MemoryRedis()
    mirror = MemoryRedis()
    store = StateStore(authority, prefix='pcl-test-run', mirror=mirror,
                       lease_ms=1000)
    return store, authority, mirror


def test_policy_urgent_first_when_healthy():
    decision = fair_order([
        BandView(0, 0, 'q', 10, oldest_age_ms=20),
        BandView(1, 3, 'q3', 0),
        BandView(2, 6, 'q6', 1, oldest_age_ms=10),
        BandView(3, 9, 'q9', 3, oldest_age_ms=5),
    ], promote_after_ms=500, fair_slice_streak=2)
    assert decision.chosen == 3
    assert decision.reason == 'urgent-first'
    assert decision.order[0] == 3
    # The permutation covers every band exactly once.
    assert sorted(decision.order) == [0, 1, 2, 3]


def test_policy_aging_promotes_starved_low_band():
    decision = FairnessPolicy(500, 2).decide([
        BandView(0, 0, 'q', 5, oldest_age_ms=900),
        BandView(3, 9, 'q9', 3, oldest_age_ms=5),
    ])
    assert decision.chosen == 0
    assert decision.reason == 'aging-promotion'


def test_policy_fair_slice_after_high_streak():
    decision = FairnessPolicy(500, 2).decide([
        BandView(0, 0, 'q', 5, oldest_age_ms=10),
        BandView(3, 9, 'q9', 3, oldest_age_ms=5),
    ], high_streak=2)
    assert decision.chosen == 0
    assert decision.reason == 'fair-slice'
    assert decision.high_streak == 0


def test_policy_high_streak_increments_for_high_choice():
    decision = FairnessPolicy(500, 2).decide([
        BandView(0, 0, 'q', 5, oldest_age_ms=10),
        BandView(3, 9, 'q9', 3, oldest_age_ms=5),
    ], high_streak=0)
    assert decision.chosen == 3
    assert decision.high_streak == 1


def test_claim_gate_and_single_effect(stores):
    store, authority, mirror = stores
    first = store.claim('biz-1', 'consumer-a', 'new')
    assert first.won and first.kind == WON_NEW and first.attempts == 1

    # A dual-write mirror arriving while the first owner is in flight loses.
    duplicate = store.claim('biz-1', 'consumer-b', 'old')
    assert not duplicate.won and duplicate.kind == LOST_IN_FLIGHT

    effect, created = store.complete_succeeded(
        'biz-1', owner='consumer-a', side='new', wait_ms=12.5)
    assert created is True and effect['seq'] == 1

    # A later delivery of the completed business number is terminal-duplicate.
    late = store.claim('biz-1', 'consumer-b', 'old')
    assert late.terminal and late.kind == LOST_TERMINAL
    second_effect, created_again = store.complete_succeeded(
        'biz-1', owner='consumer-b', side='old')
    assert created_again is False
    assert second_effect['seq'] == 1

    terminal = store.get_terminal('biz-1')
    assert terminal['state'] == 'succeeded'
    assert terminal['effect_seq'] == 1
    # Terminal record is mirrored to the other generation.
    assert mirror.hget(store.k_terminal, 'biz-1') is not None
    assert authority.get(store.k_effect_seq) == '1'


def test_redelivery_reacquires_and_poison_dead_letters(stores):
    store, _, mirror = stores
    claim = store.claim('fail-1', 'c', 'new')
    assert claim.won
    store.record_retry('fail-1', owner='c', side='new', attempts=1,
                       reason='injected')
    redelivered = store.claim('fail-1', 'c', 'new', redelivered=True)
    assert redelivered.won and redelivered.kind == WON_REACQUIRED
    assert redelivered.attempts == 2
    store.complete_succeeded('fail-1', owner='c', side='new', attempts=2)
    assert store.get_terminal('fail-1')['state'] == 'succeeded'
    assert any(h['state'] == 'requeued'
               for h in store.get_terminal('fail-1')['history'])

    poison = store.claim('poison-1', 'c', 'new')
    assert poison.won
    store.record_retry('poison-1', owner='c', side='new', attempts=1,
                       reason='boom')
    again = store.claim('poison-1', 'c', 'new', redelivered=True)
    assert again.attempts == 2
    store.mark_terminal('poison-1', 'dead', owner='c', side='new',
                        attempts=2, reason='exhausted')
    assert 'poison-1' in store.dead_biz()
    assert store.get_terminal('poison-1')['state'] == 'dead'
    assert mirror.sismember(store.k_dead, 'poison-1')


def test_stale_lease_allows_reclaim(stores):
    store, _, _ = stores
    first = store.claim('stale-1', 'crashed', 'old', now=1_000_000.0)
    assert first.won
    # Lease is 1000 ms; a non-redelivered copy after the lease may reclaim.
    second = store.claim('stale-1', 'reaper', 'new', now=1_002_000.0)
    assert second.won and second.kind == WON_REACQUIRED
    assert second.record['owner'] == 'reaper'


def test_start_records_and_side_lists(stores):
    store, _, old_client = stores
    row = {'biz': 'b', 'role': 'old-a', 'side': 'old', 'wait_ms': 3.0}
    store.record_start(row, side_client=old_client, side='old')
    assert len(store.start_records()) == 1
    assert len(store.side_start_records('old', old_client)) == 1


def test_workload_plan_shape():
    plan = WorkloadPlan(run_id='unit', seed_low=5, background_low=2,
                        normal_slow=3, urgent_mixed=10, urgent_bench=20,
                        duplicates=4, fail_once=2, poison=1, rollback=3).build()
    assert len(plan.tasks) == 46
    assert len(set(plan.unique_bizs)) == len(plan.tasks)
    assert len(plan.by_kind('urgent-bench')) == 20
    assert all(t.priority == 9 for t in plan.by_kind('urgent-bench'))
    assert all(t.priority == 0 for t in plan.by_kind('low-seed'))


def test_percentile_nearest_rank():
    assert percentile(list(range(1, 101)), 99) == 99
    assert percentile([1, 2, 3], 99) == 3
    assert percentile([], 99) == 0.0


def test_fair_channel_age_parsing():
    payload = {
        'body': '{}',
        'headers': {'x-enqueued-ms': str(now_ms_minus(120))},
        'properties': {'priority': 9},
    }
    age = FairPriorityChannel._pcl_oldest_age_ms(json.dumps(payload))
    assert age is not None and 100 <= age <= 200


def now_ms_minus(delta_ms):
    import time
    return time.time() * 1000 - delta_ms


def test_fair_channel_reorders_pop_keys():
    channel = object.__new__(FairPriorityChannel)
    channel.priority_steps = (0, 3, 6, 9)
    channel.global_keyprefix = ''
    channel.unacked_key = 'unacked'
    channel.unacked_index_key = 'unacked_index'
    channel._pcl_high_streak = 0
    channel._pcl_band_keys = []
    channel._pcl_policy = FairnessPolicy(500, 2)

    views = [
        BandView(0, 0, 'q', 40, oldest_age_ms=800),
        BandView(1, 3, 'q\x06\x163', 0, None),
        BandView(2, 6, 'q\x06\x166', 0, None),
        BandView(3, 9, 'q\x06\x169', 12, oldest_age_ms=4),
    ]
    channel._pcl_band_views = lambda queue, client: views
    import contextlib
    channel.conn_or_acquire = lambda client=None: contextlib.nullcontext(object())

    keys, args = FairPriorityChannel._pop_unacked_args(channel, ['q'], [True])
    # Layout: unacked hash, index, 4 band keys, wake key = 7 keys.
    assert len(keys) == 7
    # Aging promotion puts the low band (canonical 0) first.
    assert keys[2] == 'q'
    assert channel._pcl_band_keys[0] == 'q'
    assert channel._pcl_last_decision.chosen == 0
    # Args carry the pop score timestamp and the per-queue record flag.
    assert args[-1] == '1'


class FakeEvalRedis(MemoryRedis):
    def llen(self, key):
        return len(self.list.get(key, []))


class FakePublisher:
    def __init__(self, outcomes):
        self.outcomes = outcomes
        self.failures = [o for o in outcomes if not o.ok]

    def latency_summary(self, side=None):
        ok = [o.latency_ms for o in self.outcomes if o.ok]
        return {'count': len(ok), 'p99_ms': percentile(ok, 99), 'max_ms': max(ok or [0])}


def _write_jsonl(path, rows):
    path.write_text('\n'.join(json.dumps(r) for r in rows), encoding='utf-8')


def test_evaluate_run_all_checks_pass_with_synthetic_evidence(tmp_path):
    from priority_cutover_lab.config import LabConfig, Endpoint
    from priority_cutover_lab.verify import evaluate_run
    from priority_cutover_lab.cutover import PublishOutcome

    old_c, new_c = FakeEvalRedis(), FakeEvalRedis()
    cfg = LabConfig(run_id='evaltest',
                    old=Endpoint('old', '127.0.0.1', 6379),
                    new=Endpoint('new', '127.0.0.1', 6380),
                    run_dir=tmp_path)
    store = StateStore(new_c, prefix=cfg.prefix, mirror=old_c)
    plan = WorkloadPlan(run_id='evaltest', seed_low=4, background_low=2,
                        normal_slow=2, urgent_mixed=4, urgent_bench=20,
                        duplicates=0, fail_once=2, poison=1, rollback=2).build()

    # Consumer start records: four roles, realistic waits.
    starts = []
    roles = [('old-a', 'old'), ('old-b', 'old'),
             ('new-a', 'new'), ('new-b', 'new')]
    for spec in plan.tasks:
        role, side = roles[spec.seq % 4]
        if spec.kind == 'urgent-bench':
            wait = 8 + (spec.seq % 12)  # well under 150 ms
        elif spec.kind == 'low-seed':
            wait = 120 + spec.seq * 40   # max well under 2000 ms
        else:
            wait = 20 + spec.seq
        starts.append({'biz': spec.biz, 'role': role, 'side': side,
                       'wait_ms': wait, 'redelivered': False,
                       'kind': spec.kind, 'priority_class': spec.priority_class})
    _write_jsonl(tmp_path / 'starts-old-a.jsonl', starts[:len(starts) // 2])
    _write_jsonl(tmp_path / 'starts-new-a.jsonl', starts[len(starts) // 2:])

    ledger = []
    for spec in plan.tasks:
        if spec.kind == 'fail-once':
            store.claim(spec.biz, 'c', 'new')
            store.record_retry(spec.biz, owner='c', side='new', attempts=1, reason='x')
            claim = store.claim(spec.biz, 'c', 'new', redelivered=True)
            store.complete_succeeded(spec.biz, owner='c', side='new',
                                     attempts=claim.attempts, wait_ms=30)
            ledger.append({'biz': spec.biz, 'outcome': 'requeued', 'attempts': 1})
            ledger.append({'biz': spec.biz, 'outcome': 'executed',
                           'effect_seq': store.effect_map()[spec.biz]['seq']})
        elif spec.kind == 'poison':
            store.claim(spec.biz, 'c', 'new')
            store.record_retry(spec.biz, owner='c', side='new', attempts=1, reason='x')
            store.claim(spec.biz, 'c', 'new', redelivered=True)
            store.mark_terminal(spec.biz, 'dead', owner='c', side='new',
                                attempts=2, reason='boom')
            ledger.append({'biz': spec.biz, 'outcome': 'dead', 'attempts': 2})
        else:
            claim = store.claim(spec.biz, 'c', 'new')
            effect, _ = store.complete_succeeded(
                spec.biz, owner='c', side='new', attempts=claim.attempts,
                wait_ms=20, kind=spec.kind)
            ledger.append({'biz': spec.biz, 'outcome': 'executed',
                           'effect_seq': effect['seq']})
    _write_jsonl(tmp_path / 'ledger-all.jsonl', ledger)

    outcomes = []
    for phase, sides in (('old', ('old',)), ('dual', ('old', 'new')),
                        ('new', ('new',)), ('rollback', ('old', 'new'))):
        for spec in plan.tasks[:8]:
            for side in sides:
                outcomes.append(PublishOutcome(phase=phase, side=side,
                                              biz=spec.biz, ok=True,
                                              latency_ms=1.5))
    publisher = FakePublisher(outcomes)
    baseline = {'urgent_p99_ms': 820.0}

    report = evaluate_run(cfg, plan, publisher=publisher, store=store,
                         old_client=old_c, new_client=new_c, baseline=baseline)
    failed = [c for c in report['checks'] if not c['ok']]
    assert not failed, [(c['name'], c['detail']) for c in failed]
    assert report['acceptance_pass'] is True
    assert report['metrics']['urgent_bench']['p99_ms'] < 150
    assert report['metrics']['low_seed_max_ms'] < 2000
