"""Evaluate a completed drill run against the T26 acceptance criteria."""
from __future__ import annotations

import glob
import json
from pathlib import Path
from typing import Any

from kombu.transport.redis import Channel as RedisChannel

from .config import LabConfig, PRIORITY_STEPS
from .metrics import percentile, p99_with_budget


def read_jsonl(pattern: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for path in sorted(glob.glob(pattern)):
        with Path(path).open(encoding='utf-8') as handle:
            for line in handle:
                line = line.strip()
                if line:
                    rows.append(json.loads(line))
    return rows


def band_keys(cfg: LabConfig, queue: str | None = None) -> list[str]:
    queue = queue or cfg.task_queue
    sep = RedisChannel.sep
    return [queue] + [f'{queue}{sep}{step}' for step in PRIORITY_STEPS if step]


def queue_depths(client, cfg: LabConfig, queue: str | None = None) -> dict[str, int]:
    return {key: int(client.llen(key)) for key in band_keys(cfg, queue)}


def unacked_depth(client) -> int:
    try:
        return int(client.hlen('unacked'))
    except Exception:  # noqa: BLE001
        return -1


def _check(name: str, ok: bool, detail: str, **metrics) -> dict[str, Any]:
    row = {'name': name, 'ok': bool(ok), 'detail': detail}
    if metrics:
        row['metrics'] = {k: (round(v, 3) if isinstance(v, float) else v)
                          for k, v in metrics.items()}
    return row


def evaluate_run(cfg: LabConfig, plan, *, publisher, store, old_client,
                 new_client, baseline: dict | None = None) -> dict[str, Any]:
    run_dir = cfg.run_dir
    starts = read_jsonl(str(run_dir / 'starts-*.jsonl'))
    ledger = read_jsonl(str(run_dir / 'ledger-*.jsonl'))
    outcomes = publisher.outcomes

    checks: list[dict[str, Any]] = []

    # 1. Publish zero failures across every phase and side.
    failed = [o.as_row() for o in publisher.failures]
    phase_counts: dict[str, dict[str, int]] = {}
    for o in outcomes:
        phase_counts.setdefault(o.phase, {})
        phase_counts[o.phase][o.side] = phase_counts[o.phase].get(o.side, 0) + 1
    checks.append(_check(
        'publish_zero_failures', not failed,
        f'{len(outcomes)} required side publishes, {len(failed)} failures; '
        f'phases={phase_counts}',
        publish_calls=len(outcomes), failures=len(failed)))

    # 2. Dual-write mirrored to both generations in dual/rollback phases.
    dual_rows = [o for o in outcomes if o.phase in ('dual', 'rollback') and o.ok]
    dual_biz_sides: dict[str, set[str]] = {}
    for o in dual_rows:
        dual_biz_sides.setdefault(o.biz, set()).add(o.side)
    mirrored = {b: sides for b, sides in dual_biz_sides.items()
                if {'old', 'new'} <= sides}
    checks.append(_check(
        'dual_write_mirrors_both_redis', len(mirrored) > 0 and len(mirrored)
        == len(dual_biz_sides),
        f'{len(dual_biz_sides)} business publishes in dual phases reached both '
        f'sides ({len(mirrored)} fully mirrored)'))

    # 3/4. Business number effect exactly once.  Tasks that exhaust retries
    #      reach the dead-letter terminal state and intentionally never effect.
    effects = store.effect_map()
    terminals = store.terminal_map()
    dead_biz_set = {biz for biz, rec in terminals.items()
                    if rec.get('state') == 'dead'} | store.dead_biz()
    expected_biz = set(plan.unique_bizs)
    effective_expected = expected_biz - dead_biz_set
    effect_biz = set(effects)
    seqs = sorted(int(e['seq']) for e in effects.values())
    seq_contiguous = seqs == list(range(1, len(seqs) + 1))
    checks.append(_check(
        'same_business_number_effects_once',
        effect_biz == effective_expected and len(effects) == len(effective_expected)
        and seq_contiguous and len(set(seqs)) == len(seqs),
        f'expected {len(expected_biz)} unique biz ({len(dead_biz_set)} dead-'
        f'letter, {len(effective_expected)} effective); effect ledger has '
        f'{len(effects)}, seq contiguous={seq_contiguous} '
        f'(max seq={store.effect_seq_total()})'))

    # 5. Every business number has a queryable terminal state on authority and
    #    on the mirrored generation.
    missing_terminal = sorted(expected_biz - set(terminals))
    mirror_missing = []
    for biz in expected_biz:
        if store.mirror is not None and store.mirror.hget(store.k_terminal, biz) is None:
            mirror_missing.append(biz)
    checks.append(_check(
        'terminal_state_queryable', not missing_terminal,
        f'{len(terminals)}/{len(expected_biz)} biz have terminal records on '
        f'authority; mirror missing={len(mirror_missing)}',
        terminal_count=len(terminals), mirror_missing=len(mirror_missing)))

    # 6. Re-delivery cases produced a requeued transition and still succeeded.
    fail_biz = {t.biz for t in plan.by_kind('fail-once')}
    requeued_ledger = {r['biz'] for r in ledger if r.get('outcome') == 'requeued'}
    retry_history_ok = all(
        any(h.get('state') == 'requeued' for h in
            (terminals.get(b) or {}).get('history', []))
        and (terminals.get(b) or {}).get('state') == 'succeeded'
        for b in fail_biz)
    checks.append(_check(
        'redelivered_tasks_recover_with_terminal',
        fail_biz <= requeued_ledger and retry_history_ok,
        f'{len(fail_biz)} fail-first tasks; requeue ledger biz='
        f'{len(fail_biz & requeued_ledger)}; all recovered=succeeded '
        f'with requeued history'))

    # 7. Poison tasks reach the queryable dead-letter terminal state.
    poison_biz = {t.biz for t in plan.by_kind('poison')}
    dead = store.dead_biz()
    poison_dead = all((terminals.get(b) or {}).get('state') == 'dead'
                      and b in dead for b in poison_biz)
    checks.append(_check(
        'dead_letter_terminal_for_unrecoverable', poison_dead,
        f'{len(poison_biz)} poison tasks; dead set size={len(dead)}; '
        f'states={[ (terminals.get(b) or {}).get("state") for b in sorted(poison_biz)]}'))

    # 8. New healthy urgent queue P99 < budget (dedicated bench stream).
    bench_waits = [s['wait_ms'] for s in starts
                   if '-ubench-' in s['biz'] and not s.get('redelivered')]
    bench = p99_with_budget(bench_waits, cfg.urgent_p99_budget_ms)
    checks.append(_check(
        'healthy_urgent_p99_under_150ms', bench['within_budget'],
        f'urgent-bench n={bench["count"]} P99={bench["p99_ms"]} ms '
        f'max={bench["max_ms"]} ms budget={cfg.urgent_p99_budget_ms:.0f} ms',
        **bench))

    mixed_urgent = [s['wait_ms'] for s in starts
                    if '-urgent-' in s['biz'] and not s.get('redelivered')]
    mixed_summary = {
        'count': len(mixed_urgent),
        'p99_ms': round(percentile(mixed_urgent, 99), 3),
        'max_ms': round(max(mixed_urgent), 3) if mixed_urgent else 0.0,
    }

    # 9. Already-queued low-priority tasks get service within 2 s.
    low_seed = [s for s in starts if '-lowseed-' in s['biz']]
    low_seed_waits = [s['wait_ms'] for s in low_seed]
    low_all = [s['wait_ms'] for s in starts
               if ('-lowseed-' in s['biz'] or '-low-' in s['biz'])
               and not s.get('redelivered')]
    seed_max = max(low_seed_waits) if low_seed_waits else 0.0
    low_max = max(low_all) if low_all else 0.0
    checks.append(_check(
        'queued_low_priority_served_within_2s',
        bool(low_seed_waits) and seed_max < cfg.low_budget_ms
        and low_max < cfg.low_budget_ms,
        f'low-seed n={len(low_seed_waits)} max wait={seed_max:.1f} ms '
        f'(P99={percentile(low_seed_waits, 99):.1f}); all low n={len(low_all)} '
        f'max={low_max:.1f} ms budget={cfg.low_budget_ms:.0f} ms',
        low_seed_max_ms=round(seed_max, 3),
        low_seed_p99_ms=round(percentile(low_seed_waits, 99), 3),
        low_all_max_ms=round(low_max, 3)))

    # 10/11. Real Redis queue and unacked state drained on both generations.
    old_depths = queue_depths(old_client, cfg)
    new_depths = queue_depths(new_client, cfg)
    old_queue_total = sum(old_depths.values())
    new_queue_total = sum(new_depths.values())
    old_unacked = unacked_depth(old_client)
    new_unacked = unacked_depth(new_client)
    checks.append(_check(
        'both_redis_queues_drained',
        old_queue_total == 0 and new_queue_total == 0,
        f'old band depths={old_depths}; new band depths={new_depths}'))
    checks.append(_check(
        'no_unacked_messages_left',
        old_unacked == 0 and new_unacked == 0,
        f'unacked hash HLEN old={old_unacked} new={new_unacked}'))

    # 12. Independent consumer starts on both sides / roles.
    roles = {s['role'] for s in starts}
    sides_seen = {s['side'] for s in starts}
    checks.append(_check(
        'independent_consumer_start_records',
        {'old-a', 'old-b', 'new-a', 'new-b'} <= roles
        and {'old', 'new'} <= sides_seen,
        f'roles={sorted(roles)} sides={sorted(sides_seen)} '
        f'start_records={len(starts)}'))

    # 13. Per-replica ledger accounting: one executed row per effected biz and
    #     effect sequence matches the Redis effect ledger.
    executed = [r for r in ledger if r.get('outcome') == 'executed']
    executed_biz = {r['biz'] for r in executed}
    seq_pairs = {(r['biz'], r.get('effect_seq')) for r in executed}
    ledger_matches = all(
        effects.get(r['biz'], {}).get('seq') == r.get('effect_seq')
        for r in executed if r.get('effect_seq') is not None)
    checks.append(_check(
        'ledger_effect_rows_unique',
        len(seq_pairs) == len(executed) and executed_biz <= effect_biz
        and effect_biz <= executed_biz | {b for b in dead_biz_set}
        and ledger_matches,
        f'executed ledger rows={len(executed)} across '
        f'{len(executed_biz)} biz; effect ledger={len(effect_biz)}; '
        f'seq matches={ledger_matches}'))

    # 14. Red evidence: the naive upstream ordering delays urgent behind the
    #     low backlog, proving the fair schedule addresses the reported bug.
    if baseline:
        checks.append(_check(
            'legacy_baseline_shows_priority_inversion',
            baseline.get('urgent_p99_ms', 0) > cfg.urgent_p99_budget_ms
            and baseline.get('urgent_p99_ms', 0) > bench['p99_ms'],
            f"legacy stock-order urgent P99={baseline.get('urgent_p99_ms')} "
            f"ms vs fair bench P99={bench['p99_ms']} ms; "
            f"low backlog={baseline.get('low_backlog')}"))

    acceptance_pass = all(c['ok'] for c in checks)
    report = {
        'question_id': 'FB-20261209-SS-T26',
        'run_id': cfg.run_id,
        'acceptance_pass': acceptance_pass,
        'checks': checks,
        'metrics': {
            'urgent_bench': bench,
            'mixed_urgent': mixed_summary,
            'low_seed_p99_ms': round(percentile(low_seed_waits, 99), 3),
            'low_seed_max_ms': round(seed_max, 3),
            'low_all_max_ms': round(low_max, 3),
            'publish': publisher.latency_summary(),
            'phase_counts': phase_counts,
        },
        'counts': {
            'unique_biz': len(expected_biz),
            'effect_rows': len(effects),
            'start_records': len(starts),
            'ledger_rows': len(ledger),
            'dead': len(dead),
            'publish_outcomes': len(outcomes),
            'publish_failures': len(failed),
        },
        'endpoints': {
            'old': f'{cfg.old.host}:{cfg.old.port}/{cfg.old.db}',
            'new': f'{cfg.new.host}:{cfg.new.port}/{cfg.new.db}',
        },
        'baseline': baseline,
    }
    return report
