# Notification delayed-delivery cutover verification

- run_id: `sim-quick`
- passed: **True**
- python: `3.12.11` pika: `1.5.1`
- hostname: `swappleMBP.lan`
- counts: {"planned": 180, "sent": 175, "revoked": 5, "missing": 0, "duplicate_commits": 0, "publish_failures": 0}
- timing: {"max_abs_deviation_ms": 12.426, "p99_abs_deviation_ms": 12.03, "slo_limit_ms": 150.0, "samples": 175}
- attribution: {"old->old": 70, "old->new": 12, "new->new": 93}
- migration: {"relocated": 12, "revoked_left_on_old": 2, "failed": 0, "left_unmarked": 10}
- broker snapshots: {"old": {"publish": 85, "deliver": 85, "ack": 85, "nack": 0, "dead_letter": 85, "ready": 0, "delay": 0, "unacked": 0, "consumers": 1}, "new": {"publish": 107, "deliver": 107, "ack": 107, "nack": 0, "dead_letter": 107, "ready": 0, "delay": 0, "unacked": 0, "consumers": 1}}

## Checks

| check | result | detail |
| --- | --- | --- |
| `all-accepted-terminated` | PASS | planned=180 sent=175 revoked=5 missing=0 extra=0 |
| `revoked-never-sent` | PASS | revoked=5 revoked-but-sent=0 |
| `exactly-once-send` | PASS | duplicate-commits=0 |
| `deadline-slo-150ms` | PASS | max_abs_deviation_ms=12.43 p99_abs_ms=12.03 limit=150.0 violations=0 early=0 |
| `attribution-matches-acceptance` | PASS | mismatches=0 attribution={'old->old': 70, 'old->new': 12, 'new->new': 93} |
| `normal-send-zero-failures` | PASS | publish_failures=0 |
| `both-brokers-commit-and-consume` | PASS | activity={'old': {'publish': 85, 'deliver': 85, 'ack': 85, 'nack': 0, 'dead_letter': 85, 'ready': 0, 'delay': 0, 'unacked': 0, 'consumers': 1}, 'new': {'publish': 107, 'deliver': 107, 'ack': 107, 'nack': 0, 'dead_letter': 107, 'ready': 0, 'delay': 0, 'unacked': 0, 'consumers': 1}} inactive={} |
| `cutover-rollback-consistent` | PASS | path-attribution checked=175 mismatches=0 authority_events=3 sequence_monotonic=True |

## Reproduce

```sh
python3 .feedback/lab.py --peers 2 --seconds 120 -- \
  python -m notifycutover.experiment --quick
```
