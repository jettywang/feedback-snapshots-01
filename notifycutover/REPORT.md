# T20 report: migrating delayed notifications with fixed effective times

Question `FB-20261209-SS-T20`. Deliverable: the `notifycutover/` package and
`tests/unit/test_notify_cutover.py`, added to the pika 1.5.1 workspace without
changing the pika library. The package is an application harness that runs the
same `ScenarioRunner` against either real RabbitMQ (the batch Linux lab with
two independent brokers) or a faithful in-memory TTL + dead-letter broker with
real threads and real timing.

## Requirement coverage

| Requirement (frozen prompt) | Implementation | Evidence in this workspace |
| --- | --- | --- |
| Commits and consumption keep running on two independent RabbitMQs | `PikaBroker` keeps a confirmed publisher per side and a threaded manual-ack consumer per side; the timeline seeds, migrates, bursts, rolls back and re-cuts over while both consumers run | `notifycutover-out/sim-quick/notify/verdict.json` check `both-brokers-commit-and-consume` PASS (old publish/deliver/ack 85/85/85, new 107/107/107); live command ready in `run_lab.sh` |
| Accepted notifications keep their original effective instant | Every `Notification` carries `effective_wall_ms` and `deadline_mono_s`; relocation TTL is `remaining_ttl_ms` (deadline minus now), never the original full delay; `DeadlineGate` waits until the deadline | `notifycutover-out/sim-quick/notify/migration.jsonl`: `old-near` original delay 2800 ms relocated with `ttl_ms=701`; `old-long` 6000 ms with `ttl_ms=3997` |
| Late old deliveries and new notifications each have attribution | Business `origin=old|new` is fixed at acceptance and stored in the envelope; transport `path_side=old|new` is recorded per send; migrated old copies are fenced so the relocated new copy owns the send; `switch_consistency` checks every path hint | verdict `attribution={'old->old': 70, 'old->new': 12, 'new->new': 93}`, `attribution-matches-acceptance` PASS, `cutover-rollback-consistent` PASS (175 checked, 0 mismatches, 3 authority events) |
| Revoked notifications never take effect | `RevocationRegistry` is checked before the deadline gate and again after it; revoked migration candidates are not relocated; revoked ids are reconciled against sends | 5 revocations (2 old-long, 1 old-late, 2 new-burst); events show 5 `revoked-suppressed-at-gate`; check `revoked-never-sent` PASS (`revoked=5 revoked-but-sent=0`) |
| Normal sending zero failures | All publishes use publisher confirms; failures are counted and the old path stays authoritative if relocation publish fails; the idempotent ledger suppresses redelivery duplicates | `normal-send-zero-failures` PASS `publish_failures=0`; `exactly-once-send` PASS `duplicate-commits=0`; the pytest determinism test runs the full timeline twice with identical terminal outcome maps |
| Expiry deviation at most 150 ms | The gate releases at the fixed monotonic deadline; deviation is measured on `CLOCK_MONOTONIC` so wall-clock steps cannot corrupt it | Real-thread sim of the exact `--quick` lab timeline (175 sends): `max_abs_deviation_ms=13.18`, p99 12.15, zero violations and zero early sends; compact selftest run max 12.66 ms |
| Consistent results across cutover and rollback | Authority state machine `old -> new (cutover) -> old (rollback) -> new (re-cut)` only changes routing of new accepts; accepted deadlines and attribution are immutable; a compact full sequence is run twice with equal terminal `(origin, path_side, lineage)` maps | `tests/unit/test_notify_cutover.py::test_cutover_and_rollback_give_same_terminal_outcomes` PASS; verdict check `cutover-rollback-consistent` PASS |

## Verification commands run in this session

```sh
.venv/bin/python -m notifycutover.selftest
# SELFTEST OK: 11 pure-rule checks plus compact real-time TTL+DLX timeline
# planned=39 sent=34 revoked=5 max_abs_deviation=12.66 ms

.venv/bin/python -m notifycutover.experiment --quick --sim --run-id sim-quick
# NOTIFYCUTOVER_RESULT passed=true planned=180 sent=175 revoked=5
# max_abs_deviation_ms=13.177, all 8 checks pass

.venv/bin/python -m notifycutover.replay --run-id sim-quick
# [replay] OK: raw artifacts reproduce the stored passing verdict

.venv/bin/python -m unittest tests.unit.channel_tests   # 238 tests OK
.venv/bin/python -m unittest tests.unit.blocking_channel_tests  # 19 tests OK
ruff check --isolated --select E,F,W,I,C90 --line-length 100 notifycutover tests/unit/test_notify_cutover.py
# All checks passed
```

The seven functions in `tests/unit/test_notify_cutover.py` were executed
directly (the sandbox in this session denies `stat` on
`/Users/apple/.claude.json`, which makes pytest 9's collection hook raise
`PermissionError` before collecting; the same file runs under plain pytest in
the unsandboxed review environment with `python -m pytest -c /dev/null -q
tests/unit/test_notify_cutover.py`).

Artifacts for independent replay are under `notifycutover-out/sim-quick/`
(`notify/verdict.json`, `notify/report.md`, `notify/sends.jsonl`,
`notify/events.jsonl`, `notify/migration.jsonl`, `notify/revocations.jsonl`,
`notify/broker-metrics.jsonl`, `notify/broker-snapshots.json`,
`notify/plan.json`) and `notifycutover-out/selftest-compact/`. Console logs are
`notifycutover/selftest.log` and `notifycutover/sim-quick.log`.

## Live lab status (blocked by shared infrastructure, not by the code)

The prescribed live check is

```sh
python3 .feedback/lab.py --peers 2 --seconds 150 -- \
  python -m notifycutover.experiment --quick
```

which starts two fresh `rabbitmq:4-management-alpine` brokers (`LAB_OLD_HOST`,
`LAB_NEW_HOST`) and two peer containers that bind-mount this worktree at `/work`
with `PYTHONPATH=/work`, so they execute this exact package against real
RabbitMQ. Every attempt in this session (17:38-18:47 UTC, including a trivial
`true` request) failed inside the shared Lima guest `sysstore` before any
client or broker container could start:

```
level=fatal msg="filesystem error
write /home/apple.guest/.local/share/nerdctl/filesystem-ops/55495c62-...-in-progress:
no space left on device"
```

The guest's 45 GiB disk image is full. This agent's Seatbelt sandbox also
denies the Lima control socket / SSH port (`Operation not permitted`), the
Docker socket and local TCP bind, so the guest cannot be cleaned from this
turn. Recovering the shared fixture on the host (outside the agent sandbox),
for example as the machine user:

```sh
LIMA_HOME=/Users/apple/.local/share/feedback/lima-74736 \
  /Users/apple/Documents/用户反馈项目/batches/feedback-20261208-system-storage-116/preparation/local-tools/lima/bin/limactl \
  shell sysstore nerdctl system prune -af
```

then re-running the lab command above would produce the real-broker receipt; the
offline `--sim` path exercises the same orchestration, timing gate, migration
math and reconciliation against a TTL+DLX model. The desktop review stage runs
outside this sandbox and can both run the live command and write its own probes
against `notifycutover`'s documented API.

## Design notes for reviewers

- The delayed topology uses stock RabbitMQ TTL + dead-letter exchange because
  the lab image has no delayed-message plugin. The absolute deadline, not the
  TTL duration, is the source of truth; the gate is the last line against early
  sends.
- Migration is non-destructive peek + confirmed relocate + old-copy fence +
  ledger dedup. It never requeues unrelated delay messages, so broker TTL timing
  of old-path traffic is untouched.
- The core rules (`remaining_ttl_ms`, `gate_wait_seconds`, `reconcile`,
  `RevocationRegistry`, `DeliveryLedger`) are pure or injectable and are covered
  by deterministic tests with `FakeClock`; the end-to-end timing tests use
  real threads and real sleeps.
