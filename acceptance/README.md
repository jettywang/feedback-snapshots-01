# T024 acceptance: identity-stable enqueue across a broker cutover

Scenario for `feedback-20261210-system-storage-400-T024`
（批量投递部分返回不明后错误重发）.

The report layer enqueues report pieces that carry an external business
number. A few pieces are submitted before the queue number (`jid`) receipt is
settled. During the old→new broker cutover one PUSH acknowledgement is late.
A naive re-report mints a fresh `jid`, so the UI shows two queue numbers for
one business submission; a genuinely independent, identically-content report
can also lose its receipt when replies are correlated to the wrong send.

The fix adds `Faktory::DeliveryLedger` / `Faktory::IdempotentDelivery`
(`lib/faktory/delivery.rb`): a thread-safe, LRU-bounded (default 256 pending
identities) business-key → queue-number ledger with explicit pending /
confirmed / failed states and broker generation tagging. The `idempotency_key`
Job option routes `perform_async` through the same ledger.

## What the driver verifies

- Three lab peers act as three production containers; each runs continuous
  health commits against BOTH independent Faktory brokers through the
  switch and rollback window. Aggregated health failures must be zero.
- A one-shot fault proxy delays the first OLD-broker PUSH acknowledgement by
  1.5 s. While it is late, the same business key is re-reported: it returns
  the original `jid` immediately and the NEW broker proxy sees zero PUSHes.
- After the late answer lands the original receipt is confirmed and tagged
  generation 0 / old endpoint; the OLD broker queue contains exactly one job
  for the key with that `jid`; the NEW broker contains none.
- Two distinct keys with identical content (a legitimately regenerated
  report) each get a distinct `jid`, a confirmed receipt, and one broker job.
- Rollback to the OLD broker (generation 2) delivers a further key with a
  matching receipt and broker job.
- P95 overhead of the idempotent path over raw `Client#push` on a 128-call
  small batch must be below 40 ms.
- The pending-confirmation ledger default capacity is 256 and concurrent
  admitters never observe a pending high-water mark above 256.

Evidence written by peer 0 into this directory:

- `acceptance-result.json` — machine-readable check list and metrics (latest run: **23/23 passed**).
- `acceptance-result-run1.json` — first certified run (22/22) before the
  explicit pending-state assertion and health pacing were tightened.
- `run-records.jsonl` — append-only scenario / health / injection records.
- `evidence-lab-run-1.log`, `evidence-lab-run-2.log` — full `lab.py` output
  for the two certified three-peer runs (Ruby 3.3.14 in the Linux image,
  `contribsys/faktory:1.10.0` old/new brokers at `10.4.3.2` / `10.4.3.3`).
- `runtime/health-peer-{0,1,2}.json` — per-container health statistics.

Latest certified results (run 2): `ACCEPTANCE_SUMMARY {"total":23,"passed":23,"failed":0}`;
the pending-window re-report returned the identical `jid` with receipt state
`pending` and zero PUSHes to the new broker; the late old-broker answer then
settled the original receipt; P95 overhead delta was `-0.386 ms` (limit
40 ms); the ledger high-water pending was exactly 256; the three peers
committed 5,322 paced health jobs to both brokers with zero failures.

## Run in the isolated Linux lab (two brokers + 3 peers)

From the repository workspace on the host:

```bash
python3 .lab/lab.py --peers 3 --seconds 240 -- \
  bash acceptance/run_lab_entry.sh
```

The request spins up two independent `contribsys/faktory:1.10.0` brokers
(`LAB_OLD_HOST/PORT`, `LAB_NEW_HOST/PORT`) and three peer containers with the
workspace mounted at `/work`. Peer 0 runs the minitest file
`test/delivery_test.rb` plus the acceptance driver; peers 1 and 2 run the
health load. The driver prints `ACCEPTANCE_SUMMARY {...}` and exits non-zero
if any check fails.

## Fast local logic run (no network ports)

The macOS sandbox forbids binding local ports, so the socket/proxy path is
exercised in the Linux lab. The pure ledger/coordinator behaviour is covered
by `test/delivery_test.rb`:

```bash
GEM_HOME=.venv/gems ruby -Ilib -Itest test/delivery_test.rb
```
