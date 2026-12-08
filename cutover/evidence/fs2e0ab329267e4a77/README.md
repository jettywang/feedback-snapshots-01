# Live acceptance evidence — experiment `fs2e0ab329267e4a77`

Canonical run against the final formatted/lint-clean tree, executed via the
documented laboratory launcher:

```sh
python3 .feedback/lab.py --peers 3 --seconds 240 -- \
    python3 -m cutover.scenario --rate-per-peer 600
# or: bin/cutover_drill
```

The fixture provisioned two independent 3-master Redis 7.4 clusters
(`LAB_OLD_HOST=10.4.1.2`, `LAB_NEW_HOST=10.4.1.5`) on a private network;
three peer containers (`LAB_PEER=0/1/2`) mounted this worktree at `/work` and
ran the same workload concurrently. Result: **all 10 checks PASS, all three
peer exit codes 0, lab payload code 0**, `CUTOVER_DRILL_RESULT=PASS`.

- **Zero business failures:** 215,952 idempotent business requests
  (72,048 / 71,856 / 72,048 per peer), `business_failures=0`.
- **Counts ↔ request numbers:** every receipt request id reconciles exactly
  with the per-feedback request-id sets and counters on BOTH independent
  clusters after the final union merge (`counts_match_business_request_ids`,
  no missing/extra ids across 8 feedbacks plus 960 seeded ids).
- **Slot moving under load:** 34,889 ASK and 37 MOVED debug events across
  peers plus per-peer slot-refresh patch listeners (≈163 patches); the old
  cluster ran 28+ real `CLUSTER SETSLOT`/`MIGRATE` cycles.
- **Late old-address redirect:** the RESP proxy injected 32 synthetic
  `-MOVED 4184 10.4.1.2:6379` frames during the new-generation phase; the
  `redirect_guard` fence rejected **32/32** (`new_rejected=32, accepted=0`,
  spread across peers 8/…); the new cluster slot map never contained an old
  endpoint (`new_topology_not_polluted_by_old`).
- **Target connection short drop:** three scheduled proxy drop windows
  produced 13 client connection errors (all retried successfully).
- **Same-slot isolation:** unrelated decoy keys sharing slot 4184 kept
  independent per-cluster values — OLD sentinel
  `OLD-GENERATION:fs2e0ab329267e4a77` with hits 1007 vs NEW sentinel
  `NEW-GENERATION:fs2e0ab329267e4a77` with hits 2005.
- **No rollback regression:** 132 counter samples across baseline → old
  reshard → old→new merge → new fault phase → new→old merge → rollback
  reshard show zero decreases.
- **Throughput:** baseline 575.9 req/s vs fault-active cutover 564.4 req/s
  (per-peer-normalized aggregate of completed requests/wall seconds);
  ratio **0.980** ≥ 0.80.

Files: `report.md` / `report.json` (full check details and per-peer stats),
`peer-0.json`…`peer-2.json`, `faults.jsonl` (injection/reshard/merge
timeline), `topology.json`. Raw per-request id ledgers stay under
`.cutover-state/fs2e0ab329267e4a77/` (git-ignored runtime state).
