# T16 cutover drill report — fs2e0ab329267e4a77

**Verdict: PASS**  tag `feedback` slot `4184` peers `3`

## Criteria
- [x] **all_peer_containers_reported** — reported_peers=[0, 1, 2] expected=3
- [x] **zero_business_failures** — business_failures=0 requests=215952
- [x] **slot_moving_ask_moved_observed** — {"ask_seen": 34889, "moved_seen": 37, "connection_errors": 13, "timeout_errors": 0}
- [x] **stale_old_redirect_fenced** — proxy_injected=32 fence_rejected_total=32 (peer0_rejects=8, accepted=0)
- [x] **new_topology_not_polluted_by_old** — polluted=[]
- [x] **target_connection_drops_observed** — {"ask_seen": 34889, "moved_seen": 37, "connection_errors": 13, "timeout_errors": 0}
- [x] **decoy_same_slot_isolation** — old=(OLD-GENERATION:fs2e0ab329267e4a77,1007) new=(NEW-GENERATION:fs2e0ab329267e4a77,2005)
- [x] **counts_match_business_request_ids** — 
- [x] **no_counter_regression_after_rollback** — regressions=[] samples=132
- [x] **pipeline_throughput_at_least_80pct** — baseline_rps=575.9 cutover_rps=564.4 ratio=0.980

## Throughput
- baseline: 575.9 req/s (31104.0 requests / 54.01s)
- cutover window: 564.38 req/s (184848.0 requests / 327.526s)
- ratio: 0.980 (threshold 0.8)

## Redirect evidence
- ASK seen: 34889, MOVED seen: 37, connection errors: 13, timeouts: 0
- new-generation fence rejected 8 foreign redirects (accepted 0)

## Per-peer fragments
- peer 0: requests=72048 batches=1501 retried_batches=0 failures=0 ask=11707 moved=11
- peer 1: requests=71856 batches=1497 retried_batches=0 failures=0 ask=11570 moved=12
- peer 2: requests=72048 batches=1501 retried_batches=0 failures=0 ask=11612 moved=14
