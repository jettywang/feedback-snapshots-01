# WebSocket Keepalive Hot-Switch — Verification Report

Question SS-261208-R16 · baseline `fb48ac5` (upstream `f2f6590`) · Uvicorn workspace

## Result

**`RESULT=PASS`** — all 9 automated criteria pass in the authoritative full-timing Linux fixture run (`KA_SCALE=1`, duration 31.049s, real TCP loopback, `ws="websockets"` legacy implementation, with `strace` timer/epoll sampling).

Artifacts: `verification/hot_keepalive_switch/evidence/lab-strace-20261208-172223/` (`report.json`, `correlation.md`, `server_events.jsonl`, `client_frames.jsonl`, `timer_samples.jsonl`, `strace-timers.log`). A second pass at `KA_SCALE=0.5` without tracer is in `evidence/run-scale05b/` (also 9/9 PASS).

## Implementation

- `uvicorn/protocols/websockets/keepalive.py` (new): `KEEPALIVE_UNSET` sentinel, delay validation, bounded `KeepaliveRecorder` event journal with listeners, and `KeepaliveConnectionStatus` / `KeepalivePolicyUpdate`.
- `uvicorn/config.py`: `Config.update_ws_keepalive(...)` updates defaults for connections accepted afterwards.
- `uvicorn/server.py`: `Server.update_websocket_keepalive(...)` applies the policy in place to every live WebSocket connection and updates `Config`; `Server.keepalive_snapshot()` reads scheduler state; `ServerState` owns the recorder.
- `uvicorn/protocols/websockets/websockets_impl.py` (the implementation cited in the task evidence): the single per-connection `keepalive_ping` task is now a dynamic loop. The interval wait re-arms on policy change; the in-flight PONG wait recomputes its deadline from the live `ping_timeout` anchored at the PING send time via a wake-up future — the task is never cancelled or recreated by an update. PING/PONG/timeout/policy/close events are recorded.
- `websockets_sansio_impl.py` and `wsproto_impl.py`: the same in-place re-arm for their `ping_timer`/`pong_timer` chain (cancel-and-replace only the current phase handle; no second chain), plus records/status.
- `tests/protocols/test_websocket_keepalive_reload.py`: regression tests for in-flight deadline extension, three consecutive updates keeping the same task/one resource, dead-connection 1011 reclamation, and Config propagation.
- `docs/concepts/websockets.md`: runtime reconfiguration usage.

## Criteria vs. observed data

| Check | Result / evidence |
|---|---|
| `healthy_zero_disconnect_before_switch_window_end` | PASS — 4 healthy clients stayed online until server shutdown at t=31.05s |
| `business_sequence_no_gap` | PASS — [{"name": "H0", "sent": 117, "acked": 117, "in_order_complete": true}, {"name": "H1", "sent": 115, "acked": 115, "in_order_complete": true}, {"name": "H2", "sent": 113, "acked": 113, "in_order_complete": true}, {"name": "H3", "sent": 111... |
| `healthy_connections_no_pong_timeout` | PASS — healthy pong_timeout events=0 |
| `inflight_pong_applies_new_limit` | PASS — in-flight PINGs rescued by the relaxed timeout: 2 |
| `dead_connections_reclaimed_within_timeout` | PASS — [{"name": "D0", "label": "127.0.0.1:42268", "server_timeout": true, "server_closed": true, "client_close_code": 1011, "ping_t": 1.453, "timeout_event_t": 7.454, "reap_delay": 6.002, "effective_timeout": 6.0, "timing_ok": true, "reclaimed... |
| `three_adjustments_single_scheduler_each` | PASS — [{"stage": "after-relax-1", "t": 2.0, "protocol_tasks": 6, "loop_ka_tasks": 6, "bad": []}, {"stage": "after-adjust-2", "t": 9.03, "protocol_tasks": 4, "loop_ka_tasks": 4, "bad": []}, {"stage": "after-restore-3", "t": 16.05, "protocol_tas... |
| `policy_propagated_in_process` | PASS — adjustments=3 phases_at_first={'interval_wait', 'pong_wait'} final={'ping_interval': 1.0, 'ping_timeout': 4.5} |
| `timer_samples_correlated` | PASS — samples=573 timer_observations=7078 ka_task_sample_points=2694 |
| `client_harness_tasks_clean` | PASS — [] |

## Switch #1: PING already in flight vs. not yet sent

Three consecutive adjustments at t=2.0s (1.0/2.0 -> interval 2.5/timeout 6.0), t=9.0s (-> 1.2/4.0) and t=16.0s (-> 1.0/4.5). At the first switch the six initial connections show phases `['interval_wait', 'pong_wait']`: PING already on the wire (`pong_wait`) and next PING not yet due (`interval_wait`).

Healthy clients delay PONG by 3.0s, longer than the initial 2.0s timeout. The two with an outstanding PING at the switch are rescued by applying the new timeout to the in-flight PING (deadline anchored at its send time):

| client | PING t | switch t | old deadline | new deadline | PONG t | outcome |
|---|---|---|---|---|---|---|
| H0 | 1.299 | 2.0 | 3.299 | 7.299 | 4.312 | rescued (PONG past old deadline, inside new) |
| H1 | 1.696 | 2.0 | 3.696 | 7.696 | 4.715 | rescued (PONG past old deadline, inside new) |

Connections still in `interval_wait` re-armed their countdown with the new interval; no connection was closed or recreated by the switch.

## Business sequence continuity

- H0: 117 numbered messages sent, 117 ACKs in exact order (`contiguous=True`); 7 PINGs received / 7 PONGs sent; no early close.
- H1: 115 numbered messages sent, 115 ACKs in exact order (`contiguous=True`); 7 PINGs received / 7 PONGs sent; no early close.
- H2: 113 numbered messages sent, 113 ACKs in exact order (`contiguous=True`); 7 PINGs received / 6 PONGs sent; no early close.
- H3: 111 numbered messages sent, 111 ACKs in exact order (`contiguous=True`); 7 PINGs received / 6 PONGs sent; no early close.

## Truly lost connections reclaimed in time

| client | cohort | server pong_timeout | client close | ping→timeout delay | timeout in effect |
|---|---|---|---|---|---|
| D0 | initial (present at switch 1) | True | code 1011 | 6.002s | 6.0s |
| D1 | initial (present at switch 1) | True | code 1011 | 6.001s | 6.0s |
| L0 | introduced after switch 3 | True | code 1011 | 4.502s | 4.5s |
| L1 | introduced after switch 3 | True | code 1011 | 4.501s | 4.5s |

D0/D1 were silent from the first PING; switch #1 extended their in-flight deadline and they were reclaimed with close 1011 at `ping_sent + new_timeout` (6.002s / ~6.0s). L0/L1, introduced after the third adjustment, were reclaimed under the final 4.5s timeout.

## One scheduler resource per live connection after three adjustments

The audit records the exact `keepalive_ping_task` object per protocol before/after every update; identity is never replaced and the task stays alive, each status reports `scheduler_resources == 1`, and loop keepalive-task count equals live protocol count:

- `after-relax-1` t=2.0s: protocol tasks=6, loop tasks=6, anomalies=[]
- `after-adjust-2` t=9.03s: protocol tasks=4, loop tasks=4, anomalies=[]
- `after-restore-3` t=16.05s: protocol tasks=4, loop tasks=4, anomalies=[]
- `final` t=31.05s: protocol tasks=4, loop tasks=4, anomalies=[]

Server event counts: `{"ping_sent": 32, "policy_updated": 14, "fleet_policy_updated": 3, "pong_received": 26, "pong_timeout": 4, "closed": 8}`; client frame counts: `{"connected": 8, "business_sent": 456, "client_ping_recv": 32, "client_pong_sent": 26, "client_close_recv": 8}`. Timer sampler: 573 samples / 7078 timer-handle observations / 2694 keepalive-task points at 0.05s.

## Timer sampling cross-check

- `timer_samples.jsonl`: 20 Hz snapshots of `loop._scheduled` timer deadlines/callbacks and `keepalive_ping` tasks, aligned by `loop.time()` with server events and client frame records (same process, same monotonic clock).
- `strace-timers.log`: 2966 `epoll_pwait` samples with timeout/duration (the 50 ms sampler tick and dynamic next keepalive deadlines), the kernel-side timer wait cross-check.
- `correlation.md`: joined timeline of adjustments, phases/deadlines, payload-matched PING/PONG pairs and close records.

## Reproduce

```sh
python3 .feedback/lab.py --seconds 180 -- /opt/feedback-venv/bin/python \
  /work/verification/hot_keepalive_switch/experiment.py
python3 .feedback/lab.py --seconds 240 -- bash /work/verification/hot_keepalive_switch/run_strace.sh
python3 .feedback/lab.py --seconds 240 -- bash /work/verification/hot_keepalive_switch/run_perf.sh
```

The experiment exits non-zero on any failed criterion and prints `RESULT=PASS/FAIL` with per-check lines. Deterministic local probes of the dynamic wait primitives (relaxed in-flight deadline accepting a PONG past the old timeout; tight timeout returning the kill decision; interval re-arm; value validation) also pass.

## Additional evidence runs

- `evidence/lab-perf-20261208-172750/`: the same `KA_SCALE=1` scenario run under `perf record -e cycles:u`
  (`run_perf.sh`); 9/9 checks PASS, `perf.data` (1K samples, 0 lost) and `perf-report.txt` captured.
- `evidence/run-scale05b/`: legacy `websockets` implementation at `KA_SCALE=0.5`, 9/9 PASS (fast repeat).
- `evidence/run-sansio05/`: the identical scenario against `--ws websockets-sansio` (the `auto` default when
  `websockets` is installed) at `KA_SCALE=0.5`; 9/9 PASS. The fleet API dispatches to the timer-chain
  `update_keepalive`; the audit reports zero long-lived keepalive tasks (correct for timer-handle scheduling)
  with no anomalies, and the sampler observed 2652 keepalive timer-callback points. The `wsproto` implementation
  received the same in-place re-arm change (byte-compile + ruff clean; `wsproto` is not installed in the fixture
  image, so it is exercised by the repository test suite in the full dependency environment).

All runs were executed through `.feedback/lab.py` in the prepared Linux fixture
(`feedback-sysstore:20261208`, Python 3.13, `websockets==17.4`, `strace` 6.13, `perf` 6.12) with the worktree
mounted at `/work`.
