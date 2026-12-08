# WebSocket keepalive hot-switch verification

This directory contains the live experiment that validates the in-process
runtime reconfiguration of Uvicorn's WebSocket keepalive policy
(`Server.update_websocket_keepalive`).

## What it proves

A single Uvicorn process (`ws="websockets"`, the legacy `websockets`
implementation named in the task evidence) hosts:

- **4 healthy clients** that answer every server `PING`, but delay their
  `PONG` by 3 s — longer than the initial tight `ping_timeout` (2 s). They
  also exchange numbered business messages (`SEQ n` → `ACK:n`) whose ACKs must
  arrive in order with no gaps.
- **2 early dead clients** that never answer `PING`; they are present at the
  first switch and must be reclaimed with close code `1011` under the policy
  in effect.
- **2 late dead clients** introduced only after the third adjustment, proving
  the final policy still reclaims silent connections within its timeout.

At timeline points `t=2s / 9s / 16s` the driver applies three consecutive
policy changes via `Server.update_websocket_keepalive(...)`. At switch #1 the
connections are split between `pong_wait` (PING already on the wire) and
`interval_wait` (next PING not yet due).

Automated checks in `experiment.py`:

1. Healthy clients have zero early disconnects across all three switches.
2. Every business sequence number is ACKed exactly once, in order.
3. No healthy connection receives a keepalive `pong_timeout`; the in-flight
   PINGs at switch #1 are answered after the *old* deadline but before the
   *new* deadline (the new timeout is applied to the already-sent PING, anchored
   at its send time).
4. Every dead client is closed with code 1011 and the observed
   `ping_sent → pong_timeout` delay matches the timeout recorded in the event.
5. After each of the three adjustments, every live connection still has exactly
   one live `keepalive_ping` task — the **same task object** across all
   adjustments — and `keepalive_status().scheduler_resources == 1`; the number
   of keepalive tasks in the event loop equals the number of live protocols.
6. The new policy is stored on `Config` and reflected in every snapshot.
7. A 20 Hz sampler of the asyncio timer heap + keepalive tasks is correlated
   with the server PING/PONG/policy/close journal and the client frame records.
8. The verification client tasks themselves finish without errors.

Artifacts written to the evidence directory: `report.json` (all checks),
`correlation.md` (human-readable tables), `server_events.jsonl`,
`client_frames.jsonl`, `timer_samples.jsonl`.

## Run in the Linux fixture (recommended)

The workspace `.feedback/lab.py` dispatches a command into the isolated Linux
container (`feedback-sysstore:20261208`) with the worktree mounted at `/work`,
`PYTHONPATH=/work`, Python 3.13 and `websockets==17.4`, plus `strace` and
`perf`. Use one invocation per full scenario so server and clients share the
process:

```sh
# Functional run at full timing (~35 s scenario)
python3 .feedback/lab.py --seconds 180 -- \
  /opt/feedback-venv/bin/python \
  /work/verification/hot_keepalive_switch/experiment.py

# Fast iteration with all timings scaled by 0.5
python3 .feedback/lab.py --seconds 120 -- \
  /usr/bin/env KA_SCALE=0.5 KA_EVIDENCE_DIR=/work/verification/hot_keepalive_switch/evidence/dev \
  /opt/feedback-venv/bin/python \
  /work/verification/hot_keepalive_switch/experiment.py

# Kernel timer-syscall sampling (strace) alongside the scenario
python3 .feedback/lab.py --seconds 240 -- bash /work/verification/hot_keepalive_switch/run_strace.sh

# perf sampling alongside the scenario
python3 .feedback/lab.py --seconds 240 -- bash /work/verification/hot_keepalive_switch/run_perf.sh
```

# Cross-implementation run

The driver defaults to `--ws websockets` (the legacy implementation cited in the
task evidence and pinned by `.feedback/smoke.py`). Pass `--ws websockets-sansio`
(or `wsproto`/`auto`) to run the same scenario against another implementation;
the resource audit is protocol-agnostic (long-lived `keepalive_ping` task for
legacy; single `ping_timer`/`pong_timer` chain for the SansIO/wsproto paths):

```sh
python3 .feedback/lab.py --seconds 150 -- \
  /usr/bin/env KA_SCALE=0.5 KA_EVIDENCE_DIR=/work/verification/hot_keepalive_switch/evidence/run-sansio05 \
  /opt/feedback-venv/bin/python \
  /work/verification/hot_keepalive_switch/experiment.py --ws websockets-sansio
```

The script exits non-zero if any criterion fails; the final stdout lines are
`RESULT=PASS` plus one `[PASS]/[FAIL]` line per check. Evidence lands under
`verification/hot_keepalive_switch/evidence/` in the worktree.

`KA_SCALE` scales every timing constant (policy delays, PONG delay, timeline
markers, sampling interval) together; the authoritative evidence uses
`KA_SCALE=1`.
