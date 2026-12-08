# Double rotation handoff verification

Black-box harness for the Gunicorn access-log double-rotation bug
(SS-261208-R02). It runs a real Gunicorn master + workers from the worktree
and verifies the acceptance contract from the prompt:

* between two `rename(2)` rotations (each followed by `SIGUSR1` to the
  master), uniquely numbered `/r/<id>` requests keep flowing, interleaved
  with long-lived `/s/<id>` streaming responses opened across the boundary;
* every HTTP-200 id is recovered from the three log generations
  (`access.log`, `access.log.1`, `access.log.2`) exactly once;
* `strace` write records carrying the ids reconcile with the log file that
  contains each line (pid/fd/path/timestamp), and strace covers every id;
* after convergence no Gunicorn process holds an fd to an archived inode;
* every streaming response delivers its full ordered chunk sequence;
* a no-strace perf phase measures rotation-window request stalls and
  completion gaps against the 200 ms bound.

## Files

* `app.py` — WSGI app: `/r/<id>` trivial 200 (Content-Length) and
  `/s/<id>?n=N&d=D` chunked streaming with `<id>:<seq>` markers.
* `scenario.py` — canonical two-rotation scenario + reconciliation
  (logs, strace, `/proc/<pid>/fd` inode audit, stream continuity, latency).
  Stdlib only; runs inside the Linux lab where `strace` and `/proc` exist.
* `race_probe.py` — aggressive many-rotation stress probe used to reproduce
  the baseline reentrant-I/O failure at high request rates.
* `evidence/` — compact summaries of the runs recorded while fixing the bug.

## Run in the Linux lab

From the repository root on the host (the lab mounts this worktree at
`/work` and provides `strace`):

```sh
# canonical correctness run (strace + three-log + fd reconciliation)
python3 .feedback/lab.py --seconds 230 -- \
  python3 .feedback/rotation/scenario.py --phase correctness \
  --tag fixed-sync --workers 16 --worker-class sync \
  --concurrency 48 --total 16 --window 3 --r1-at 4 \
  --initial-streams 6 --boundary-streams 2 \
  --stream-chunks 50 --stream-delay 0.12

# timing run without strace (200 ms stall check)
python3 .feedback/lab.py --seconds 230 -- \
  python3 .feedback/rotation/scenario.py --phase perf \
  --tag fixed-sync-perf --workers 16 --worker-class sync \
  --concurrency 48 --total 14 --window 3 --r1-at 4 \
  --initial-streams 6 --boundary-streams 2 \
  --stream-chunks 50 --stream-delay 0.12

# threaded worker configuration
python3 .feedback/lab.py --seconds 230 -- \
  python3 .feedback/rotation/scenario.py --phase correctness \
  --tag fixed-gthread --workers 4 --worker-class gthread --threads 16 \
  --concurrency 32 --total 14 --window 3 --r1-at 4 \
  --initial-streams 10 --boundary-streams 3 \
  --stream-chunks 50 --stream-delay 0.12
```

Each invocation creates a fresh Linux environment; one invocation runs the
whole server/traffic/rotation/audit lifecycle. Artifacts (logs, `strace.log`,
`report.json`, `gunicorn.out`) are written under `/tmp/rotlab/<tag>-<ts>/`
inside the container and best-effort copied to
`.lab/rotation-artifacts/<tag>-<ts>/` in the shared worktree. The compact
verdict is printed between `=== ROT_SUMMARY <phase> ===` markers and the
process exits non-zero if any invariant fails.

## Root cause (baseline, upstream 5ced50e / seed ba832407)

`Logger.reopen_files()` ran `handler.close()` (flush + close the active
`BufferedWriter`) and then `handler.stream = handler._open()` **inside the
worker's Python `SIGUSR1` handler**. For the sync worker the signal handler
runs on the same main thread that is executing the request and its
`log.access(...)` → `StreamHandler.emit` → flush chain. When the signal is
dispatched inside that chain, the reopen re-enters the same buffered I/O
object:

```
RuntimeError: reentrant call inside <_io.BufferedWriter name='.../access.log'>
  File "gunicorn/glogging.py", line 417, in reopen_files
    handler.close()
  ...
  File "logging/__init__.py", line 1155, in emit
    self.flush()
```

The exception aborts `reopen_files()` before the stream swap, so that worker
keeps writing to the renamed inode until the next signal; interleavings
where the old stream is closed while an emit cached it drop the access
record (`--- Logging error ---` on stderr). Two rapid rotations plus
coalesced/delayed signals make workers skip generations and leave archived
handles open for a long time — exactly the reported missing 200 ids and
late writes to renamed files.

## Fix

`gunicorn/glogging.py::Logger` now performs a generation handoff that is
safe from any call context (signal handler or main loop):

1. open the new generation first (`handler._open()`), so an open failure
   leaves the current handler working and never raises into a request;
2. atomically swap `handler.stream` under the handler lock; records in
   flight either keep the cached old stream or resolve the new one, and the
   old stream is never flushed/closed on the interrupted call stack;
3. a short-lived daemon closer waits for the handler lock (held across every
   `emit`, including the reentrant same-thread case) and then flushes and
   closes the superseded stream, releasing the archived inode fd;
4. reopen errors are reported to stderr instead of propagating.

The master/worker process identities and listeners are untouched: rotation
still uses `mv` + `SIGUSR1` with no restart and no HUP/USR2.

## Verified evidence (this work)

| run | config | 200 ids reconciled once | streams | logging errors | stale archive fds | strace coverage | rotation-window max latency / max completion gap |
|---|---|---|---|---|---|---|---|
| baseline probe2 (20 rotations, ~209k req) | sync ×8 | 209,288/209,288 | 19/19 | 6 reentrant blocks | 0 after settle | — | — |
| fixed probe (20 rotations, ~218k req) | sync ×8 | 217,928/217,928 | 19/19 | 0 | 0 | — | — |
| fixed canonical (strace) | sync ×16 | 16,483/16,483 (4554/3009/8920 per `.1`/`.2`/current) | 10/10 | 0 | 0 (17 procs on current inode) | 16,483 writes | 67.9 ms under strace / 12.9 ms |
| fixed perf (no strace, ~199k req) | sync ×16 | 198,784/198,784 (41,324/38,076/119,384) | 10/10 | 0 | 0 | — | **13.9 ms / 59.3 ms** (limit 200 ms) |
| fixed canonical (strace) | gthread ×4/16 threads | 7,071/7,071 (2194/1521/3356) | 16/16 | 0 | 0 (5 procs) | 7,071 writes | 88.4 ms under strace / 16.8 ms |

The deterministic regression test
`tests/test_log_rotation.py::test_reopen_reentrant_during_emit_has_no_logging_error`
fails on the seeded baseline with the same `Logging error` / reentrant
traceback and passes with the fix; `tests/test_log_rotation_integration.py`
runs the same two-rotation contract as a pytest subprocess test on Linux.
