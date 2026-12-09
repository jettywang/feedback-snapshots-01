# R14 — Growing-file range downloads: pinned length across sendfile and block reads

Exercise `FB-20261209-SS-R14` (benoitc/gunicorn @ `5ced50eed` / 27.0.1).

## Symptom

A WSGI service serves byte ranges of an append-only file that keeps growing.
The same `Range` interval and the same response headers are declared on every
reply, but the body length clients receive can differ between the kernel
`sendfile` delegation path (`wsgi.file_wrapper` → `Response.sendfile`) and the
application block-read path (iterator / `Response.write`).

## Root cause

`gunicorn/http/wsgi.py` ran the two body paths with separate length and
accounting rules:

- `Response.sendfile()` used `nbytes = self.response_length` for a
  `Content-Length` response (ignoring bytes already emitted through the WSGI
  `write()` callable) or an `fstat()` snapshot when no length was set. It
  called `socket.sendfile(..., count=nbytes)` but ignored the number of bytes
  actually sent and never updated `self.sent`. A short kernel transfer (file
  ended before the pinned count) therefore returned success, the access log
  recorded body bytes `0` for every sendfile response (`%(b)s` reads
  `resp.sent`), and a keep-alive connection could be reused with a truncated
  framing.
- `Response.write()` already clamped each chunk to
  `response_length - sent`, but `Response.close()` never checked whether a
  fixed-length body finished short, so a truncated iterator was still
  eligible for keep-alive reuse.
- The two paths therefore did not share one transfer budget and did not share
  a terminal state for an incomplete body. Changing only the header
  `Content-Length` cannot bound the actual kernel transfer; full buffering
  would remove the sendfile benefit and add latency/memory to the always-on
  service.

Deterministic probe (`hotfix/probe_holes.py`, real loopback TCP + real file,
Linux):

| case | baseline | after fix |
|---|---|---|
| H1 `sendfile`, CL 1 MiB but file 4 KiB | 4096 body, no error, `sent=0`, no incomplete marker | 4096 body, `sent=4096`, `_body_incomplete=True`, `must_close=True`, warning |
| H3 `write(10)` then file wrapper, CL 100 | **110 wire bytes (over-send)**, `sent=10` | exactly 100 wire bytes (`sendfile count=90`), `sent=100` |
| H5 unbounded generator + CL 64 KiB | exact (existing clamp) | exact |
| H4 chunked no-CL while file grows | snapshot chunk | snapshot chunk, `sent` accounted |

## Fix (`gunicorn/http/wsgi.py`)

One per-response budget shared by both transfer paths:

- `Response._remaining_length()` returns
  `Content-Length - sent` (or `None` for self-framed responses).
- `write()` clamps to that remaining budget (same guarantee, explicit).
- `sendfile()` sends exactly the remaining budget for a declared length; for
  no-`Content-Length` responses it keeps the `fstat` snapshot pin (the count
  passed to `sendfile` is fixed even if the file grows during the transfer).
  It accounts the kernel's returned byte count into `self.sent` (falling back
  to the requested count for test doubles), and when fewer bytes are delivered
  than requested it marks the response incomplete, forces the connection
  closed and logs a warning — the distinct truncated terminal state.
- `close()` applies the same completeness check to the iterator/`write` path:
  a fixed-length body that ends short forces `Connection: close` instead of
  keep-alive reuse.
- No whole-file buffering and no new per-chunk syscall: the fast path remains a
  single `sendfile(2)` with the pinned count. SSL/HTTP-2 still never use
  sendfile (unchanged guards); HTTP/2 overrides `close()` and is unaffected.

## Tests

New regression tests in `tests/test_http.py` (all fail on the pristine
`5ced50e` `wsgi.py`, all pass with the fix):

- `test_sendfile_delivers_declared_length_and_accounts_sent`
- `test_sendfile_uses_remaining_budget_after_write`
- `test_sendfile_short_transfer_marks_incomplete_and_closes`
- `test_close_marks_truncated_content_length`
- `test_sendfile_chunked_pins_snapshot_and_accounts_sent`

Results (host `.venv`, Python 3.12): `tests/test_http.py` 85 passed / 5
skipped; the five new tests were verified red on baseline and green on the
fix. Linux lab (`/opt/feedback-venv`, Python 3.13, image
`feedback-sysstore:20261210`): the HTTP/WSGI subset
(`test_http`, `test_http2_response`, `test_http2_request`, `test_early_hints`,
`test_chunk_extension`, `test_bare_lf`, `test_uwsgi`) **267 passed / 38
skipped**; `test_gthread`, `test_gthread_keepalive_shutdown`, `test_arbiter`,
`tests/workers` **163 passed**. `pycodestyle gunicorn` clean; pylint 10/10 on
the module.

## Live scenario (Linux lab, one disposable container per run)

Kit in `hotfix/`: `pattern.py` (offset-deterministic content), `grower.py`
(append-only grower with pause/stop/ready controls), `scenario_app.py` (range
app with `kernel` / `blocks` / `wrapper` modes and a JSON event journal),
`run_scenario.py` (orchestrator + clients), `probe_holes.py`,
`reload_demo.py`, `strace_capture.sh`.

Reproduce from the repository root through the lab bridge:

```sh
# correctness, concurrency, pause/resume, early disconnect, PID liveness
python3 .feedback/lab.py --seconds 240 -- \
  bash -lc 'cd /work && /opt/feedback-venv/bin/python hotfix/run_scenario.py \
            --mode full --matrix-seconds 45'

# baseline (pristine copy at hotfix/baseline) vs fixed P99, same container
python3 .feedback/lab.py --seconds 240 -- \
  bash -lc 'cd /work && /opt/feedback-venv/bin/python hotfix/run_scenario.py \
            --mode bench --bench-requests 300'

# PID-preserving graceful reload with an in-flight 16 MiB sendfile download
python3 .feedback/lab.py --seconds 200 -- \
  bash -lc 'cd /work && /opt/feedback-venv/bin/python hotfix/reload_demo.py \
            --src /work --mib 16'

# strace evidence of the kernel path
python3 .feedback/lab.py --seconds 150 -- \
  bash -lc 'bash /work/hotfix/strace_capture.sh'
```

Observed with the fix:

- Full scenario final run: **879 checks, 0 failures** — hundreds of range
  requests across `kernel` (sendfile enabled), `blocks` (app reads) and
  `wrapper` (`--no-sendfile` iteration) while the file grows; 192/192
  concurrent downloads exact length and content; 8 MiB slow-reader
  pause→resume exact in all three paths; 12 early disconnects all torn down
  with both master PIDs alive and healthy afterward; master PIDs retained for
  the whole run.
- `reload_demo.py`: **17/17 ok**. SIGHUP to the master (PID 12) while a 16 MiB
  kernel download was past 2 MiB and still streaming; the pidfile kept the same
  master PID, a new worker booted, and the old worker drained the in-flight
  transfer to a byte-exact `16777216`-byte 206 (access log
  `206 16777216` on the old worker). A post-reload 256 KiB download is logged
  `206 262144` (the fix's `sent` accounting; baseline logs `0` for sendfile).
- `strace-sendfile.log`: exactly the three kernel-path calls
  `sendfile(12, 13, [0]=>[N], N) = N` for N = 1048576 / 4194304 / 2097152,
  each count equal to the declared range length and full return; the
  `blocks` request produced no `sendfile` call.
- P99 overhead of a regular 256 KiB loopback download (300 requests each,
  baseline tree vs fixed tree in one container): deltas **+0.027 ms** and
  **−0.020 ms** across two runs (earlier contended run +3.13 ms), far inside
  the 20 ms budget.
- Worker/framing coverage beyond gthread: the same full scenario run with
  `--worker-class sync` is **483 checks, 0 failures** (matrix, 192/192
  concurrency, pause, disconnects, PID retention); `keepalive_check.py` runs
  80 alternating kernel/block range downloads over one persistent HTTP/1.1
  connection plus a final health request, all exact (`KEEPALIVE_CHECK OK`).

## Operational note

The fix is in the server's response layer, so a deployed service picks it up
through gunicorn's graceful reload (`kill -HUP <master>`): the master PID and
the listening socket are retained, new workers load the new code, and old
workers finish in-flight downloads within `graceful_timeout` (demonstrated
above). No process kill or service stop is required.
