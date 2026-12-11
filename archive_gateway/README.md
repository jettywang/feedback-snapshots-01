# Dual-Route Archive Read Gateway

A Litestar service that streams file members out of **two archive backends**
(`a` and `b`) with bounded read quotas, runtime route tightening and digest
verification. It is built so that a slow route can be fenced off without ever
truncating a healthy in-flight download.

## Why it is shaped this way

The incident behind this service had three failure modes:

1. Tightening the archive route cut off downloads that were already streaming,
   so healthy clients received truncated content.
2. Reads that were cancelled kept holding read quota, so capacity leaked and
   eventually starved ordinary requests.
3. Large slow downloads shared the same execution lane as small requests, so
   routine small calls were slowed down by the pile-up.

Each failure mode maps to a concrete design decision below.

## Layout

- `backend.py` — `ArchiveBackend`: a tar archive plus two
  `anyio.CapacityLimiter` lanes (`large` for streamed downloads, `small` for
  short buffered reads), an in-flight read registry, a syscall audit trail,
  fault injection and a block gate for testing.
- `router.py` — `ArchiveRouter`: thread-safe mode holder (`both`/`a`/`b`) with
  a monotonically increasing generation. Every read captures an immutable
  `RouteSnapshot` at dispatch, so a later switch never re-routes or truncates
  it. In `both` mode a hard-failed backend is skipped once.
- `app.py` — the Litestar ASGI app, handlers and admin endpoints.
- `envelope.py` — decoder for the streaming response envelope.
- `manifest.py` / `build_data.py` — SHA-256 manifest handling and fixture
  generation.
- `state.py` — process-wide wiring of router, backends and manifest.
- `server.py` — runnable ASGI entrypoint (granian/uvicorn).

## Correctness guarantees

### 1. Route switches never disturb in-flight reads

`ArchiveRouter.snapshot()` returns a frozen `(backend, mode, generation)`
tuple. A read holds that tuple for its whole lifetime; `set_mode()` only bumps
the generation used by *subsequent* reads. A download that started before a
switch therefore keeps reading from its original backend and always reaches
its trailer with a full-body SHA-256.

### 2. A cancelled read never keeps quota

A quota slot is acquired before the tar is opened and released exactly once,
inside `_MemberStream.aclose()`. Cleanup runs under a shielded
`anyio.CancelScope`, so a client disconnect or an admin drain still closes the
file handles, unregisters the read and returns the token even when the
surrounding scope is already cancelled. Cancellation is counted separately
from completion and failure.

### 3. Small requests stay isolated from slow downloads

Two independent capacity limiters split large and small lanes, and the small
lane additionally gets its own worker-thread limiter
(`small_thread_limiter`). Parked large downloads therefore cannot consume the
threads or tokens a short request needs. The block gate only ever parks the
large lane.

### 4. Bounded memory across repeated switches

The switch history is a ring buffer capped at 64 entries, in-flight reads live
in a dict that is always emptied on close, and the audit trail is a bounded
deque. Repeated tighten/loosen cycles cannot accumulate retained objects.

## Streaming envelope

`GET /files/{member}` emits:

```
GW1
{"backend":"a","generation":2}
<raw member bytes, unmodified>
GW1
{"sha256":"..."}
```

The `GW1` marker gives an unambiguous response head and tail, the body is sent
un-encoded (no base64 inflation), and the trailing digest plus the
`X-Content-SHA256` header let the client verify completeness.

## HTTP surface

| Method | Path                  | Purpose                                            |
| ------ | --------------------- | -------------------------------------------------- |
| GET    | `/healthz`            | liveness                                           |
| GET    | `/manifest`           | member sizes and SHA-256 digests                   |
| GET    | `/meta/{member}`      | one member's metadata                              |
| GET    | `/small/{member}`     | buffered read on the small lane                    |
| GET    | `/files/{member}`     | streamed download on the large lane                |
| POST   | `/admin/mode`         | `{"mode":"both"\|"a"\|"b"}` route tightening       |
| GET    | `/admin/status`       | mode, generation, per-backend quota and counters   |
| POST   | `/admin/fault`        | inject `fail`/`delay`/`block` on a backend         |
| POST   | `/admin/drain`        | cancel in-flight reads on a backend                |
| GET    | `/admin/audit`        | recorded `open`/`getmember`/`read`/`close` calls   |

## Running

```bash
python -m archive_gateway.build_data data --large-mb 8 --small-count 40
ARCHIVE_GATEWAY_DATA=data granian --interface asgi archive_gateway.server:app
# or
python -m archive_gateway.server --data data --host 127.0.0.1 --port 8080
```

## Tests and acceptance

- `archive_gateway_tests/` — unit/integration tests (run with the bundled
  `pytest.ini`; they are kept out of the framework's own `tests/` tree so they
  do not need the framework's dev-only pytest plugins).
- `archive_gateway_tests/verify_acceptance.py` — end-to-end acceptance harness
  that asserts, in one process:
  1. a download spanning route switches is complete and digest-exact,
  2. drained/cancelled reads release every quota slot,
  3. healthy small-request P99 stays within 1.15x of the unloaded baseline,
  4. RSS and switch history do not grow across three switch cycles,
  5. the filesystem call audit records open/getmember/read/close.
