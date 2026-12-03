# Stapled stream half-close drill

This is a self-contained acceptance drill for the half-close behaviour of
`StapledByteStream` and `StapledObjectStream`. It imports the public AnyIO stream
API and drives it with local memory streams; nothing touches the network.

## Scenario

A backend sends its upload records and then waits for one acknowledgement message
from the peer. Ending the send half must not end the receive half: the queued
acknowledgement must still be readable. Both the byte and object variants are
covered.

## What the drill checks

For each stream variant it runs three cases:

1. **`cancel-before-handoff`** – the caller is already cancelled, so the end
   request stops before anything is handed to the underlying send stream. A second
   end request must then deliver the EOF exactly once.
2. **`cancel-after-handoff`** – the underlying stream applied EOF, but the caller is
   cancelled before `send_eof()` returns. A second end request must not repeat the
   EOF.
3. **`failed-end-request`** – the first end request is reported as failed before the
   EOF was applied. `send_eof_delivered` stays `False`, so the caller can tell the
   send half was *not* accepted, and the queued acknowledgement is still readable.

Every case then performs a full `aclose()`; the drill records whether both halves
ended up closed.

## Running

```bash
.venv/bin/python half_close_drill/run.py
```

Results are written to `half_close_drill/results/<backend>-{byte,object}.json`, and
`.venv/bin/python half_close_drill/check.py` asserts the expected contract.

## Recorded results (this machine, asyncio and Trio)

| stream | case | EOFs (after first → after second) | delivered before 2nd | ack still readable | full close |
| --- | --- | --- | --- | --- | --- |
| byte | cancel-before-handoff | 0 → 1 | False | `accept-1` | both halves closed |
| byte | cancel-after-handoff | 1 → 1 | True | `accept-1` | both halves closed |
| byte | failed-end-request | 0 → 0 | False | `accept-1` | send half reports failure |
| object | cancel-before-handoff | 0 → 1 | False | `accept-1` | both halves closed |
| object | cancel-after-handoff | 1 → 1 | True | `accept-1` | both halves closed |
| object | failed-end-request | 0 → 0 | False | `accept-1` | send half reports failure |

Both backends produce the same table. The `0 → 1` row is the retry after a
pre-handoff cancellation: the underlying
stream sees exactly one EOF. The `1 → 1` row is a cancellation after the EOF was
already applied: the second request adds nothing. In the failure case the send half
was never accepted, so the full close reports the same failure rather than
pretending the end-of-file was delivered.
