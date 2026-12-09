# Multi-tenant HTTP forwarding service

An async HTTP forwarding service built on `httpx` that supports **runtime
per-tenant route cutover** between a direct uplink and a proxy uplink, with
**graceful connection-pool draining**.

## Why a pool per route revision

A single shared `httpx.AsyncClient`/connection pool cannot change its upstream
or proxy without mutating state that in-flight requests are still using. This
service instead gives every tenant *revision* its own `AsyncClient` (and thus
its own httpcore connection pool):

- `Route` is an immutable description of one uplink (`upstream` base URL plus an
  optional `proxy`). `proxy=None` selects a direct pool; an HTTP/HTTPS/SOCKS URL
  selects a proxied pool.
- `RoutingTransport.configure(tenant, route)` atomically swaps the active entry.
  New requests resolve the tenant table at dispatch time, so a request confirmed
  after the change always uses the new route.
- The displaced entry is **drained**, not closed. In-flight responses — including
  long streaming responses — keep reading over the old pool. Once the last
  borrowed stream closes, the entry closes its own client and the idle
  keep-alive sockets are released back to the OS.

## In-flight accounting

`RouteEntry` counts every dispatched request for the whole response lifetime.
The count is released from a `_TrackedAsyncStream` wrapper:

- normal completion releases on stream close;
- consumer cancellation releases from the async generator's `finally`, in a
  shielded cancel scope, so the count cannot leak and a draining pool always
  reaches zero;
- a buffered response (already fully read by `httpx`) releases immediately.

Because draining is driven by the request task itself (no long-lived background
task group), every anyio cancel scope stays on the task that owns it, and there
is no coupling between shutdown and unrelated request tasks.

## Usage

```python
import httpx
from forwarder import Forwarder, Route

async def main():
    async with Forwarder(
        {
            "tenant-a": Route(upstream="https://a.origin"),                       # direct
            "tenant-b": Route(upstream="https://b.origin",
                              proxy="http://proxy.internal:3128"),                # proxied
        }
    ) as forwarder:
        resp = await forwarder.forward("GET", "/v1/resource", tenant="tenant-a")
        print(resp.status_code, await resp.aread())

        # Hot cutover: confirmed new requests use the new origin; responses
        # already in flight finish over the old pool, which is then reclaimed.
        await forwarder.configure("tenant-a", Route(upstream="https://a2.origin"))
```

Serve it over HTTP with the ASGI adapter (the tenant is read from the
`X-Tenant-Id` header):

```python
from forwarder import ASGIForwarder
app = ASGIForwarder(forwarder)  # run with uvicorn/hypercorn
```

## Guarantees

- New, confirmed requests follow the active route; in-flight streams stay on the
  old route until they finish.
- Displaced pools close as soon as their last stream ends; idle cutover pools are
  closed inline, so idle connection counts return to baseline (within the 110%
  budget) rather than accumulating across repeated changes.
- Routing on the hot path is table lookup plus request retargeting; measured
  dispatch P99 stays well under 75 ms and is unaffected by another tenant's long
  response.

## Tests

```sh
python -m pytest tests/forwarder -c tests/forwarder/pytest.ini -p no:cacheprovider
```

Network pooling uses real `AsyncHTTPTransport` objects; behavior is exercised with
injected `MockTransport` factories and the in-process `ASGITransport`, so the
suite needs neither open sockets nor a running server.
