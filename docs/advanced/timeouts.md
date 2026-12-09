HTTPX is careful to enforce timeouts everywhere by default.

The default behavior is to raise a `TimeoutException` after 5 seconds of
network inactivity.

## Setting and disabling timeouts

You can set timeouts for an individual request:

```python
# Using the top-level API:
httpx.get('http://example.com/api/v1/example', timeout=10.0)

# Using a client instance:
with httpx.Client() as client:
    client.get("http://example.com/api/v1/example", timeout=10.0)
```

Or disable timeouts for an individual request:

```python
# Using the top-level API:
httpx.get('http://example.com/api/v1/example', timeout=None)

# Using a client instance:
with httpx.Client() as client:
    client.get("http://example.com/api/v1/example", timeout=None)
```

## Setting a default timeout on a client

You can set a timeout on a client instance, which results in the given
`timeout` being used as the default for requests made with this client:

```python
client = httpx.Client()              # Use a default 5s timeout everywhere.
client = httpx.Client(timeout=10.0)  # Use a default 10s timeout everywhere.
client = httpx.Client(timeout=None)  # Disable all timeouts by default.
```

## Fine tuning the configuration

HTTPX also allows you to specify the timeout behavior in more fine grained detail.

There are four different types of timeouts that may occur. These are **connect**,
**read**, **write**, and **pool** timeouts.

* The **connect** timeout specifies the maximum amount of time to wait until
a socket connection to the requested host is established. If HTTPX is unable to connect
within this time frame, a `ConnectTimeout` exception is raised.
* The **read** timeout specifies the maximum duration to wait for a chunk of
data to be received (for example, a chunk of the response body). If HTTPX is
unable to receive data within this time frame, a `ReadTimeout` exception is raised.
* The **write** timeout specifies the maximum duration to wait for a chunk of
data to be sent (for example, a chunk of the request body). If HTTPX is unable
to send data within this time frame, a `WriteTimeout` exception is raised.
* The **pool** timeout specifies the maximum duration to wait for acquiring
a connection from the connection pool. If HTTPX is unable to acquire a connection
within this time frame, a `PoolTimeout` exception is raised. A related
configuration here is the maximum number of allowable connections in the
connection pool, which is configured by the `limits` argument.

You can configure the timeout behavior for any of these values...

```python
# A client with a 60s timeout for connecting, and a 10s timeout elsewhere.
timeout = httpx.Timeout(10.0, connect=60.0)
client = httpx.Client(timeout=timeout)

response = client.get('http://example.com/')
```

## Overall (total) time budget

The four timeouts above each measure a single phase in isolation, so they do
not bound how long a request may take in total. Time spent waiting in the pool
or establishing the connection is not subtracted from the budget available to
later phases, and a request that slowly crosses several phases can outlive any
individual timeout.

Use the **total** timeout to cap the combined time spent across every phase of
a single request -- acquiring a connection, connecting, sending the request and
reading the response:

```python
# No single phase may take more than 10s, and the whole request -- including
# reading the body -- must finish within an overall budget of 5s.
timeout = httpx.Timeout(10.0, total=5.0)
client = httpx.Client(timeout=timeout)
```

The overall budget is opt-in (`total` defaults to `None`, which leaves the
per-operation timeouts in control) and never extends a more specific timeout:
each phase is bounded by whichever is shorter, its own timeout or the time
remaining in the overall budget. When the overall budget is exhausted the
request fails with a `TotalTimeout`, which is distinct from the per-phase
`ConnectTimeout`, `ReadTimeout`, `WriteTimeout` and `PoolTimeout` exceptions,
so the two kinds of failure remain distinguishable.