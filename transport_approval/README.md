# Transport attribute approval review

This package is a self-contained review harness. It does not modify AnyIO; it
imports the public typed-attribute API and reproduces the wrapper semantics with
local stream stand-ins, so no real sockets or TLS sessions are needed.

## How the attributes actually travel down

`TypedAttributeProvider.extra_attributes` returns a mapping of attribute key ->
**zero-argument getter** (`src/anyio/_core/_typedattr.py:49`). `extra()` looks the
key up and calls the getter lazily; the value is not stored on the stream.

Each wrapper decides how to expose lower layers:

- `BufferedByteReceiveStream` and the text streams return the wrapped mapping
  unchanged (`src/anyio/streams/buffered.py:51`, `src/anyio/streams/text.py:84`).
- `TLSStream.extra_attributes` spreads the transport mapping first, then overlays
  the `TLSAttribute` getters, so TLS keys win and socket keys pass through
  (`src/anyio/streams/tls.py:288`).
- `StapledByteStream` spreads the send mapping then the receive mapping; on a key
  collision the **receive side wins** (`src/anyio/streams/stapled.py:61`).
- `_SocketProvider` only adds `remote_address`/`remote_port` once `getpeername()`
  succeeds, i.e. for connected sockets (`src/anyio/abc/_sockets.py:142`).

Because the mapping stores callables, two streams can display the same attribute
name while their getters close over different objects. The name alone never
identifies the real data source.

## Three layers of provenance

For every visible key, `collect_evidence` records:

1. **wrap** – the outermost provider whose mapping exposes the key,
2. **selection** – the provider that wins after merges/overrides,
3. **materialization** – the concrete object the winning getter calls and the
   value or failure it returns.

`AttributeEvidence.source_object` holds the actual object the getter is bound to.
Approval grants (`PermissionRecord`) are keyed by `(provider_id, id(object),
attribute, value)`, so a grant never transfers to a different object merely
because it advertises the same displayed name or address.

## Candidate vs. confirmed address; pre-handshake gaps

- The socket peer starts as a candidate. `confirm_peer()` models the point after
  the connection (and, in a TLS stack, the handshake) where the peer is accepted.
- A real `ssl.SSLObject` returns `None` from `version()`/`cipher()` and raises
  `ValueError: handshake not done yet` from `getpeercert()` before the handshake.
  `FakeTLSSession` reproduces this exactly via `HandshakeNotDone`, so the
  approval TLS gate denies before the session evidence can be materialized.

## Output filtering

`APPROVED_FIELDS` is the allow-list. `collect_evidence(allowed_keys=...)` drops
every other key at the boundary, and a successful decision emits only fields that
both survived the allow-list and matched an identity-bound grant.

## Scenario in `demo.py`

- Two healthy underlying halves report the same displayed peer
  `203.0.113.10:443`.
- They are combined into a `StapledByteStream` and wrapped in a TLS layer.
- Grants are bound to the genuine receive object `recv-B`.
- The receive side is then replaced by the same-named object `recv-B2`. The
  combined stream still shows the same address, but the grant is rejected with
  "cannot be borrowed".
- The transcript prints getter calls in order (wrap mappings first, then
  materialization), the final peer, and the ALLOW/DENY decision.

## Run

```
python3 -m transport_approval.demo
python3 -m pytest transport_approval/tests.py -o addopts="" -p no:cacheprovider
```

The addopts override is only needed because this checkout's venv does not have
the repository's full pytest plugin set installed.
