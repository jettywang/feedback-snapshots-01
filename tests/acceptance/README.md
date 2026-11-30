# Acceptance checks

Run:

```sh
.venv/bin/python -m pytest -q -o addopts= tests/acceptance/ --ds=tests.settings
```

`test_client_assertion_key_rotation.py` is a server-side acceptance suite for
rotating the signing keys behind RFC 7523 client assertions. It drives the real
token endpoint and proves, per assertion, that the application identity, the key
source (inline `client_jwks`, a fresh `client_jwks_uri` read, or a cached remote
set) and the effective time line up, and reports the local test key consumed.

`key_rotation.py` supplies the pieces:

- `KeyRegistry` / `TestKey.local_id` — per-run keys with identities distinct from
  their JOSE `kid`, so two applications can publish same-named keys.
- `VirtualClock` — replaces `time.time`, which both jwcrypto validity checks and
  Django's cache expiry read, so window boundaries are crossed exactly.
- `RemoteJwksController` — an in-memory `CLIENT_ASSERTION_JWKS_FETCHER` that can
  publish a set and fail the next N reads, recording every read.

The tests cover three checkpoints: a still-valid cached or inline window in which
the approved old key keeps working, the overlap end where only the replacement
authenticates, and recovery after a failed remote read that either falls back to
a valid cache or needs a human.
