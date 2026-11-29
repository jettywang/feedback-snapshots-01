# Certbot ARI handover diagnostic

Offline, fixed-clock replay of a certificate handover where two renewal
suggestions land on the same calendar date.

Run it with the repository's pinned environment:

```sh
.venv/bin/python -m diagnostics.ari_handover --write   # regenerate report.md/report.json
.venv/bin/python -m diagnostics.ari_handover --check   # fail if artifacts are stale
.venv/bin/python -m pytest -q -o addopts= tests/ari_handover
```

The harness makes no network calls. It uses:

- the real `acme.client.ClientV2.renewal_time` and
  `certbot._internal.renewal.should_autorenew`;
- the real `certbot._internal.storage.RenewableCert` and
  `update_all_links_to`;
- a local fake ACME directory/RenewalInfo responder (`fake_ca.py`);
- a patched clock and a deterministic midpoint for the ARI window sampling.

## What the report proves

- Certbot reads ARI for `latest_common_version()`, the newest archive cert,
  not necessarily the cert `/live` currently serves.
- ARI responses are keyed by `AKID.serial`; that identity tells the two
  same-date suggestions apart.
- `ari_retry_after` suppresses CA requests, and Certbot stores only the
  retry time — not the suggested date. Rows with a cache hit therefore show
  `not stored (cache)` and a local fallback, never a made-up ARI date.
- Local computation is used when the directory lacks `renewalInfo`, when the
  retry window suppresses the request, or (for the date) when
  `renew_before_expiry` is present.
- Rows where `/live` is unreadable are marked `unconfirmed` and listed under
  "Unconfirmed evidence"; the report never substitutes the archive cert for
  the deployed one.

The generated artifacts are deterministic (fixed keys, fixed clock, fixed CA)
and `--check` enforces that.
