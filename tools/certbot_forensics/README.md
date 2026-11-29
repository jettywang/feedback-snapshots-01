# Certbot lineage forensic snapshot (read-only)

This tool reconstructs what the **filesystem** can prove after a certificate
renewal, while keeping the service-side question separate. It never imports
`certbot._internal.storage.RenewableCert`: that constructor calls
`_fix_symlinks()`, and the renew path calls `ensure_deployed()` /
`update_all_links_to()`. Running those against a crash-interrupted tree would
rewrite `/live/` before the maintenance person documents it.

## Usage

```sh
python3 tools/certbot_forensics/certbot_forensics.py \
  --config /etc/letsencrypt/renewal/example.com.conf \
  --logs-dir /var/log/letsencrypt \
  --format markdown
```

Optional:

- `--receipt PATH` adds an explicit deploy receipt (repeatable).
- `--format json` emits the same evidence as machine-readable JSON.
- `--alias LABEL=PATH` replaces a sensitive absolute path with `<LABEL>`
  everywhere in the output (repeatable), so the report can be shared.
- `--include-hashes` adds SHA-256 values to the archive listing.

The tool only uses `lstat`, `readlink`, directory listing and read-only file
handles. It does not create, delete, chmod, replace or repair anything.

## What each stage means

| Stage | Evidence | What it can prove |
| --- | --- | --- |
| Archive candidate | `archive/<name>/{cert,privkey,chain,fullchain}N.pem` listing and cert PEM | A complete or partial candidate exists on disk |
| Live pointer | `readlink` of `live/<name>/*.pem` | What Certbot would serve from now |
| Deploy receipt | `renew_hook` in the renewal config; Certbot log or receipt text | A hook command was started/finished, not that the service reloaded |
| Service loaded cert | None from files | Must be confirmed with the running process/worker |

A deploy receipt is only counted when its nearby context names the lineage or
`RENEWED_LINEAGE` path. Unbound receipts are reported but not used.

## Fixtures

`fixtures.py` builds disposable trees under a caller-provided root:

- `storage_interruption`: v1 is complete/live, v2 was only partially written.
- `deploy_receipt_missing`: v2 is complete/live, but no receipt exists.
- `mixed_live_links`: the live switch stopped partway across versions.

Run the focused tests with:

```sh
.venv/bin/python -m pytest -q -o addopts= \
  certbot/src/certbot/_internal/tests/forensics/test_certbot_forensics.py
```

The no-repair test snapshots link text, mode, size and mtime before and after
scanning, and asserts they are unchanged.
