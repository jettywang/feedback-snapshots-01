# Certbot ARI handover diagnostic

Fixed clock 2026-11-30T11:55:00Z. Fake CA is local and deterministic; no network calls are made. Rows are produced by calling the real `acme.client.ClientV2.renewal_time` through the real `certbot._internal.renewal.should_autorenew`.

Certificate ids are `vN@fingerprint-prefix`. `Newest archive cert` is what Certbot's renewal decision reads (`latest_common_version`); it is intentionally not the same as `/live` during a handover.

## Timeline and checkpoints

| Checkpoint (UTC) | Event | /live cert | Newest archive cert | ARI cache |
|---|---|---|---|---|
| 2026-11-30 11:55:00Z | baseline: archive=v1, live=v1 | v1@24f083bb30f24df6 | v1@24f083bb30f24df6 | — |
| 2026-11-30 12:00:00Z | archive=v1,v2; live still v1 (handover in progress) | v1@24f083bb30f24df6 | v2@215710cebb0a251b | 2026-11-30T11:55:30<br>owner v1@24f083bb30f24df6 |
| 2026-11-30 12:00:01Z | live/cert.pem absent (temporary read failure) | unreadable | v2@215710cebb0a251b | 2026-11-30T12:00:30<br>owner v2@215710cebb0a251b |
| 2026-11-30 12:00:02Z | live restored to v1; v2 remains in archive | v1@24f083bb30f24df6 | v2@215710cebb0a251b | 2026-11-30T12:00:30<br>owner v2@215710cebb0a251b |
| 2026-11-30 12:00:03Z | live switched to v2 via update_all_links_to | v2@215710cebb0a251b | v2@215710cebb0a251b | 2026-11-30T12:00:30<br>owner v2@215710cebb0a251b |
| 2026-11-30 12:00:04Z | archive adds v3; live remains v2 | v2@215710cebb0a251b | v3@9a02134fe57ca6c9 | 2026-11-30T12:00:30<br>owner v2@215710cebb0a251b |
| 2026-11-30 12:00:35Z | after refetch: cache now owned by v3 | v2@215710cebb0a251b | v3@9a02134fe57ca6c9 | 2026-11-30T12:01:05<br>owner v3@9a02134fe57ca6c9 |
| 2026-11-30 12:05:00Z | CA no longer advertises renewalInfo; archive=v1,v2,v3; live=v2 | v2@215710cebb0a251b | v3@9a02134fe57ca6c9 | — |
| 2026-11-30 12:10:00Z | ari_retry_after=13:00 still in future; CA would answer but is skipped | v2@215710cebb0a251b | v3@9a02134fe57ca6c9 | 2026-11-30T13:00:00<br>owner v2@215710cebb0a251b |
| 2026-11-30 12:12:00Z | 90-day default-lifetime cert v4; ARI intentionally absent | v4@a8492f888fb5d78d | v4@a8492f888fb5d78d | — |
| 2026-11-30 12:15:00Z | archive=v1 only; /live still points at removed v2; stale cache from removed v2 remains | unreadable | v1@24f083bb30f24df6 | 2026-11-30T12:00:00<br>owner v2@215710cebb0a251b |
| 2026-12-15 00:59:00Z | live restored to v1 one minute before its ARI midpoint | v1@24f083bb30f24df6 | v1@24f083bb30f24df6 | — |
| 2026-12-15 01:00:01Z | clock crosses v1's ARI midpoint; live=v1 | v1@24f083bb30f24df6 | v1@24f083bb30f24df6 | 2026-12-15T00:59:30<br>owner v1@24f083bb30f24df6 |

## Renewal decisions

`ARI suggested` is the date returned by the CA for the consulted certificate. `Local fallback` is Certbot's own lifetime calculation for that same certificate, retained even when ARI wins. `Certbot uses` is the date the decision actually acts on.

| Check | /live cert | Consulted cert | CA request | ARI suggested | Local fallback | Certbot uses | Due? | Basis |
|---|---|---|---|---|---|---|---|---|
| 2026-11-30 11:55:00Z<br>first-console-warning | v1@24f083bb30f24df6 | v1@24f083bb30f24df6 | yes | 2026-12-15 | 2026-12-06 | 2026-12-15 | no | ARI suggested window |
| 2026-11-30 12:00:00Z<br>second-console-warning | v1@24f083bb30f24df6 | v2@215710cebb0a251b | yes | 2026-12-15 | 2027-01-06 | 2026-12-15 | no | ARI suggested window |
| 2026-11-30 12:00:01Z<br>live-unreadable | unreadable | v2@215710cebb0a251b | not attempted | — | — | — | no | unconfirmed: RenewableCert cannot load |
| 2026-11-30 12:00:02Z<br>live-back-to-old | v1@24f083bb30f24df6 | v2@215710cebb0a251b | skipped (cache) | not stored (cache) | 2027-01-06 | 2026-12-01 | no | cache skip -> renew_before_expiry |
| 2026-11-30 12:00:03Z<br>live-switched-to-new | v2@215710cebb0a251b | v2@215710cebb0a251b | skipped (cache) | not stored (cache) | 2027-01-06 | 2026-12-01 | no | cache skip -> renew_before_expiry |
| 2026-11-30 12:00:04Z<br>newest-archive-pending | v2@215710cebb0a251b | v3@9a02134fe57ca6c9 | skipped (cache) | not stored (cache) | 2027-01-15 | 2026-12-01 | no | cache skip -> renew_before_expiry |
| 2026-11-30 12:00:35Z<br>newest-archive-refetch | v2@215710cebb0a251b | v3@9a02134fe57ca6c9 | yes | 2026-12-15 | 2027-01-15 | 2026-12-15 | no | ARI suggested window |
| 2026-11-30 12:05:00Z<br>local-computation | v2@215710cebb0a251b | v3@9a02134fe57ca6c9 | none (no renewalInfo) | none | 2027-01-15 | 2027-01-15 | no | no renewalInfo; local lifetime calculation |
| 2026-11-30 12:10:00Z<br>cache-skip-local-fallback | v2@215710cebb0a251b | v3@9a02134fe57ca6c9 | skipped (cache) | not stored (cache) | 2027-01-15 | 2027-01-15 | no | cache skip -> local lifetime calculation |
| 2026-11-30 12:12:00Z<br>default-local-rule | v4@a8492f888fb5d78d | v4@a8492f888fb5d78d | none (no renewalInfo) | none | 2027-01-09 | 2027-01-09 | no | no renewalInfo; local lifetime calculation |
| 2026-11-30 12:15:00Z<br>old-cert-only-unconfirmed | unreadable | v1@24f083bb30f24df6 | not attempted | — | — | — | no | unconfirmed: RenewableCert cannot load |
| 2026-12-15 00:59:00Z<br>old-cert-not-yet-due | v1@24f083bb30f24df6 | v1@24f083bb30f24df6 | yes | 2026-12-15 | 2026-12-06 | 2026-12-15 | no | ARI suggested window |
| 2026-12-15 01:00:01Z<br>old-cert-due | v1@24f083bb30f24df6 | v1@24f083bb30f24df6 | yes | 2026-12-15 | 2026-12-06 | 2026-12-15 | yes | ARI suggested window |

## Attribution of the two same-day suggestions

Both console suggestions fall on 2026-12-15 but belong to different certificates. The identity below is Certbot's ARI path component (`AKID.serial`), which is exactly what the URL selected.

| Suggestion | Window (UTC) | ARI identity | Belongs to |
|---|---|---|---|
| issued for the certificate that was live before handover | 2026-12-15 00:00:00Z – 2026-12-15 02:00:00Z | `T0xEIQ.A-k` | v1@24f083bb30f24df6 |
| issued for the handover certificate | 2026-12-15 00:30:00Z – 2026-12-15 01:30:00Z | `TkVXIQ.B9I` | v2@215710cebb0a251b |
| issued for an archived, undeployed cert | 2026-12-15 01:00:00Z – 2026-12-15 02:30:00Z | `TFRFIQ.C7s` | v3@9a02134fe57ca6c9 |

## When local computation is used

- **No `renewalInfo` in the directory** — Certbot returns no ARI date and `should_autorenew` uses the local rule.
- **`ari_retry_after` is still in the future** — Certbot skips the CA call entirely. The stored value is only Retry-After; it does not retain the suggestedWindow, so no ARI date can be recovered and the local rule supplies the date. Certbot's own config also does not record which certificate populated that cache; the `owner` labels in the timeline are diagnostic-only sidecars.
- **The lineage has `renew_before_expiry`** — when ARI is absent or skipped, that interval supplies the date. An earlier ARI date still wins over a later interval; this is why the cert that once had `renew_before_expiry=1 day` showed 2026-12-01 locally while its ARI date was 2026-12-15.
- **No `renew_before_expiry`** — `_default_renewal_time` is the fallback. From `certbot/_internal/renewal.py`: if the lifetime is under 10 days, renew at the midpoint; otherwise at two-thirds of the lifetime. For the 90-day cert in this run that gives 2027-01-09, not the ARI date 2026-12-15.

## Unconfirmed evidence

These statements could not be verified from the live symlink or the current archive alone. They are kept separate from the decisions table; no live identity is inferred from the archive cert.

- 2026-11-30 12:00:01Z — deployed certificate identity is unconfirmed (FileNotFoundError: live/cert.pem symlink is absent). Newest archive cert for comparison: v2@215710cebb0a251b.
- 2026-11-30 12:15:00Z — deployed certificate identity is unconfirmed (FileNotFoundError: live target missing: <config>/archive/handover.example.test/cert4.pem). Newest archive cert for comparison: v1@24f083bb30f24df6.
- 2026-11-30 12:00:00Z — the decision reads the newest archive cert v2@215710cebb0a251b, while /live serves v1@24f083bb30f24df6. Any suggested date belongs to the consulted cert, not the deployed one.
- 2026-11-30 12:00:01Z — decision could not be evaluated: CertStorageError: expected <config>/live/handover.example.test/cert.pem to be a symlink.
- 2026-11-30 12:00:02Z — no CA request was made because ari_retry_after=2026-11-30T12:00:30 is in the future. Certbot stores only Retry-After, not the cached suggestedWindow, so no ARI date can be recovered for this row; the effective date is a local calculation.
- 2026-11-30 12:00:02Z — the decision reads the newest archive cert v2@215710cebb0a251b, while /live serves v1@24f083bb30f24df6. Any suggested date belongs to the consulted cert, not the deployed one.
- 2026-11-30 12:00:03Z — no CA request was made because ari_retry_after=2026-11-30T12:00:30 is in the future. Certbot stores only Retry-After, not the cached suggestedWindow, so no ARI date can be recovered for this row; the effective date is a local calculation.
- 2026-11-30 12:00:04Z — no CA request was made because ari_retry_after=2026-11-30T12:00:30 is in the future. Certbot stores only Retry-After, not the cached suggestedWindow, so no ARI date can be recovered for this row; the effective date is a local calculation.
- 2026-11-30 12:00:04Z — the decision reads the newest archive cert v3@9a02134fe57ca6c9, while /live serves v2@215710cebb0a251b. Any suggested date belongs to the consulted cert, not the deployed one.
- 2026-11-30 12:00:35Z — the decision reads the newest archive cert v3@9a02134fe57ca6c9, while /live serves v2@215710cebb0a251b. Any suggested date belongs to the consulted cert, not the deployed one.
- 2026-11-30 12:05:00Z — the decision reads the newest archive cert v3@9a02134fe57ca6c9, while /live serves v2@215710cebb0a251b. Any suggested date belongs to the consulted cert, not the deployed one.
- 2026-11-30 12:10:00Z — no CA request was made because ari_retry_after=2026-11-30T13:00:00 is in the future. Certbot stores only Retry-After, not the cached suggestedWindow, so no ARI date can be recovered for this row; the effective date is a local calculation.
- 2026-11-30 12:10:00Z — the decision reads the newest archive cert v3@9a02134fe57ca6c9, while /live serves v2@215710cebb0a251b. Any suggested date belongs to the consulted cert, not the deployed one.
- 2026-11-30 12:15:00Z — decision could not be evaluated: CertStorageError: target <config>/archive/handover.example.test/cert4.pem of symlink <config>/live/handover.example.test/cert.pem does not exist.

## How to rerun

```sh
.venv/bin/python -m diagnostics.ari_handover --write
```
