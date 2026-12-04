# Audit route retirement rehearsal

An executable, non-destructive dry-run for decommissioning the shared
`audit.service` route after the audit service was split into two namespaced
modules. It is built only on `Dry::Container`'s real registration and
resolution entry points (`#register`, `#resolve`, `#namespace`, `#dup`,
`#key?`); nothing here is a mock of the container.

## What it models

- `audit.service` — the legacy shared route being retired.
- `audit.legacy_bridge` — an **approved** old alias that is kept, forwarding to
  the namespaced billing value instead of the retired route.
- `billing.audit.service` / `shipping.audit.service` — the two split modules.
  Both register the same leaf key `service` under their own namespace, each
  backed by an independent class and instance.
- `audit.consumer` — an upper-layer **factory that depends on the legacy key**,
  registered with `memoize: true` so the delivered dependency is cached.
- `audit.reporter` — a second legacy call site that is intentionally not warmed
  up, to surface the callers that fail on a cold start after removal.

## Running

```sh
# Human-readable walkthrough (prints the ten-section report)
BUNDLE_FROZEN=true .feedback/bundle-env exec ruby -Ilib rehearsal/audit_retirement_rehearsal.rb

# Machine-verifiable guarantees
BUNDLE_FROZEN=true .feedback/bundle-env exec rspec -Ilib --options /dev/null rehearsal/audit_retirement_rehearsal_spec.rb
```

The deprecation notice printed by `dry-container` itself comes from the gem's
`require`; pipe through `grep -v deprecated` if you want a clean report.

## How the guarantees are enforced

- **Preview builds nothing.** `AuditRetirement.preview` reads only `keys` and
  the stored `Item` wrappers; it never calls `#resolve`. A
  `ConstructionLog` snapshot before/after each preview reports the number of
  objects constructed — always `0`.
- **Selective, isolated removal.** The candidate is a second, fully independent
  container from the same builder. `revoke_route` performs a single
  `_container.delete` of the unpromised key. It unhooks the `Item` wrapper
  without calling it, so it constructs nothing, and the live container is never
  mutated by the rehearsal.
- **Already-delivered objects keep serving.** A memoized consumer resolved
  before revocation still returns its cached service afterwards, even though a
  fresh `resolve("audit.service")` now raises `KeyError`.
- **Cold callers are the real migration targets.** An unwarmed
  `audit.reporter` fails on first build because its factory re-resolves the
  removed key. These are the call sites maintainers must move to a namespace.
- **Recovery evidence.** Re-registering the original block restores the route
  on a scratch container, while a previously warmed consumer retains its cached
  object.

## Reading the report

Section 6 is the migration map, comparing each key on the untouched live
container versus the candidate after removal:

| Key | Policy | After retirement |
| --- | --- | --- |
| `audit.service` | retire | `MISSING` for new resolutions |
| `audit.legacy_bridge` | keep alias | still resolves (forwards to billing) |
| `billing.audit.service` | keep | unchanged |
| `shipping.audit.service` | keep | unchanged |
| `audit.consumer` | depends on legacy | warmed instance survives; cold build needs migration |
| `audit.reporter` | depends on legacy | cold build fails — migrate first |
