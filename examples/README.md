# Asset statistics and release-gate governance

This directory contains a small, offline example of one observation ledger
serving two consumers:

- the asset-statistics consumer, which may count only reconciled packages;
- the release gate, which may bind an approval only to an exact install purl.

The example uses `packageurl.PackageURL` for parsing, canonicalization and
per-ecosystem validation. It performs no network access.

Run it with:

```sh
.venv/bin/python examples/patch_governance.py
```

## Contract

### 1. Observation ledger (shared, append-only)

Every scan or procurement arrival is appended as an `Observation` with a
monotonic sequence, batch, source and raw reference. Name-only rows are valid
input and are never deleted or upgraded in place. A later batch adds a new row;
it does not rewrite an earlier one.

Required for every row: `seq`, `batch`, `source`, `name`.
Optional: `ecosystem`, `version`, `repository_url`; checksums and other
observations are retained as evidence detail.

### 2. Asset statistics consumer

An observation enters asset statistics only when all of these hold:

1. `ecosystem`, `name` and `version` are present;
2. `PackageURL` accepts the type and components;
3. strict ecosystem validation returns no `ERROR` (warnings such as a PyPI
   underscore do not block canonicalization).

Rows that fail these conditions stay in history and are reported as
`name-only` or `invalid`. They do not contribute to the asset numerator.

The asset key is `pkg:type/name@version` without qualifiers. This deliberately
merges the same coordinate reported from more than one repository into one
asset, while keeping `repository_url` and checksum as evidence. The same name
under two ecosystems produces two distinct keys; names are never used as the
join key across ecosystems.

### 3. Release-gate consumer

The gate fails closed. The install purl is parsed and validated, then compared
using its exact canonical string, including `repository_url`.

- `mismatch`: the install purl is invalid, or its repository URL contradicts
  a reconciled row for the same type+name+version.
- `unverified`: there is no reconciled row for the install's
  type+name+version, or only another ecosystem has that name+version, or
  source/review evidence is missing, or the approval was retracted.
- `verified`: an active source credential, an active completion receipt and an
  approval all bind to the exact install purl.

An approval is bound to one exact purl and to the two evidence references that
justified it. It is never inferred from a name or from another ecosystem.

### 4. Evidence to retain

Keep these as append-only records; revoke by setting a state, never by deleting.

Source credential:

- stable credential id;
- scanner or procurement issuer and collection time;
- source row reference (`raw_ref`) and batch;
- canonical purl, ecosystem, name, version;
- repository URL and checksum/digest actually observed;
- active/revoked state and revocation reason.

Completion receipt:

- approval/review id, reviewer and time;
- exact purl reviewed;
- patch-review standard or checklist version and result;
- active/revoked state.

Approval binding:

- approval id;
- exact install purl;
- `source_ref` and `review_ref`;
- revocation reason.

The source credential is what distinguishes "we saw this exact release from
this repository" from a name match. The completion receipt distinguishes
"patch review completed" from "review was never done". Their absence yields
`unverified`; a contradictory repository or ecosystem yields `mismatch`.

### 5. Replay

Re-running the same observations, evidence and approvals must reproduce the
same history decisions, statistics and gate decisions. Revocation changes only
the active state of the named credential and the approvals bound to it; the
observation ledger and asset coordinates remain unchanged.
