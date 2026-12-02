# Key purpose and maintenance metadata

The `securesystemslib.keymanage` package layers **authorization and maintenance
metadata** on top of the existing public-key containers without changing how
signatures are verified. It supports the release-system configuration that
gains two additions per public key:

- a **security purpose** (what the key is allowed to do), which is versioned and
  carries its own approval trail;
- **maintainer annotations** (owner, contact, free-form note), which never
  affect authorization and never require an approval.

## Identity comes from key material

A record's identity is recomputed from the actual public key material with
`key_identity()` (the SHA-256 of the canonical `keytype`/`scheme`/`keyval`, the
same derivation used for the default keyid). The stored `keyid` label is not
trusted for identity: two configurations that wrap the same public key resolve
to the same identity even if their labels differ.

Verification-irrelevant record extensions (for example `x-source`) are kept on
the underlying key and round-trip through serialization. They are stored as
"unrecognized fields", exactly the extension mechanism the signer layer already
provides, so they cannot alter cryptographic verification.

## One-confirmation migration

`build_migration_plan()` compares an existing record with a target configuration
and returns exactly one classification:

| Kind | Trigger | Approval | Effect |
| --- | --- | --- | --- |
| `NO_CHANGE` | requested state matches current | no | record unchanged |
| `ANNOTATION_ONLY` | only maintainer/contact/note change | no | bumps `annotation_revision`, no purpose version |
| `PURPOSE_CHANGE` | purpose or permissions change | **yes** | appends a new approved `PurposeVersion` |

The plan already materializes the resulting record and its purpose history, so
the change can be reviewed before committing. `confirm_migration()` is the
single confirmation step; a purpose change without a `PurposeRequest.approver`
is refused rather than partially applied.

## Purpose versions and the approval trail

Each purpose change appends an immutable `PurposeVersion` holding the purpose,
the explicit permission set, a rationale, and the approval (`approved_by`,
`approved_at`, `approval_ref`). The version it replaces is linked through
`superseded_by`, keeping the full history readable. An unapproved request can be
stored as a draft but never changes effective permissions.

Historical configurations remain interpretable:

- `effective_version(at)` returns the most recently approved version whose
  `approved_at` is not later than `at`.
- `purpose(at)` and `allows(permission, at)` answer authorization for any point
  in time.
- A record with no purpose history (an old base-fields-only configuration) is
  treated as `is_legacy` and synthesizes an unrestricted `legacy-unrestricted`
  baseline; migrating it is what writes a real, approval-tracked version.

## Persistence and legacy input

`KeyStore` is an identity-indexed collection that loads and saves JSON. It
accepts both the modern identity-keyed mapping and an older plain list of key
objects, and `load_legacy_key()` builds a record from an input containing only
`keytype`, `scheme` and `keyval`.

## Verification versus authorization

Signature verification is delegated unchanged to
`SSlibKey.verify_signature()`. Purpose is a separate decision: a decommissioned
key still verifies signatures made while it was active, but `allows("sign")`
returns false for new use.

## Demo

`docs/demo_keymanage.py` is a runnable end-to-end walkthrough using two
configurations that contain the same public key, an annotation-only migration,
an unapproved and an approved purpose change, persistence/reload, and a legacy
base-fields-only input:

```sh
.venv/bin/python docs/demo_keymanage.py
```
