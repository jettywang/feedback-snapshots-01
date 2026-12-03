# Target retirement workflow

A self-contained, offline exercise for retiring a group of old download items
from a TUF repository while keeping other targets installable.

It answers one operational question explicitly: when a caller can no longer
resolve a target, was its distribution **stopped on purpose** or did something
just break?  The answer is a signed *retirement record* rather than an
ambiguous "target not found".

## Layout

* `retirement_repo.py` — repository side: a minimal on-disk TUF repository
  with two delegated target roles, the two-phase release machinery, the
  pre-timestamp preflight check, archiving and the offline retirement vault.
* `retirement_demo.py` — the end-to-end exercise: drives three generations,
  runs the real `ngclient` Updater against the local repository via a
  disk-backed fetcher, and audits every archived generation offline.

The repository has the four top-level roles (`root`, `timestamp`,
`snapshot`, `targets`) plus two delegated target roles:

| Role      | Path pattern          | Initial target                 |
| --------- | --------------------- | ------------------------------ |
| `legacy`  | `downloads/legacy-*`  | `downloads/legacy-app-1.0.bin` |
| `current` | `downloads/current-*` | `downloads/current-app-2.0.bin`|

`root` enables consistent snapshots, so metadata is stored as versioned
`N.role.json` files with non-versioned copies reflecting the published state.

## The retirement record

`retirements/retired-targets.json` is ordinary target content, registered and
hash-protected by the top-level `targets` role, so it is downloaded and
verified through the normal TUF client workflow.  It contains:

* `retired_targets` — each retired path, its owning delegated role, the reason
  and generation, and the **last known length/hashes** of the bytes that used
  to be distributed.
* `still_available_targets` — the targets that remain installable, so a caller
  can distinguish a deliberate retirement from a missing target in one read.

A client that gets `None` from `get_targetinfo()` for a path listed in the
record knows the item was retired; a `None` for a path absent from the record
is an unexpected failure instead.

## Release process (two phases, three roles)

A generation is published in the order the TUF spec requires:

1. **Content (phase 1).** Update the affected delegated roles and the
   top-level `targets` role (which adds the retirement record), then rebuild
   `snapshot` so it pins the exact version of every targets metadata.
2. **Preflight.** Before any new timestamp is written, verify every role
   signature against its delegator and confirm the snapshot pins match the
   staged role versions. A failure raises `PreflightError` and nothing is
   published.
3. **Freshness gate (phase 2).** Only after preflight passes is a new
   `timestamp` signed. This is the single step that makes a generation
   visible to clients. The retirement record bytes are placed in the live
   mirror at the same moment, and retired bytes are then reaped.

### Interrupted publish

If the release is interrupted after phase 1 but before phase 2
(`interrupt=True`), no new timestamp is produced. The staged role versions
are rolled back and their never-published version files are discarded, so the
live repository stays internally consistent. Clients refreshing against it
observe the previous generation unchanged. The staged state is captured in
the archive first, so the attempt is reviewable and can be re-attempted.

## Offline review

`archive_generation()` stores a self-contained bundle per generation: only
the role versions the current timestamp actually binds together, plus the
target bytes. Retired bytes are additionally preserved in a
`retired-vault/` under their original paths and copied into later archives,
so an old download can always be hash-checked against the `last_known_hashes`
in the signed retirement record — with no network access.

The demo's offline audit re-derives the whole trust chain from each archived
root, verifies all role signatures, checks the timestamp→snapshot and
snapshot→targets version bindings, and re-hashes every target (including the
retired one).

## Running

The exercise needs no network and no listening port; the Updater talks to
local files through `LocalFetcher`.

```bash
python -m examples.retirement_repo.retirement_demo --repo-dir retirement-demo-repo
```

It prints, for each of the three generations, the client-observed targets and
the offline audit, and fails with a non-zero exit code if any expectation is
violated.

Generations exercised:

1. `gen1-initial` — both download items installable.
2. `gen2-interrupted` — retirement staged, timestamp withheld; the client
   still sees generation 1.
3. `gen3-retired` — approved retirement published; the legacy target is gone,
   the current target stays installable, and the signed record explains the
   change.

### Crypto backend note

Signing requires `pyca/cryptography` (or another `securesystemslib` crypto
backend). If the active virtualenv only has the pure-Python packages, run the
demo with an interpreter that provides the backend while reusing the local
`tuf`/`securesystemslib` sources via `PYTHONPATH`.
