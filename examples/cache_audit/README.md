# Target cache migration audit

This example audits local target caches after a download service changes its
cache directory. It is intentionally offline: metadata and target bytes are
served by an in-memory `FetcherInterface`, so the run never opens a socket.

Two layouts are inspected:

* **Legacy**: the target path is kept as directories below the cache
  (`stable/pkg.bin` -> `<legacy>/stable/pkg.bin`).
* **Current**: the whole target path is URL-encoded into one filename below
  `Updater.target_dir` (`stable/pkg.bin` -> `<current>/stable%2Fpkg.bin`).

The audit answers two different questions:

1. Which files are *candidates* for a target in each layout (path naming).
2. Which candidate matches the *current* `TargetFile` metadata (content).

Reuse is decided only by calling `Updater.find_cached_target()`, which verifies
length and hashes against current targets metadata. A legacy filename is never
treated as proof of reusable content. Calls without a hit go through
`Updater.download_target()`, so the report reflects the real download entry
point.

## Run the demo

```console
$ python examples/cache_audit/audit
```

The output contains three sections:

* **Reusable entries** — verified matches, either already in the current layout
  or copied from the legacy layout after verification.
* **Entries that need a new download** — stale or missing candidates that were
  downloaded through `Updater.download_target()`.
* **Undetermined cache state at deployment** — local files that cannot be
  attributed to current targets metadata. They are left in place, neither
  reused nor deleted.

The migration before/after comparison shows hits per layout before the audit
and the final state after it. The demo intentionally includes a target whose
content changed while an old file with the same path remains in both layouts,
so a stale file is never mistaken for a match.

## Use it on a deployment cache

`audit_target_cache()` takes an `Updater` that is already refreshed against the
current repository, the list of target paths in scope, and the legacy and
current cache directories. It does not modify the remote repository and only
reads the legacy cache. It copies verified legacy bytes into the current
`target_dir` path so subsequent `find_cached_target()` calls hit directly.
