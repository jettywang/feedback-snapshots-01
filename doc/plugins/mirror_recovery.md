---
title: Mirror Recovery
---

The [`mirror_recovery`][mirror-recovery] plugin adds recoverable,
version-fenced asynchronous mirror state on top of the [`mirroring`][mirroring]
plugin. Where `mirroring` replicates an upload immediately (or hands the
`UploadedFile` to a background block), `mirror_recovery` records one durable
mirror task per primary upload and confirms each backup target independently.

The core safety property is that every target confirmation is bound to the
identity of the exact source bytes the task was created for (SHA-256 digest
plus size). A retry only visits targets that are not yet confirmed, and before
writing it re-reads the source location. If the same location was reused for
a new version, the old task is fenced: it writes nothing to the mirrors and
its report names the current version that must be republished as a new task.

## Setup

Load `mirroring` first (it owns the target registry), then
`mirror_recovery`:

```rb
Shrine.plugin :mirroring, mirror: {
  store: [:backup_a, :backup_b]
}, delete: false

Shrine.plugin :mirror_recovery, state_file: "tmp/shrine-mirror-state.json"
```

The plugin registers the mirroring upload block, so each upload to `:store`
automatically enqueues a task pinned to the bytes currently at that location.
No mirror I/O happens during the web request.

## Running the background worker

Drive the worker from your background job, cron, or a recurring task:

```rb
# In the same process the configured coordinator is available:
Shrine.mirror_recovery.run_once

# In a separate worker process, reload the persisted state:
store = Shrine::Mirror::JsonStateStore.new("tmp/shrine-mirror-state.json")
Shrine::Mirror::Coordinator.new(Shrine, store).run_once
```

Each `run_once` processes every open task. For each task it:

1. Reads the current source bytes and fingerprints them.
2. Fences the task if the fingerprint differs from the pinned version.
3. For every target whose state is not `succeeded`, opens a fresh source
   stream, uploads through Shrine, counts the bytes, and reads the target
   back to verify the checksum before writing a receipt.

A target that fails mid-write stays `failed` with an incremented `attempts`
counter and is retried on the next run. A `succeeded` target is never uploaded
again by that task.

## State and receipts

Each task serializes to plain JSON-compatible data:

- `source_version`: `{ algorithm, digest, size }` of the pinned source.
- `targets.<storage>`: `status` (`pending`/`succeeded`/`failed`), `attempts`,
  `last_error`, and a `receipt` with `checksum`, `bytes_written` and
  `confirmed_at`.
- `status`: `open`, `complete`, or `stale` (fenced).
- `fence`: the pinned versus current version at the time of fencing.

The default `Shrine::Mirror::StateStore` keeps state in memory.
`Shrine::Mirror::JsonStateStore` (`state_file:`) writes atomically and can be
reloaded after a process restart. Any custom store implementing
`#save_task(task)`, `#fetch(id)` and `#tasks` can be passed via
`state_store:`.

## Source version reuse (fencing)

When a retry finds that the source key now serves different bytes, the old
task is marked `stale` and produces a notice such as:

```text
Mirror task mirror-... is fenced: source store://uploads/photo.bin was pinned
to sha256:aaa... (474 bytes) at enqueue, but the location now reads
sha256:bbb... (486 bytes). Previously committed receipts stay bound to the
pinned version: backup_a=sha256:aaa.... The stale task performs no mirror
writes and must not overwrite those backups. Republish the current source
version sha256:bbb... as a new mirror task for store://uploads/photo.bin.
```

Act on the report by enqueueing a fresh task for the current source version:

```rb
coordinator = Shrine.mirror_recovery
coordinator.enqueue_current(source_storage_key: :store, location: "uploads/photo.bin")
coordinator.run_once
```

The new task is pinned to `sha256:bbb...` and mirrors that coherent version to
every target; the old task's receipts remain a historical record of the
version it actually committed.

## Verified scenario

`examples/mirror_recovery_scenario.rb` runs the full acceptance simulation
with two audited in-memory mirrors (one succeeds, the other fails mid-write,
then the same primary key is replaced before retry) and prints per-target
bytes read/written, attempt counts and receipts, plus a second world where an
unchanged source retry fills only the missing target. It writes
`tmp/mirror-recovery-evidence.json` and exits non-zero if any check fails:

```sh
ruby examples/mirror_recovery_scenario.rb
```

The same semantics are covered by `test/plugin/mirror_recovery_test.rb`.

[mirroring]: https://shrinerb.com/docs/plugins/mirroring
[mirror-recovery]: https://shrinerb.com/docs/plugins/mirror_recovery
