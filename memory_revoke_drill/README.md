# Memory channel eligibility drill

This drill exercises `MemoryObjectReceiveStream.revoke()` on both supported backends
and records what actually happened, rather than asserting a fixed expected output only.
It backs the behaviour change in `src/anyio/streams/memory.py`.

## Running

```sh
memory_revoke_drill/run_all.sh
```

Each backend writes `results/<backend>.json` (observations) and
`results/<backend>.err.txt` (should contain only `OK`). The script exits non-zero if
any assertion fails, so a silent pass is a real pass on that backend.

To run a single backend directly:

```sh
.venv/bin/python memory_revoke_drill/drill.py asyncio
.venv/bin/python memory_revoke_drill/drill.py trio
```

## What each scenario proves

### `parked_send_and_revoke`

1. The buffer is filled with one item, then a sending task is parked on `send()`.
   Statistics show `buffer_used=1` and `tasks_waiting_send=1`.
2. The standby receive clone is revoked. The buffered item is untouched
   (`buffer_used=1`), the parked sender stays parked (`tasks_waiting_send=1`), and
   `open_receive_streams` drops from 2 to 1.
3. The eligible clone resumes reading. It receives `buffered` first; that frees a
   slot, the parked sender is resumed and sends `queued`, which becomes the next
   buffered item. The second read returns `queued`.
4. `buffer_used` returns to 0. The recorded event order shows the primary clone
   received both items and the sender completed exactly once.

### `waiting_clone_revoked`

A clone already parked in `receive()` is revoked. The waiting task is woken with
`ClosedResourceError` (`outcome=closed`), its `tasks_waiting_receive` entry is
removed, and the remaining clone still receives the item the sender delivers.

### `revoke_all_releases_sender`

Two clones are revoked while a send is parked. Revoking the first leaves
`tasks_waiting_send=1`; revoking the last releases it with `BrokenResourceError`, and
the buffered item is still present (`buffer_used=1`). Nothing was silently dropped.

### `plain_clone_control`

An ordinary cloned pair with no revocation still distributes the two sent items, one
to each eligible clone, in the original send order. This is the "normal clone
unaffected" control path.

## Decision table

| Observation                     | Expected after one revoke        |
|---------------------------------|----------------------------------|
| Buffered item ownership         | stays with the remaining clone   |
| `current_buffer_used`           | unchanged by `revoke()`          |
| `open_receive_streams`          | decremented by one               |
| Waiting receive on revoked clone| woken with `ClosedResourceError` |
| Parked sender                   | stays parked if a clone remains  |
| Last clone revoked              | parked sender -> `BrokenResourceError` |
| Send order of remaining items   | preserved (`buffered` then `queued`) |
| Plain cloned pair (control)     | unchanged behaviour              |
