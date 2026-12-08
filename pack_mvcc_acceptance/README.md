# FileStorage pack / MVCC crash-recovery acceptance harness

This directory is a self-contained, executable acceptance test for the
behaviour requested of a ZODB `FileStorage` backend that serves historical
views to investigators while it is being packed:

* an old snapshot must stay readable **to the end** while storage is tidied;
* new writes keep advancing;
* a brand-new reader always sees the authoritative current content;
* a process that dies at the pack file switch is recoverable with no lost or
  phantom acknowledged data;
* expired history is reclaimed with a bounded on-disk footprint;
* write latency while packing stays within budget.

## What it exercises

`controller.py` orchestrates real OS processes (one worker at a time, because
`FileStorage` allows a single read-write opener) through this sequence:

1. **Build** – versioned investigation documents plus a protected snapshot TID
   and a later retention boundary, each placed in its own whole second.
2. **Two writers** (`alpha`, `beta`) advance the current state, appending every
   acknowledged counter value to a confirmation ledger (`ledger.jsonl`).
3. **Pack #1** stops exactly at the retention boundary, so the protected
   snapshot and every revision a reader needs to finish it remain on disk.
4. **More writes**, then **pack #2** converges expired history. The worker is
   killed with `SIGKILL` at the pack's point of no return: the live `data.fs`
   has just been renamed to `data.fs.old`, but `data.fs.pack` has not yet been
   promoted. There is no Python cleanup on the way out.
5. **Recovery** removes the un-promoted `.pack` file, restores the retained
   `.old` image as `data.fs`, drops the stale `.index`, and reopens.
6. **Assertions** verify current-vs-ledger equality, protected-history
   readability, expired-history reclamation, disk footprint, and write P99.

## Run it

```sh
.venv/bin/python pack_mvcc_acceptance/controller.py
```

Each run creates a fresh directory under `$TMPDIR` (printed at the top and
retained afterwards) and writes a machine-readable `report.json` there.
A successful run ends with `all 9 acceptance checks passed` and exit code 0.

## Acceptance criteria and how they map to the checks

| Requirement | Check |
| --- | --- |
| Reopened current value equals the confirmation record | `reopened current value equals confirmation ledger` |
| Protected history independently readable to end | `protected history independently readable to end` |
| Recover from an abnormal exit at the second pack switch | `worker died by signal ...` and `crash left data.fs missing, .old and .pack present` |
| Expired history converges away | `expired unreachable revision converged away`, `expired history reclaimed ...` |
| On-disk growth after convergence < 32 MiB | `converged data.fs growth under 32 MiB` |
| New readers get authoritative current content | `new readers still get authoritative current content` |
| Write P99 overhead while packing <= 30% | `write P99 during pack <= 30% above no-pack baseline` |

## Two non-obvious ZODB facts the harness is built around

1. **Pack time is whole-second granularity.** `FileStorage.pack` reconstructs
   its stop TID with `TimeStamp(*time.gmtime(t) ...)`, truncating sub-second
   precision. When several transactions share a second, a stop time derived
   from a raw TID's float conversion can land *before* the intended boundary
   and delete protected revisions. The build step therefore puts each landmark
   in a dedicated second (`worker.wait_next_second`) and stores the boundary as
   an epoch second, which the pack stop time matches exactly.
2. **A pack to the current time collects every non-current revision.** Only
   the reachable-at-stop-time versions survive; even a still-live object's
   older revisions are removed. The harness models "expired history" with an
   `EphemeralRecord` whose protected revision becomes unreachable once it is
   replaced, and observes its removal through `storage.loadBefore` revision
   walks. Protected-window readability is asserted *before* convergence
   (phases 3 and 5), which is the window in which retention is promised.

## Why the latency metric uses median-of-trials P99

Commits on this small database take well under a millisecond, so a single OS
scheduling hiccup or the one-off pack file-switch lock hold (visible as the
reported `worst max`, sometimes hundreds of milliseconds under contention) can
dominate a single trial's P99 and make a 30% *relative* budget flaky. Each
measurement therefore takes 3000 commits (the sub-1% switch event falls
outside P99) and repeats the quiescent-vs-concurrent comparison three times,
reporting the **median** trial overhead while still printing every raw trial
and the worst absolute maximum for transparency.
