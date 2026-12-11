# Dual-write cutover: stale lock releases crossing to the new database

Incident report (translated):

> Que releases the lock from another stage after a job finishes. As the old
> database was nearing exit, a completion receipt had already appeared while
> the release was still queued. After the switchover, the same-numbered lock
> on the new database suddenly disappeared, and two clients then both saw
> execution success.

## Root cause

Que's architecture (see `lib/que/locker.rb` in this repository): a **Worker**
finishes a job and emits a completion receipt; a **separate component** (the
Locker's release loop, fed by the `ResultQueue`) returns the PostgreSQL
advisory lock later, asynchronously. Between those two events the release
sits in a queue.

`pg_advisory_unlock(id)` takes only a lock id and releases whatever lock with
that id the **current session** holds. If the process is re-pointed to the
new database while a release is still queued (dual-write cutover or rollback
window), this happens:

1. Client A locks job `N` on the **old** database; its worker runs it.
2. The worker finishes: the completion receipt is committed on the old side,
   but the release is still queued.
3. Cutover: A's connection is re-pointed to the **new** database. The old
   session (and its locks) is gone.
4. A's poller finds the dual-written job `N` on the new side, locks it
   there, and a second execution starts.
5. The release loop drains the **stale** queued release:
   `pg_advisory_unlock(N)` runs on the new session and drops the lock that
   protects the in-flight execution — the same-numbered lock on the new
   database disappears.
6. Client B polls the new database, takes lock `N` as well, and both clients
   execute the job concurrently and commit success.

## Fix

Fencing-token discipline in `lab/lock_manager.rb` (`LabLock::LockManager`,
`mode: :fixed`):

- **Epochs.** Every (re)attach to a database starts a new epoch. Locks are
  recorded as `job_id => epoch`.
- **Tokens on receipts.** Every lock acquisition hands a fencing token (the
  epoch) to the worker along with the job; the completion receipt carries
  the token back to the release loop.
- **Validated releases.** The release loop only issues
  `pg_advisory_unlock()` when the receipt's token matches the current lock
  table entry. Stale receipts and late releases from a previous epoch are
  discarded — they never touch the new side's locks.
- **Drop on re-point.** Attaching to another database drops every queued
  release from previous epochs (those locks died with the old session
  anyway).
- **Routed completions.** The completion receipt is committed on the
  database that owns the task and mirrored to the other side, so actual
  completions and resource releases each correspond to the real database
  and task, and the new side's poller skips jobs already completed on the
  old side.
- **Drain before flip.** The cutover coordinator stops new pickups, waits
  for in-flight work, bulk-syncs completion state to the new primary, and
  only then flips — so a completion can never be "in flight" across the
  switch.

## Files

- `lab/lock_manager.rb` — the lock manager, `:vulnerable` and `:fixed` modes.
- `lab/reproduce.rb` — deterministic, scripted reproduction of the incident
  timeline, then the same timeline with the fix (three protections checked).
- `lab/verify.rb` — full acceptance harness (see below).

## Running

Inside the lab container:

```bash
ruby lab/reproduce.rb                 # incident + fix, ~1 s
python3 .lab/lab.py --peers 2 --seconds 150 -- ruby lab/verify.rb
```

`verify.rb` runs the whole window on the two independent PostgreSQL
instances (`LAB_OLD_HOST`, `LAB_NEW_HOST`):

- peer 0 (the system): job producer dual-writing both databases, two worker
  clients with fixed lock managers, the cutover/rollback coordinator, and a
  health endpoint;
- peer 1 (the external production container): normal commits against the
  current primary and health probes, non-stop for the whole window.

Timeline: cutover old→new at t=10 s, rollback new→old at t=22 s, stop at
t=34 s, then acceptance checks.

## Acceptance criteria (all verified by `lab/verify.rb`)

- Both PostgreSQL instances and the external production container keep
  running through the dual-write switchover **and** the rollback window;
  normal commits: **zero failures**.
- Actual completions and resource releases correspond to the real database
  and task; stale receipts and late releases never seize the new side's
  locks (no job executed twice; completion state consistent on both sides).
- Health request P99 < 200 ms (measured locally and from the external
  container).
- No advisory locks held anywhere after stabilization.

The machine-readable report is written to `.lab/verify_report.json`
(peer 0) and `.lab/external_report.json` (peer 1).
