# Pricing read-dependency demo

A pricing transaction reads a *rule* from its connection cache and writes
only a *stats* object derived from it.  If another transaction changes the
rule in between, the stats write is stale.  `Connection.readCurrent` on the
rule is what turns that into a commit-time conflict instead of a silently
inconsistent database.

Run the terminal walk-through against a real `FileStorage`:

```sh
.venv/bin/python demo/pricing_read_dependency.py [workdir]
```

It prints, for two interleavings, the begin / read / commit-or-conflict
timeline of the two transactions, a safe control that depends only on an
unrelated object, the independent-reopen comparison (rule, stats, log tail,
readable serials), and the guarded-vs-plain throughput ratio.

- `crash` — a third transaction dies after its log page was written
  (`tpc_vote`) but before `tpc_finish`; reopening truncates the tail.
- `pack` — compaction runs while the pricing transaction still holds the
  snapshot its derived value depends on.

The executable assertions live in
`src/ZODB/tests/test_read_current_dependency.py`; run them with either
`pytest` or `python -m unittest`.
