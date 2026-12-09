# Initial workspace

Upstream commit 865e68107f5694a258622bed790935db8b7acb55.

The commands below exercise the upstream library with a small temporary input.

Use the installed Ruby 3.3 gems. Exact versions are listed in `.feedback/gems.lock.txt`.

For live tracing or service cutover, see `.feedback/LAB.md`.

```sh
bash .feedback/ruby-env.sh .feedback/smoke.rb
```

## Lock-generation cutover drill

`optimistic_locking` now supports `:lock_generation_column`, so an update or
delete is accepted only when both `lock_version` and the logical generation
that the object read still match the row.  This prevents same-version rows
copied between independent shards from overwriting current data.

`cutover_drill.rb` exercises this against the two PostgreSQL shards from
`.feedback/LAB.md` (old and new authority), measuring write-back P99 and
reconciling generations after switchback:

```sh
python3 .feedback/lab.py -- bash -lc 'cd /work && ruby -I lib .feedback/cutover_drill.rb'
```
