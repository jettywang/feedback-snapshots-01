# Initial workspace

Upstream commit 865e68107f5694a258622bed790935db8b7acb55.

The commands below exercise the upstream library with a small temporary input.

Use the installed Ruby 3.3 gems. Exact versions are listed in `.feedback/gems.lock.txt`.

For live tracing or service cutover, see `.feedback/LAB.md`.

```sh
bash .feedback/ruby-env.sh .feedback/smoke.rb
```

## Device-group cutover with identity-fenced association cleanup (FB-20261209-SS-T18)

The migration moves device groups between two independently numbered
PostgreSQL stores: numeric group/association ids collide across the cutover,
so a delayed old-store cleanup that deletes by numeric id removes the new
store's same-numbered association. The delivered safety mechanism is the
`identity_cutover` Sequel plugin and `Sequel::Plugins::IdentityCutover::Store`
in `lib/sequel/plugins/identity_cutover.rb`:

- associations are scoped by stable business identity (`group_biz_key` +
  `device_serial`) plus a monotonic fence `epoch`; a delayed cleanup only
  deletes the row still carrying the observed fence, so colliding new
  associations and re-created newer associations survive;
- confirmed group deletions are recorded in a `group_tombstones` table keyed
  by `biz_key`; guarded creation/regroup reject tombstoned groups and
  tombstones are synchronized both ways across cutover and rollback;
- `Store` routes every operation through the `:old`/`:new` servers of one
  sharded `Sequel::Database` and provides the cutover-state switch and the
  terminal ownership/deletion audit.

The end-to-end drill `.feedback/device_group_cutover_drill.rb`
(`.feedback/cutover_drill.rb` is the conventional entry alias) seeds the
collision world, keeps concurrent healthy writers and regroup workers running
on both stores, performs the cutover and the rollback, replays the delayed
old cleanup and the legacy numeric hazard control, verifies tombstone
non-resurrection on both sides, and reports zero healthy-write failures with
the concurrent P99 latency against the 80 ms budget. It prints
`GROUP_CUTOVER_DRILL_OK` and exits 0 only when every check passes.

Run it against the two lab PostgreSQL endpoints:

```sh
python3 .feedback/lab.py --seconds 180 -- \
  bash -lc 'cd /work && ruby -I lib .feedback/cutover_drill.rb'
```

It also runs against two PGlite/PostgreSQL wire endpoints by setting
`LAB_OLD_HOST`/`LAB_OLD_PORT` and `LAB_NEW_HOST`/`LAB_NEW_PORT` (the review
harness's `with_pglite.mjs` sets exactly those variables). The scenario is
implemented as `DeviceGroupCutoverDrill.run(db, ...)` so the identical
orchestration is covered by `spec/extensions/identity_cutover_spec.rb` on
sharded SQLite:

```sh
bash .feedback/ruby-env.sh spec/extensions/identity_cutover_spec.rb
```
