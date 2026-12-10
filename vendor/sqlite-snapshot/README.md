# SQLite snapshot bridge

`Sequel::SQLite::SnapshotPager` needs the SQLite snapshot C API
(`sqlite3_snapshot_get` / `sqlite3_snapshot_open`) to reopen the exact
WAL transaction view that published earlier pages after a process restart.
The `sqlite3` Ruby gem (2.10.x) does not expose these functions and its
statically linked SQLite symbols are hidden from `dlsym`.

`libw38sqlite.dylib` is a prebuilt bridge (arm64 macOS, SQLite 3.54.1
amalgamation, `SQLITE_ENABLE_SNAPSHOT=1`) that the pager loads through
`fiddle`. The Ruby loader also accepts `SEQUEL_W38_SNAPSHOT_BRIDGE` or a
system `libsqlite3` whose snapshot API is functional (it runs a capability
probe). Rebuild with `./build_bridge.sh` and an amalgamation directory
containing `sqlite3.c` (e.g. the SQLite amalgamation or the one vendored by
APSW). When no functional bridge is available the pager still pins one
snapshot for the lifetime of a run via its read transaction, but a resumed
run cannot restore a cross-process view and returns the explicit
`:view_expired` terminal state with the last confirmed position.
