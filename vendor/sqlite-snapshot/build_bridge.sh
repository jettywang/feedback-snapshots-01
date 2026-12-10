#!/usr/bin/env bash
# Build the SQLite snapshot bridge used by Sequel::SQLite::SnapshotPager.
#
# The ruby-sqlite3 gem does not bind sqlite3_snapshot_get/open and hides
# the symbols of the SQLite amalgamation it statically compiles. This bridge
# is a shared library built from the pristine SQLite amalgamation with the
# snapshot API enabled; Fiddle resolves sqlite3_* symbols from it.
#
# Usage: SQLITE_AMALGAMATION_DIR=/path/with/sqlite3.c ./build_bridge.sh
# On macOS the output is libw38sqlite.dylib; on Linux libw38sqlite.so.
set -euo pipefail
dir="$(cd "$(dirname "$0")" && pwd)"
src="${SQLITE_AMALGAMATION_DIR:-$dir}"
cc="${CC:-cc}"
if [[ "$(uname -s)" == Darwin ]]; then
  out="$dir/libw38sqlite.dylib"
  "$cc" -O2 -fPIC -shared -DSQLITE_ENABLE_SNAPSHOT=1 \
    -DSQLITE_DEFAULT_WAL_SYNCHRONOUS=1 -DSQLITE_USE_URI=1 \
    "$src/sqlite3.c" -o "$out" -lz
else
  out="$dir/libw38sqlite.so"
  "$cc" -O2 -fPIC -shared -fvisibility=default -DSQLITE_ENABLE_SNAPSHOT=1 \
    -DSQLITE_DEFAULT_WAL_SYNCHRONOUS=1 -DSQLITE_USE_URI=1 \
    "$src/sqlite3.c" -o "$out" -ldl -lpthread -lm
fi
echo "built $out"
