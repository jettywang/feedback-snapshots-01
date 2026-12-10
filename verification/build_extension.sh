#!/usr/bin/env bash
# Build the sqlite3 native extension against the system SQLite and install the
# bundle next to the Ruby sources so `ruby -Ilib` (and .feedback/ruby-env.sh)
# loads the patched C code instead of a previously installed gem bundle.
#
# The offline task environment has no cached sqlite-autoconf tarball, so the
# default mini_portile packaged build (which downloads SQLite 3.54.x) is not
# available; macOS ships SQLite 3.51 with SQLITE_BUSY_SNAPSHOT support.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
ruby_bin="${RUBY:-ruby}"

cd "$root/ext/sqlite3"
"$ruby_bin" extconf.rb --enable-system-libraries
make -j"$(sysctl -n hw.ncpu 2>/dev/null || echo 4)"
cp sqlite3_native.bundle "$root/lib/sqlite3/sqlite3_native.bundle"
echo "installed $root/lib/sqlite3/sqlite3_native.bundle"
