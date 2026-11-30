#!/bin/bash
#
# Minimal, self-contained MachOStandalone release-boundary drill.
# Everything lives under $TMPDIR; nothing in this repo is modified.
#
# Demonstrates:
#   1. versioned framework + dylib copy into Contents/Frameworks
#   2. load-command rewrite to @executable_path (system paths untouched)
#   3. ad-hoc approval (codesign) invalidated by rewrite, restored by re-sign
#   4. excludes[] preserving an old framework/approval (path not rewritten)
#   5. mtime-based mergecopy reuse, and stale-residue vs. real artifact split
#
# Re-run:  bash scripts/standalone_release_drill.sh
# Clean:   rm -rf "$TMPDIR/ms-release-drill"
#
set -euo pipefail

ROOT="$TMPDIR/ms-release-drill"
V="$ROOT/vendor"; APP="$ROOT/app/Demo.app"; DEST="$APP/Contents/Frameworks"
rm -rf "$ROOT"
mkdir -p "$V" "$APP/Contents/MacOS" "$DEST" "$ROOT/legacy"
PY="$(cd "$(dirname "$0")/.." && pwd)/.venv/bin/python"
[ -x "$PY" ] || PY=python3

banner(){ printf '\n========== %s ==========\n' "$1"; }

# --- 1. inputs: versioned framework (Versions/A), a dylib, a legacy dylib ---
mkdir -p "$V/Foo.framework/Versions/A/Resources"
printf 'int foo_add(int a,int b){return a+b;}\n' > "$V/foo_src.c"
clang -dynamiclib -arch arm64 "$V/foo_src.c" \
  -install_name "$V/Foo.framework/Versions/A/Foo" \
  -o "$V/Foo.framework/Versions/A/Foo"
PLIST="$V/Foo.framework/Versions/A/Resources/Info.plist"
plutil -create binary1 "$PLIST"
plutil -insert CFBundleIdentifier        -string com.demo.foo "$PLIST"
plutil -insert CFBundleName              -string Foo         "$PLIST"
plutil -insert CFBundleShortVersionString -string 1.0        "$PLIST"
plutil -insert CFBundleExecutable        -string Foo         "$PLIST"
plutil -insert CFBundlePackageType       -string FMWK        "$PLIST"
plutil -convert xml1 "$PLIST"
ln -s A "$V/Foo.framework/Versions/Current"
ln -s Versions/Current/Foo "$V/Foo.framework/Foo"
ln -s Versions/Current/Resources "$V/Foo.framework/Resources"

printf 'int dep_mul(int a,int b){return a*b;}\n' > "$V/dep_src.c"
clang -dynamiclib -arch arm64 "$V/dep_src.c" -install_name "$V/libdep.dylib" -o "$V/libdep.dylib"

# old framework/approval kept outside the bundle, referenced by absolute path
printf 'int keep(void){return 9;}\n' > "$V/keep_src.c"
clang -dynamiclib -arch arm64 "$V/keep_src.c" -install_name "$ROOT/legacy/libkeep.dylib" -o "$ROOT/legacy/libkeep.dylib"

printf '#include <stdio.h>\nextern int foo_add(int,int);\nextern int dep_mul(int,int);\nextern int keep(void);\nint main(void){printf("%%d %%d %%d\\n",foo_add(1,2),dep_mul(3,4),keep());return 0;}\n' > "$V/app_src.c"
clang -arch arm64 "$V/app_src.c" -F"$V" -framework Foo "$V/libdep.dylib" "$ROOT/legacy/libkeep.dylib" \
  -framework CoreFoundation -o "$APP/Contents/MacOS/Demo"

# --- 2. original (old) approval ---
banner "ad-hoc sign inputs (old approval)"
codesign --sign - "$V/libdep.dylib"
codesign --sign - "$V/Foo.framework"
codesign --sign - "$ROOT/legacy/libkeep.dylib"
codesign --sign - "$APP/Contents/MacOS/Demo"
codesign --verify "$APP/Contents/MacOS/Demo" && echo "before: app signature VALID"

# --- 3. pre-seed a stale residue from an aborted earlier run ---
echo "stale" > "$DEST/STALE_residue.dylib"

# --- 4. run MachOStandalone, excluding the legacy framework ---
banner "MachOStandalone.run() with excludes=[legacy]"
"$PY" - "$APP" "$ROOT/legacy" <<'PYEOF' 2>/dev/null
import sys
from macholib.MachOStandalone import MachOStandalone
app, legacy = sys.argv[1], sys.argv[2]
s = MachOStandalone(app)
s.excludes.append(legacy)          # old approval stays, path not copied/rewritten
produced = s.run()
print("run() produced %d files:" % len(produced))
for f in sorted(produced):
    print("  ", f.replace(app, "<APP>"))
# missing dependency is non-fatal: becomes MissingMachO / locate()->None
ghost = s.mm.load_file("/nonexistent/libghost.dylib")
assert type(ghost).__name__ == "MissingMachO"
assert s.mm.locate("/nonexistent/libghost.dylib") is None
print("missing dependency: MissingMachO, locate()->None (non-fatal) OK")
PYEOF

# --- 5. inspect rewrite + signature invalidation ---
banner "load commands after rewrite"
otool -L "$APP/Contents/MacOS/Demo" 2>/dev/null | sed -n '2,6p'
banner "signature after rewrite (expect invalid on rewritten files)"
for f in "$APP/Contents/MacOS/Demo" "$DEST/libdep.dylib" "$DEST/Foo.framework"; do
  if codesign --verify "$f" 2>/dev/null; then echo "VALID  ${f#$APP/}"; else echo "INVALID ${f#$APP/}"; fi
done

# --- 6. distinguish residue from real artifacts via the run() manifest ---
banner "residue vs. real artifacts"
echo "on disk : $(ls -1 "$DEST" | tr '\n' ' ')"
echo "manifest: run() return set excludes STALE_residue.dylib (see above)"

# --- 7. re-approve: force re-sign nested code bottom-up ---
banner "re-approve attempt WITH stale residue (expect failure)"
codesign --force --sign - "$DEST/libdep.dylib"
codesign --force --sign - "$DEST/Foo.framework"
if codesign --force --sign - "$APP/Contents/MacOS/Demo" 2>"$ROOT/sign.err"; then
  echo "ERROR: expected residue to block bundle signing" >&2; exit 1
else
  echo "blocked as expected: $(cat "$ROOT/sign.err" | tail -1)"
  echo "-> residue is not part of the run() manifest; remove it before re-approval"
fi
rm -f "$DEST/STALE_residue.dylib"

banner "re-approve after removing residue (inner-first)"
codesign --force --sign - "$DEST/libdep.dylib"
codesign --force --sign - "$DEST/Foo.framework"
codesign --force --sign - "$APP/Contents/MacOS/Demo"
codesign --verify --verbose=1 "$APP/Contents/MacOS/Demo" && echo "after: full bundle signature VALID"

# --- 8. idempotent rerun: mtime gate keeps identical bytes/inode ---
banner "idempotent rerun (mergecopy mtime gate)"
BEFORE=$(shasum -a 256 "$DEST/libdep.dylib" | awk '{print $1}')
INODE_BEFORE=$(stat -f %i "$DEST/libdep.dylib")
"$PY" - "$APP" "$ROOT/legacy" <<'PYEOF' 2>/dev/null
import sys
from macholib.MachOStandalone import MachOStandalone
s = MachOStandalone(sys.argv[1]); s.excludes.append(sys.argv[2]); s.run()
PYEOF
AFTER=$(shasum -a 256 "$DEST/libdep.dylib" | awk '{print $1}')
INODE_AFTER=$(stat -f %i "$DEST/libdep.dylib")
[ "$BEFORE" = "$AFTER" ] && [ "$INODE_BEFORE" = "$INODE_AFTER" ] \
  && echo "rerun: same checksum AND inode -> copied file reused, not recopied"

banner "DRILL COMPLETE"
echo "bundle: $APP"
