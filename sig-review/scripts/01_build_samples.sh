#!/bin/bash
# Reproducibly synthesize thin (arm64, x86_64) and universal Mach-O samples.
# Compile/link only; the produced Mach-O files are never executed.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
SRC="$ROOT/src/hello.c"
BUILD="$ROOT/build"
mkdir -p "$BUILD"

# The LC_RPATH record is the "approved load record" exercised by scenario B.
APPROVED_RPATH="/opt/approved/loader"

echo "[build] clang arm64 (native)"
clang -std=c11 -O0 -arch arm64 -Wall -Wextra \
  -Wl,-rpath,"$APPROVED_RPATH" \
  "$SRC" -o "$BUILD/hello-arm64"

echo "[build] clang x86_64 (cross target, compiled but not run)"
clang -std=c11 -O0 -arch x86_64 -Wall -Wextra \
  -Wl,-rpath,"$APPROVED_RPATH" \
  "$SRC" -o "$BUILD/hello-x86_64"

echo "[build] lipo universal (arm64 first, x86_64 second)"
lipo -create "$BUILD/hello-arm64" "$BUILD/hello-x86_64" -output "$BUILD/hello-fat"

echo "[build] done"
file "$BUILD/hello-arm64" "$BUILD/hello-x86_64" "$BUILD/hello-fat"
shasum -a 256 "$BUILD/hello-arm64" "$BUILD/hello-x86_64" "$BUILD/hello-fat"
