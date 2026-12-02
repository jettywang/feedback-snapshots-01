#!/bin/bash
# Per-architecture Apple codesign static cross-check (read-only; no execution).
set -u
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
ART="$ROOT/artifacts"
EVID="$ROOT/evidence"
OUT="$EVID/codesign_arch_checks.txt"
: > "$OUT"
for f in \
  "$ART/fat-layout/original/hello_fat_original.bin" \
  "$ART/fat-layout/modified/hello_fat_layout_only.bin" \
  "$ART/fat-loadmod/modified/hello_fat_arm64_loadrecord.bin"; do
  for arch in arm64 x86_64; do
    {
      echo "=== $(basename "$f") --arch $arch : codesign -dvvv ==="
      /usr/bin/codesign -dvvv --arch "$arch" "$f" 2>&1 | grep -E 'Identifier|Format|CodeDirectory|CDHash=|Signature=|error|invalid'
      echo "--- verify --arch $arch ---"
      /usr/bin/codesign --verify --strict --verbose=1 --arch "$arch" "$f" 2>&1
      echo "verify_exit=$?"
    } >> "$OUT"
  done
done
echo "wrote $OUT"
