#!/bin/bash
# Second, tool-independent byte cross-check: dd extraction + shasum + cmp,
# plus read-only inspection with file/lipo/otool/codesign.
# No Mach-O artifact is ever executed. codesign is used only to read/verify
# embedded signatures (static verification), never to run the samples.
set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
ART="$ROOT/artifacts"
EVID="$ROOT/evidence"
SLICES="$EVID/slices"
mkdir -p "$SLICES"

OUT="$EVID/byte_checks.txt"
: > "$OUT"
log() { echo "$@" | tee -a "$OUT"; }

sha_range() { # file offset length label
  local file="$1" off="$2" len="$3" label="$4"
  dd if="$file" bs=1 skip="$off" count="$len" 2>/dev/null | shasum -a 256 | awk -v l="$label" '{print l"  "$1}' | tee -a "$OUT"
}

log "=============================================================="
log "1) Whole-artifact SHA-256 (independent shasum read)"
log "=============================================================="
find "$ART" -type f -name '*.bin' | sort | while read -r f; do
  shasum -a 256 "$f" | tee -a "$OUT"
done

log ""
log "=============================================================="
log "2) Slice extraction with dd at the declared fat ranges"
log "   ranges come from the fat_arch records parsed by the"
log "   independent Python verifier and by ruby-macho (agree)"
log "=============================================================="

T_ORIG="$ART/thin-arm64/original/hello_arm64_original.bin"
T_MOD="$ART/thin-arm64/modified/hello_arm64_loadrecord.bin"
FL_ORIG="$ART/fat-layout/original/hello_fat_original.bin"
FL_MOD="$ART/fat-layout/modified/hello_fat_layout_only.bin"
FM_ORIG="$ART/fat-loadmod/original/hello_fat_original.bin"
FM_MOD="$ART/fat-loadmod/modified/hello_fat_arm64_loadrecord.bin"

# thin = whole file (single slice)
cp "$T_ORIG" "$SLICES/thin-arm64-orig.slice"
cp "$T_MOD"  "$SLICES/thin-arm64-mod.slice"
sha_range "$T_ORIG" 0 33584 "thin-arm64-orig(whole)"
sha_range "$T_MOD"  0 33584 "thin-arm64-mod(whole) "

# fat-layout original: x86_64@4096 len8816 ; arm64@16384 len33584
dd if="$FL_ORIG" bs=1 skip=4096  count=8816  of="$SLICES/layout-orig-x86_64.slice" 2>/dev/null
dd if="$FL_ORIG" bs=1 skip=16384 count=33584 of="$SLICES/layout-orig-arm64.slice" 2>/dev/null
# fat-layout modified (relayout): arm64@16384 len33584 ; x86_64@65536 len8816
dd if="$FL_MOD" bs=1 skip=16384 count=33584 of="$SLICES/layout-mod-arm64.slice" 2>/dev/null
dd if="$FL_MOD" bs=1 skip=65536 count=8816  of="$SLICES/layout-mod-x86_64.slice" 2>/dev/null
# fat-loadmod pair: unchanged ranges in both files
dd if="$FM_ORIG" bs=1 skip=4096  count=8816  of="$SLICES/loadmod-orig-x86_64.slice" 2>/dev/null
dd if="$FM_ORIG" bs=1 skip=16384 count=33584 of="$SLICES/loadmod-orig-arm64.slice" 2>/dev/null
dd if="$FM_MOD"  bs=1 skip=4096  count=8816  of="$SLICES/loadmod-mod-x86_64.slice" 2>/dev/null
dd if="$FM_MOD"  bs=1 skip=16384 count=33584 of="$SLICES/loadmod-mod-arm64.slice" 2>/dev/null

log ""
log "-- extracted slice SHA-256 --"
for s in "$SLICES"/*.slice; do shasum -a 256 "$s" | tee -a "$OUT"; done

log ""
log "=============================================================="
log "3) cmp verdicts on extracted slices"
log "=============================================================="
cmp "$SLICES/layout-orig-arm64.slice" "$SLICES/layout-mod-arm64.slice" && log "LAYOUT arm64:   slices byte-identical (relayout only)"
cmp "$SLICES/layout-orig-x86_64.slice" "$SLICES/layout-mod-x86_64.slice" && log "LAYOUT x86_64:  slices byte-identical (relayout only)"
cmp "$SLICES/loadmod-orig-x86_64.slice" "$SLICES/loadmod-mod-x86_64.slice" && log "LOADMOD x86_64: slice byte-identical (untouched arch)"
if cmp -s "$SLICES/loadmod-orig-arm64.slice" "$SLICES/loadmod-mod-arm64.slice"; then
  log "LOADMOD arm64:  unexpectedly identical"
else
  log "LOADMOD arm64:  slices DIFFER (load record modified); differing bytes:"
  cmp -l "$SLICES/loadmod-orig-arm64.slice" "$SLICES/loadmod-mod-arm64.slice" | tee -a "$OUT"
fi
if cmp -s "$SLICES/thin-arm64-orig.slice" "$SLICES/thin-arm64-mod.slice"; then
  log "THIN arm64:     unexpectedly identical"
else
  log "THIN arm64:     slices DIFFER (load record modified); differing bytes (1-based):"
  cmp -l "$SLICES/thin-arm64-orig.slice" "$SLICES/thin-arm64-mod.slice" | tee -a "$OUT"
fi

log ""
log "=============================================================="
log "4) file(1) identification"
log "=============================================================="
find "$ART" -type f -name '*.bin' | sort | while read -r f; do file "$f" | tee -a "$OUT"; done

log ""
log "=============================================================="
log "5) lipo -detailed_info for universal artifacts"
log "=============================================================="
for f in "$FL_ORIG" "$FL_MOD" "$FM_MOD"; do
  log "--- $f"
  lipo -detailed_info "$f" 2>&1 | grep -v xcrun_db | tee -a "$OUT"
done

log ""
log "=============================================================="
log "6) otool -l: load records and signature commands (key lines)"
log "=============================================================="
for f in $(find "$ART" -type f -name '*.bin' | sort); do
  log "--- $f"
  otool -l "$f" 2>/dev/null | grep -E 'cmd LC_(RPATH|CODE_SIGNATURE|UUID|BUILD_VERSION|LOAD_DYLIB)|path |dataoff|datasize|uuid ' | tee -a "$OUT"
done

log ""
log "=============================================================="
log "7) codesign static inspection and verification (no execution)"
log "=============================================================="
CSOUT="$EVID/codesign_checks.txt"
: > "$CSOUT"
for f in $(find "$ART" -type f -name '*.bin' | sort); do
  {
    echo "=============================================================="
    echo "### $f"
    echo "--- codesign -dvvv ---"
    /usr/bin/codesign -dvvv "$f" 2>&1
    echo "codesign -dvvv exit=$?"
    echo "--- codesign --verify --strict --verbose=2 ---"
    /usr/bin/codesign --verify --strict --verbose=2 "$f" 2>&1
    echo "codesign verify exit=$?"
  } | tee -a "$CSOUT"
done

log ""
log "byte checks complete -> $OUT ; codesign output -> $CSOUT"
