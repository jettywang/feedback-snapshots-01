#!/bin/sh
# Reproducibly build the two ordinary fat samples and the order-swapped twin.
# Requires: clang, lipo, codesign (macOS). All scratch data goes to $TMPDIR.
set -eu
HERE="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

cat > "$WORK/hello.c" <<'EOF'
#include <stdio.h>
int main(void) { printf("hello\n"); return 0; }
EOF

clang -arch arm64  -o "$WORK/hello.arm64"  "$WORK/hello.c"   # linker adhoc-signed by default
clang -arch x86_64 -o "$WORK/hello.x86_64" "$WORK/hello.c"   # unsigned
cp "$WORK/hello.x86_64" "$WORK/hello.x86_64.signed"
codesign -s - -f "$WORK/hello.x86_64.signed"                 # explicit adhoc signature

# Sample A: opposite per-arch conclusions (arm64 adhoc-signed, x86_64 unsigned)
lipo -create "$WORK/hello.arm64" "$WORK/hello.x86_64" \
  -output "$HERE/samples/sampleA-fat-opposite.bin"
# Sample B: both slices signed
lipo -create "$WORK/hello.arm64" "$WORK/hello.x86_64.signed" \
  -output "$HERE/samples/sampleB-fat-bothsigned.bin"

# Physically order-swapped twin of A (arm64 slice placed first), packed with ruby-macho.
WORK="$WORK" HERE="$HERE" ruby -I"$HERE/../lib" <<'RUBY'
require "macho"
work, here = ENV.fetch("WORK"), ENV.fetch("HERE")
paths = [File.join(work, "hello.arm64"), File.join(work, "hello.x86_64")]
slices = paths.map do |p|
  m = MachO::MachOFile.new(p)
  { cpu: m.header.cputype, sub: m.header.cpusubtype, align: m.segment_alignment, data: File.binread(p) }
end
header_size = 8 + (20 * slices.size)
off = header_size
slices.each { |s| a = 2 ** s[:align]; off = (off + a - 1) / a * a; s[:fo] = off; off += s[:data].bytesize }
bin = [MachO::Headers::FAT_MAGIC, slices.size].pack("N2")
slices.each { |s| bin << [s[:cpu], s[:sub], s[:fo], s[:data].bytesize, s[:align]].pack("N5") }
cursor = header_size
body = +"".b
slices.each { |s| body << ("\x00".b * (s[:fo] - cursor)) << s[:data]; cursor = s[:fo] + s[:data].bytesize }
File.binwrite(File.join(here, "samples", "sampleA-fat-opposite-reorder.bin"), bin + body)
RUBY

chmod +x "$HERE/samples"/*.bin
echo "Built samples in $HERE/samples"
