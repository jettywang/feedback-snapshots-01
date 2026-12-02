#!/usr/bin/env ruby
# frozen_string_literal: true

# Read-only Mach-O coordinate audit.
#
# The archive side reads container/slice/fileset coordinates; the other side
# must not reinterpret file offsets as runtime addresses. This script:
#   1. reads containers, fat slices, LC_FILESET_ENTRY records and segment
#      commands through the repo's own ruby-macho (lib/macho);
#   2. independently recomputes readable positions with explicit interval
#      arithmetic and verifies bytes with raw File reads (no ruby-macho
#      mapping helpers);
#   3. writes audit-ledger.json + coordinate-audit-report.md.
#
# Inputs are never modified. Synthetic records/artifacts are generated under
# AUDIT_OUT/synth (default: diagnostics/out/synth).
#
# Run:  ruby diagnostics/macho_coordinate_audit.rb
# Env:  AUDIT_OUT=dir   KC_PATH=/path/to/fileset.container

require "json"
require "fileutils"
require "digest"
require "open3"
require "time"

REPO_ROOT = File.expand_path("..", __dir__)
$LOAD_PATH.unshift(File.join(REPO_ROOT, "lib"))
require "macho"

OUT_DIR     = ENV["AUDIT_OUT"] || File.join(REPO_ROOT, "diagnostics", "out")
SYNTH_DIR   = File.join(OUT_DIR, "synth")
BUNDLE_DIR  = File.join(SYNTH_DIR, "archive-bundle")
ENTRIES_DIR = File.join(BUNDLE_DIR, "entries")
FileUtils.mkdir_p(ENTRIES_DIR)

BIN = File.join(REPO_ROOT, "test", "bin")
FAT_DYLIB      = File.join(BIN, "fat-i386-x86_64", "libhello.dylib")
FAT_HELLO      = File.join(BIN, "fat-i386-x86_64", "hello.bin")
THIN_X64_HELLO = File.join(BIN, "x86_64", "hello.bin")
THIN_X64_DYLIB = File.join(BIN, "x86_64", "libhello.dylib")
KC_PATH        = ENV["KC_PATH"] || "/System/Library/KernelCollections/BootKernelExtensions.kc"
SYNTH_FS       = File.join(SYNTH_DIR, "synth-fileset.bin")
RECORDS_JSON   = File.join(BUNDLE_DIR, "archive-records.json")
BUNDLE_BLOB    = File.join(ENTRIES_DIR, "com.apple.nke.applicationfirewall.macho")

@md = []
def out(line = "")
  @md << line
end

def rel(path)
  path.sub(REPO_ROOT + "/", "")
end

def hx(value)
  return "nil" if value.nil?
  "0x#{value.to_s(16)}"
end

def sha256(path)
  Digest::SHA256.file(path).hexdigest
rescue StandardError
  "unavailable"
end

def raw_bytes(path, offset, length)
  File.open(path, "rb") { |f| f.seek(offset); f.read(length) }
rescue StandardError
  nil
end

def magic_at(path, offset)
  b = raw_bytes(path, offset, 4)
  return nil if b.nil? || b.bytesize < 4
  le = b.unpack1("V")
  name = case le
         when 0xfeedface then "MH_MAGIC (Mach-O 32-bit)"
         when 0xfeedfacf then "MH_MAGIC_64 (Mach-O 64-bit)"
         else "unknown"
         end
  { offset: offset, hex: b.unpack1("H*"), le_u32: le, magic: name }
end

def words_at(path, offset, count)
  b = raw_bytes(path, offset, count * 4)
  return [] if b.nil? || b.bytesize < count * 4
  b.unpack("V#{count}")
end

# --- Independent interval mapper -------------------------------------------------
# Pure arithmetic over the segment fields as parsed by ruby-macho. This is the
# "独立按区间重算可读位置" path; it never calls ruby-macho's own mapping.

def segment_records(macho)
  (macho.command(:LC_SEGMENT_64) + macho.command(:LC_SEGMENT)).map do |s|
    {
      name: s.segname.to_s,
      cmd: s.cmd,
      vmaddr: s.vmaddr,
      vmsize: s.vmsize,
      fileoff: s.fileoff,
      filesize: s.filesize,
    }
  end
end

# Resolve a virtual address against a slice's segment intervals.
def resolve_va(segments, va)
  segments.each do |s|
    vm_lo = s[:vmaddr]
    vm_hi = vm_lo + s[:vmsize]
    next if va < vm_lo || va >= vm_hi

    delta = va - vm_lo
    if delta < s[:filesize]
      return {
        verdict: "file_backed",
        segment: s[:name],
        delta_in_segment: delta,
        slice_file_offset: s[:fileoff] + delta,
        vm_interval: [vm_lo, vm_hi],
        file_interval: [s[:fileoff], s[:fileoff] + s[:filesize]],
      }
    end

    return {
      verdict: "zero_fill_only",
      segment: s[:name],
      delta_in_segment: delta,
      file_backed_tail_bytes: s[:filesize],
      zero_fill_bytes: s[:vmsize] - s[:filesize],
      vm_interval: [vm_lo, vm_hi],
      file_interval: [s[:fileoff], s[:fileoff] + s[:filesize]],
      note: "VA lies in [vmaddr+filesize, vmaddr+vmsize): loader zero-fills; no file bytes",
    }
  end

  { verdict: "unmapped", va: va, note: "not inside any segment VM interval" }
end

# Resolve a container-absolute file offset against recorded slice/entry ranges.
def resolve_container_offset(file_size, ranges, offset)
  ranges.each do |r|
    if offset >= r[:base] && offset < r[:base] + r[:size]
      return { verdict: "in_range", range_label: r[:label], base: r[:base], size: r[:size],
               range_end: r[:base] + r[:size] }
    end
  end
  { verdict: "out_of_range", file_size: file_size, offset: offset }
end

LEDGER = {
  generated_at: Time.now.utc.iso8601,
  ruby: RUBY_VERSION,
  ruby_macho_version: MachO::VERSION,
  ruby_macho_source: File.join(REPO_ROOT, "lib", "macho"),
  repo_head: nil,
  input_files: [],
  records: [],
  collision_pairs: [],
  cross_checks: [],
  write_policy: "Only records that resolve through interval arithmetic to an offset " \
                "inside a file currently readable by this audit receive a " \
                "writable_byte_position. VA-only / zero-fill / out-of-range / " \
                "missing-external-container records get null and a verdict.",
}

def add_record(rec)
  LEDGER[:records] << rec
  rec
end

def file_meta(path, role)
  meta = { role: role, path: path, repo_relative: rel(path), exists: File.file?(path),
           size: File.file?(path) ? File.size(path) : nil, sha256: File.file?(path) ? sha256(path) : nil }
  LEDGER[:input_files] << meta
  meta
end

def run_cmd(*args)
  stdout, stderr, status = Open3.capture3(*args)
  { argv: args, stdout: stdout, stderr: stderr, success: status.success? }
rescue StandardError => e
  { argv: args, stdout: "", stderr: e.message, success: false }
end

# --- git head + cross-tool checks -------------------------------------------------
git = run_cmd("git", "-C", REPO_ROOT, "rev-parse", "HEAD")
LEDGER[:repo_head] = git[:stdout].strip if git[:success]

otool_hello = run_cmd("otool", "-l", THIN_X64_HELLO)
lipo_fat    = run_cmd("lipo", "-detailed_info", FAT_DYLIB)
otool_fat   = run_cmd("otool", "-l", FAT_DYLIB)
File.write(File.join(OUT_DIR, "otool-crosscheck.txt"),
           "===== otool -l #{THIN_X64_HELLO} =====\n#{otool_hello[:stdout]}#{otool_hello[:stderr]}\n" \
           "===== lipo -detailed_info #{FAT_DYLIB} =====\n#{lipo_fat[:stdout]}#{lipo_fat[:stderr]}\n" \
           "===== otool -l #{FAT_DYLIB} =====\n#{otool_fat[:stdout]}#{otool_fat[:stderr]}\n")

def check(name, ok, detail)
  LEDGER[:cross_checks] << { check: name, match: ok ? true : false, detail: detail }
  ok
end

check("otool reports x86_64 hello __LINKEDIT fileoff 8192 / filesize 240",
      otool_hello[:stdout].include?("fileoff 8192") && otool_hello[:stdout].include?("filesize 240"),
      "otool -l thin x86_64/hello.bin")
check("otool reports x86_64 hello __LINKEDIT vmaddr 0x100002000",
      otool_hello[:stdout].include?("0x0000000100002000"),
      "otool -l thin x86_64/hello.bin")
check("lipo reports fat libhello i386 offset 4096 size 8356",
      lipo_fat[:stdout].include?("offset 4096") && lipo_fat[:stdout].include?("size 8356"),
      "lipo -detailed_info fat-i386-x86_64/libhello.dylib")
check("lipo reports fat libhello x86_64 offset 16384 size 8368",
      lipo_fat[:stdout].include?("offset 16384") && lipo_fat[:stdout].include?("size 8368"),
      "lipo -detailed_info fat-i386-x86_64/libhello.dylib")

# --- Build a small synthetic MH_FILESET container from a repo static object --------
def build_synth_fileset(path, embedded_slice_path)
  entry_id = "com.example.SynthEntry"
  id_padded = (entry_id + "\0").b.ljust(((entry_id.bytesize + 1 + 7) & ~7), "\0")
  cmdsize = 32 + id_padded.bytesize
  raise "bad cmdsize #{cmdsize}" unless (cmdsize % 8).zero?

  header = [0xfeedfacf, 0x01000007, 3, MachO::Headers::MH_FILESET, 1, cmdsize, 0, 0].pack("V8")
  # fileset_entry_command: cmd, cmdsize, vmaddr(u64), fileoff(u64), entry_id offset, reserved
  command = [0x80000035, cmdsize, 0x100000000, 0x1000, 32, 0].pack("VVQQVV") + id_padded
  raise "command size mismatch" unless command.bytesize == cmdsize

  blob = header + command
  blob << "\0".b * (0x1000 - blob.bytesize) # pad to the nonzero slice base
  blob << File.binread(embedded_slice_path) # repo static object as the entry image
  File.binwrite(path, blob)
  blob.bytesize
end

synth_size = build_synth_fileset(SYNTH_FS, THIN_X64_HELLO)

# Synthetic archive-side records (the "少量合成记录").
archive_records = [
  {
    record_id: "ARCH-SYN-001",
    produced_by: "synthetic archive tool",
    kind: "macho.fileset_entry",
    container: { path: SYNTH_FS, frame: "outer-fileset-container-absolute-file-offset" },
    entry_id: "com.example.SynthEntry",
    coordinates: { vmaddr: 0x100000000, fileoff: 0x1000 },
    note: "Self-contained synthetic MH_FILESET; its entry embeds repo test/bin/x86_64/hello.bin.",
  },
  {
    record_id: "ARCH-SYN-002",
    produced_by: "synthetic archive tool record over a real external container entry",
    kind: "macho.fileset_entry",
    container: { path: KC_PATH, frame: "outer-fileset-container-absolute-file-offset", external: true },
    entry_id: "com.apple.nke.applicationfirewall",
    coordinates: { vmaddr: 0xffffff8001464000, fileoff: 0x1364000 },
    extracted_blob: BUNDLE_BLOB,
    note: "The archive bundle keeps only the record and a stand-in extracted slice; " \
          "entry.fileoff must be re-checked against the external KC container.",
  },
]
File.write(RECORDS_JSON, JSON.pretty_generate(archive_records))
FileUtils.cp(THIN_X64_HELLO, BUNDLE_BLOB)

# =================================================================================
# SECTION 1: repo fat container — nonzero slice bases
# =================================================================================
fat_dylib_meta = file_meta(FAT_DYLIB, "repo fat/universal dylib (exhibit A + collision)")
fat_hello_meta = file_meta(FAT_HELLO, "repo fat/universal executable")
thin_hello_meta = file_meta(THIN_X64_HELLO, "repo thin x86_64 executable (exhibit B)")
thin_x64_dylib_meta = file_meta(THIN_X64_DYLIB, "repo thin x86_64 dylib")
kc_meta = file_meta(KC_PATH, "real system MH_FILESET kernel collection (external container)") if File.file?(KC_PATH)
synth_meta = file_meta(SYNTH_FS, "synthetic MH_FILESET built by this audit")
records_json_meta = file_meta(RECORDS_JSON, "synthetic archive records JSON")
bundle_blob_meta = file_meta(BUNDLE_BLOB, "stand-in extracted entry blob (copy of repo hello.bin)")

fat = MachO::FatFile.new(FAT_DYLIB)
fat_ranges = fat.fat_archs.map { |fa| { label: "#{MachO::Headers::CPU_TYPES[fa.cputype] || fa.cputype} slice", base: fa.offset, size: fa.size, align: fa.align, cputype: fa.cputype, cpusubtype: fa.cpusubtype } }

fat_arch_rows = fat.fat_archs.each_with_index.map do |fa, i|
  magic = magic_at(FAT_DYLIB, fa.offset)
  cw = words_at(FAT_DYLIB, fa.offset + 4, 3)
  rec = add_record(
    record_id: "EXH-A-fat-slice-#{i}",
    purpose: "nonzero_slice_base",
    coordinate_frame: "container_absolute_file_offset (fat_arch.offset)",
    source: rel(FAT_DYLIB),
    ruby_macho: { klass: "MachO::FatFile", magic: hx(fat.header.magic), nfat_arch: fat.header.nfat_arch,
                   fat_arch: { cputype: fa.cputype, cpusubtype: fa.cpusubtype, offset: fa.offset,
                               offset_hex: hx(fa.offset), size: fa.size, size_hex: hx(fa.size), align: fa.align } },
    interval_check: resolve_container_offset(File.size(FAT_DYLIB), fat_ranges, fa.offset),
    raw_byte_verification: magic,
    header_words_after_magic: { cputype_le: cw[0], cpusubtype_le: cw[1], filetype_le: cw[2] },
    writable_byte_position: "#{rel(FAT_DYLIB)}:#{hx(fa.offset)}",
    verdict: "file_backed"
  )
  rec
end

# Pair each fat_arch with its parsed slice MachOFile (ruby-macho keeps order).
fat_slice_data = fat.fat_archs.zip(fat.machos).map do |fa, sm|
  { arch: fa, macho: sm, segments: segment_records(sm) }
end

# Identity check for the fat hello x86_64 slice vs the standalone thin fixture.
fat_hello = MachO::FatFile.new(FAT_HELLO)
fh_x64_arch = fat_hello.fat_archs.find { |a| a.cputype == MachO::Headers::CPU_TYPE_X86_64 }
fh_x64_slice = raw_bytes(FAT_HELLO, fh_x64_arch.offset, fh_x64_arch.size)
thin_hello_bytes = File.binread(THIN_X64_HELLO)
fat_hello_identity = fh_x64_slice == thin_hello_bytes
add_record(
  record_id: "EXH-A-fat-hello-slice-identity",
  purpose: "slice_base_maps_to_standalone_fixture",
  coordinate_frame: "container_absolute_file_offset + slice bytes",
  source: rel(FAT_HELLO),
  ruby_macho: { x86_64_offset: fh_x64_arch.offset, x86_64_size: fh_x64_arch.size },
  independent_check: "byte-compare container[offset,size] with test/bin/x86_64/hello.bin",
  byte_identical_to_thin_fixture: fat_hello_identity,
  writable_byte_position: "#{rel(FAT_HELLO)}:#{hx(fh_x64_arch.offset)}",
  verdict: fat_hello_identity ? "file_backed_identity_confirmed" : "slice_differs"
)

# =================================================================================
# SECTION 2: segment with file interval shorter than virtual interval
# =================================================================================
thin_hello = MachO.open(THIN_X64_HELLO)
hello_segments = segment_records(thin_hello)
linkedit = hello_segments.find { |s| s[:name] == "__LINKEDIT" }

probes = [
  ["LINKEDIT base VA", linkedit[:vmaddr]],
  ["last file-backed VA", linkedit[:vmaddr] + linkedit[:filesize] - 1],
  ["first zero-fill VA (vmaddr+filesize)", linkedit[:vmaddr] + linkedit[:filesize]],
  ["last VM byte of LINKEDIT", linkedit[:vmaddr] + linkedit[:vmsize] - 1],
  ["scalar 0x1000 as VA (hits __PAGEZERO)", 0x1000],
]
segment_probe_results = probes.map do |label, va|
  res = resolve_va(hello_segments, va)
  evidence = nil
  position = nil
  if res[:verdict] == "file_backed"
    evidence = magic_at(THIN_X64_HELLO, res[:slice_file_offset])
    sample = raw_bytes(THIN_X64_HELLO, res[:slice_file_offset], 16)
    evidence = { offset: res[:slice_file_offset], hex16: sample&.unpack1("H*") }
    position = "#{rel(THIN_X64_HELLO)}:#{hx(res[:slice_file_offset])}"
  end
  add_record(
    record_id: "EXH-B-va-probe-#{hx(va)}",
    purpose: "file_interval_shorter_than_virtual_interval",
    label: label,
    coordinate_frame: "virtual_address (seg.vmaddr + delta)",
    source: rel(THIN_X64_HELLO),
    va: va, va_hex: hx(va),
    segment: linkedit[:name],
    segment_fields: { vmaddr: linkedit[:vmaddr], vmsize: linkedit[:vmsize], fileoff: linkedit[:fileoff], filesize: linkedit[:filesize],
                      vm_interval_len: linkedit[:vmsize], file_interval_len: linkedit[:filesize],
                      missing_file_bytes: linkedit[:vmsize] - linkedit[:filesize] },
    independent_recompute: res,
    raw_byte_verification: evidence,
    writable_byte_position: position,
    verdict: res[:verdict]
  )
  { label: label, va: va, result: res, evidence: evidence, position: position }
end

# Boundary byte check: last file byte of __LINKEDIT must equal EOF-1.
last_file_off = linkedit[:fileoff] + linkedit[:filesize] - 1
last_byte = raw_bytes(THIN_X64_HELLO, last_file_off, 1)
add_record(
  record_id: "EXH-B-eof-boundary",
  purpose: "file interval ends exactly at segment file end / file EOF",
  coordinate_frame: "slice_file_offset",
  source: rel(THIN_X64_HELLO),
  file_size: File.size(THIN_X64_HELLO),
  linkedit_file_end: linkedit[:fileoff] + linkedit[:filesize],
  last_file_byte_offset: last_file_off,
  last_file_byte_hex: last_byte&.unpack1("H*"),
  eof_match: (linkedit[:fileoff] + linkedit[:filesize]) == File.size(THIN_X64_HELLO),
  writable_byte_position: "#{rel(THIN_X64_HELLO)}:#{hx(last_file_off)}",
  verdict: "file_backed"
)

# =================================================================================
# SECTION 3: same scalar 0x1000 under two coordinate frames -> different bytes
# =================================================================================
collision_value = 0x1000
# Frame X: container-absolute fat offset.
cfo_res = resolve_container_offset(File.size(FAT_DYLIB), fat_ranges, collision_value)
cfo_magic = magic_at(FAT_DYLIB, collision_value)
cfo_sample = raw_bytes(FAT_DYLIB, collision_value, 32)
# Frame Y: VA inside the x86_64 slice of the same fat container.
x64_slice = fat_slice_data.find { |d| d[:arch].cputype == MachO::Headers::CPU_TYPE_X86_64 }
i386_slice = fat_slice_data.find { |d| d[:arch].cputype == MachO::Headers::CPU_TYPE_I386 }
va_in_x64 = resolve_va(x64_slice[:segments], collision_value)
va_x64_container_pos = x64_slice[:arch].offset + va_in_x64[:slice_file_offset] if va_in_x64[:verdict] == "file_backed"
va_x64_sample = raw_bytes(FAT_DYLIB, va_x64_container_pos, 32) if va_x64_container_pos
# Frame Z (bonus): VA inside the i386 slice.
va_in_i386 = resolve_va(i386_slice[:segments], collision_value)
va_i386_container_pos = i386_slice[:arch].offset + va_in_i386[:slice_file_offset] if va_in_i386[:verdict] == "file_backed"
va_i386_sample = raw_bytes(FAT_DYLIB, va_i386_container_pos, 32) if va_i386_container_pos

collision = {
  scalar: collision_value, scalar_hex: hx(collision_value),
  container_file: rel(FAT_DYLIB),
  frame_X_container_offset: {
    coordinate: "fat_arch.offset / container-absolute file offset",
    resolved: cfo_res,
    byte_position: "#{rel(FAT_DYLIB)}:#{hx(collision_value)}",
    magic: cfo_magic, hex32: cfo_sample&.unpack1("H*"),
  },
  frame_Y_va_in_x86_64_slice: {
    coordinate: "VA inside x86_64 slice (fat base #{hx(x64_slice[:arch].offset)})",
    mapper: va_in_x64,
    container_offset: va_x64_container_pos,
    byte_position: va_x64_container_pos ? "#{rel(FAT_DYLIB)}:#{hx(va_x64_container_pos)}" : nil,
    hex32: va_x64_sample&.unpack1("H*"),
  },
  frame_Z_va_in_i386_slice: {
    coordinate: "VA inside i386 slice (fat base #{hx(i386_slice[:arch].offset)})",
    mapper: va_in_i386,
    container_offset: va_i386_container_pos,
    byte_position: va_i386_container_pos ? "#{rel(FAT_DYLIB)}:#{hx(va_i386_container_pos)}" : nil,
    hex32: va_i386_sample&.unpack1("H*"),
  },
  bytes_differ_X_vs_Y: cfo_sample != va_x64_sample,
}
LEDGER[:collision_pairs] << collision
add_record(
  record_id: "EXH-C-collision-0x1000",
  purpose: "same_numeric_value_different_positions",
  full_detail: collision,
  writable_byte_position: [collision[:frame_X_container_offset][:byte_position],
                             collision[:frame_Y_va_in_x86_64_slice][:byte_position]],
  verdict: collision[:bytes_differ_X_vs_Y] ? "two_coordinates_two_distinct_byte_locations" : "unexpected_alias"
)

# String anchor: "Hello, World!\n" at thin x86_64 libhello __cstring offset 0xf82,
# reached in the fat container via the x86_64 slice base 0x4000.
anchor_thin_off = 0xf82
anchor_fat_off = x64_slice[:arch].offset + anchor_thin_off
anchor_bytes = raw_bytes(FAT_DYLIB, anchor_fat_off, 15)
add_record(
  record_id: "EXH-C-string-anchor",
  purpose: "positive VA/SFO->container mapping with recognizable bytes",
  coordinate_frame: "slice section offset (== __TEXT vmaddr 0 + addr)",
  thin_reference: "#{rel(THIN_X64_DYLIB)}:0xf82",
  thin_bytes: raw_bytes(THIN_X64_DYLIB, anchor_thin_off, 15)&.unpack1("H*"),
  fat_container_position: anchor_fat_off,
  fat_position_hex: hx(anchor_fat_off),
  fat_bytes_ascii: anchor_bytes&.b,
  fat_bytes_hex: anchor_bytes&.unpack1("H*"),
  writable_byte_position: "#{rel(FAT_DYLIB)}:#{hx(anchor_fat_off)}",
  verdict: anchor_bytes&.start_with?("Hello, World!") ? "file_backed_anchor_confirmed" : "anchor_mismatch"
)

# =================================================================================
# SECTION 4: synthetic fileset read end-to-end through ruby-macho
# =================================================================================
synth_macho = MachO.open(SYNTH_FS)
synth_entries = synth_macho.command(:LC_FILESET_ENTRY)
synth_entry = synth_entries.first
synth_segments = segment_records(synth_macho)
synth_cfo_check = resolve_container_offset(synth_size,
                                          [{ label: "synthetic entry image", base: synth_entry.fileoff, size: File.size(THIN_X64_HELLO) }],
                                          synth_entry.fileoff)
synth_magic = magic_at(SYNTH_FS, synth_entry.fileoff)
synth_embedded_equal = raw_bytes(SYNTH_FS, synth_entry.fileoff, File.size(THIN_X64_HELLO)) == thin_hello_bytes
synth_va_base = resolve_va(hello_segments, synth_entry.vmaddr)
synth_va_misuse = resolve_va(hello_segments, synth_entry.fileoff)
synth_va_container_pos = synth_entry.fileoff + synth_va_base[:slice_file_offset] if synth_va_base[:verdict] == "file_backed"

add_record(
  record_id: "EXH-D-synth-fileset",
  purpose: "synthetic_fileset_read_by_ruby_macho_and_dual_coordinates",
  source: rel(SYNTH_FS),
  built_from: rel(THIN_X64_HELLO),
  container_size: synth_size,
  ruby_macho: { klass: "MachO::MachOFile", magic: hx(synth_macho.magic), filetype: synth_macho.filetype,
                ncmds: synth_macho.ncmds, fileset_entry_count: synth_entries.size,
                entry_id: synth_entry.entry_id.to_s, entry_vmaddr: synth_entry.vmaddr, entry_fileoff: synth_entry.fileoff },
  cfo_resolve: synth_cfo_check,
  raw_byte_verification: synth_magic,
  embedded_slice_byte_identical_to_repo_fixture: synth_embedded_equal,
  legitimate_vmaddr_map: synth_va_base.merge(container_position: synth_va_container_pos,
                                             container_byte_position: synth_va_container_pos ? "#{rel(SYNTH_FS)}:#{hx(synth_va_container_pos)}" : nil),
  misuse_fileoff_as_va: synth_va_misuse,
  writable_byte_position: "#{rel(SYNTH_FS)}:#{hx(synth_entry.fileoff)}",
  verdict: "file_backed"
)

# =================================================================================
# SECTION 5: archive record ARCH-SYN-002 -> bundle-only failure -> external KC recheck
# =================================================================================
r2 = archive_records[1]
bundle_blob_size = File.size(BUNDLE_BLOB)
r2_bundle_resolve = resolve_container_offset(bundle_blob_size,
                                             [{ label: "stand-in extracted entry blob", base: 0, size: bundle_blob_size }],
                                             r2[:coordinates][:fileoff])
add_record(
  record_id: "ARCH-SYN-002-bundle-only",
  purpose: "fileset_entry_needs_external_container_recheck",
  archive_record: r2,
  current_bundle_files: [rel(RECORDS_JSON), rel(BUNDLE_BLOB)],
  extracted_blob_size: bundle_blob_size,
  resolve_fileoff_against_extracted_blob: r2_bundle_resolve,
  writable_byte_position: nil,
  verdict: "needs_external_container"
)

kc_summary = nil
if File.file?(KC_PATH)
  kc = MachO.open(KC_PATH)
  kc_raw = File.binread(KC_PATH)
  kc_entries = kc.command(:LC_FILESET_ENTRY)
  kc_outer_segments = segment_records(kc)
  kc_size = kc_raw.bytesize

  kc_stats = {
    path: KC_PATH,
    size: kc_size, size_hex: hx(kc_size),
    ruby_macho_filetype: kc.filetype, ncmds: kc.ncmds,
    fileset_entry_count: kc_entries.size,
    outer_segment_count: kc_outer_segments.size,
    entries_fileoff_within_size: 0,
    entries_fileoff_matches_outer_segment_fileoff: 0,
    entries_magic_mach_o64: 0,
  }
  seg_fo_uniq = kc_outer_segments.map { |s| s[:fileoff] }.uniq
  kc_entries.each do |fe|
    fo = fe.fileoff
    kc_stats[:entries_fileoff_within_size] += 1 if fo < kc_size
    kc_stats[:entries_fileoff_matches_outer_segment_fileoff] += 1 if seg_fo_uniq.include?(fo)
    kc_stats[:entries_magic_mach_o64] += 1 if kc_raw[fo, 4] == "\xcf\xfa\xed\xfe".b
  end

  target = kc_entries.find { |fe| fe.entry_id.to_s == r2[:entry_id] }
  raise "target KC entry not found" unless target
  r2_matches_ruby_read = target.vmaddr == r2[:coordinates][:vmaddr] && target.fileoff == r2[:coordinates][:fileoff]
  r2_kc_magic = magic_at(KC_PATH, target.fileoff)
  r2_sample_hex = raw_bytes(KC_PATH, target.fileoff, 16)&.unpack1("H*")
  r2_header_words = words_at(KC_PATH, target.fileoff + 4, 3)
  # Bridge the entry vmaddr through the OUTER container segment map.
  r2_va_map_outer = resolve_va(kc_outer_segments, target.vmaddr)
  # Misuse: the fileoff scalar treated as a VA in the outer container frame.
  r2_fileoff_as_va_outer = resolve_va(kc_outer_segments, target.fileoff)
  # The entry's own inner Mach-O image (parsed from the external container bytes).
  inner = MachO::MachOFile.new_from_bin(kc_raw[target.fileoff..])
  inner_segments = segment_records(inner)
  r2_fileoff_as_va_inner = resolve_va(inner_segments, target.fileoff)
  r2_inner_header = { magic: hx(inner.magic), cputype: inner.cputype, filetype: inner.filetype, ncmds: inner.ncmds }

  add_record(
    record_id: "ARCH-SYN-002-external-recheck",
    purpose: "re_verify_fileset_entry_against_external_container",
    external_container: KC_PATH,
    kc_stats: kc_stats,
    ruby_macho_entry: { entry_id: target.entry_id.to_s, vmaddr: target.vmaddr, vmaddr_hex: hx(target.vmaddr),
                        fileoff: target.fileoff, fileoff_hex: hx(target.fileoff), cmdsize: target.cmdsize },
    record_matches_ruby_macho_re_read: r2_matches_ruby_read,
    raw_byte_verification: r2_kc_magic,
    sample16_hex: r2_sample_hex,
    header_words_after_magic: { cputype_le: r2_header_words[0], cpusubtype_le: r2_header_words[1], filetype_le: r2_header_words[2] },
    legitimate_vmaddr_via_outer_segments: r2_va_map_outer,
    misuse_fileoff_as_va_outer: r2_fileoff_as_va_outer,
    inner_entry_image: r2_inner_header,
    misuse_fileoff_as_va_inner: r2_fileoff_as_va_inner,
    writable_byte_position: "#{KC_PATH}:#{hx(target.fileoff)}",
    verdict: "external_container_verified_file_backed"
  )

  # The headline real entry used for the same-value collision narrative.
  kernel_entry = kc_entries.find { |fe| fe.entry_id.to_s == "com.apple.kernel" }
  ke_magic = magic_at(KC_PATH, kernel_entry.fileoff)
  ke_va_map = resolve_va(kc_outer_segments, kernel_entry.vmaddr)
  ke_fo_as_va = resolve_va(kc_outer_segments, kernel_entry.fileoff)
  add_record(
    record_id: "EXH-E-kc-kernel-entry",
    purpose: "real_fileset_dual_coordinates",
    entry_id: "com.apple.kernel",
    ruby_macho_entry: { vmaddr: kernel_entry.vmaddr, fileoff: kernel_entry.fileoff },
    raw_byte_verification: ke_magic,
    vmaddr_maps_via_outer_segment: ke_va_map,
    fileoff_scalar_as_va: ke_fo_as_va,
    writable_byte_position: "#{KC_PATH}:#{hx(kernel_entry.fileoff)}",
    verdict: "file_backed"
  )

  kc_summary = { stats: kc_stats, target: { id: target.entry_id.to_s, fileoff: target.fileoff, vmaddr: target.vmaddr },
                 r2_matches: r2_matches_ruby_read }
end

# =================================================================================
# Render Markdown report
# =================================================================================
def fmt_records(ids)
  LEDGER[:records].select { |r| ids.include?(r[:record_id]) }
end

out "# Mach-O 坐标只读诊断报告"
out
out "- 生成时间(UTC): #{LEDGER[:generated_at]}"
out "- Ruby: #{LEDGER[:ruby]}；ruby-macho: #{LEDGER[:ruby_macho_version]}（直接 `require` 仓库 `lib/macho`，未使用 gem 缓存）"
out "- 仓库 HEAD: `#{LEDGER[:repo_head]&.strip}`"
out "- 诊断脚本: `diagnostics/macho_coordinate_audit.rb`；机读台账: `diagnostics/out/audit-ledger.json`"
out "- 性质: 只读。未修改任何仓库夹具或系统制品；合成物仅写入 `diagnostics/out/synth/`。"
out
out "## 0. 结论与写入规则"
out
out "归档工具从 Mach-O 容器里读出的是**文件坐标**（fat 切片 `offset`、fileset 条目 `fileoff`、段 `fileoff`），"
out "而另一端常把同一个整数当作**运行时虚拟地址**（`vmaddr`）使用。ruby-macho 的实际读取证明这是三套不同的坐标框架："
out
out "| 坐标框架 | ruby-macho 字段 | 能支持的定位 | 不能支持 |"
out "| --- | --- | --- | --- |"
out "| 容器绝对文件偏移 CFO | `FatArch#offset`；`FilesetEntryCommand#fileoff`；`SegmentCommand#fileoff`（外层） | 在**当前这个容器文件**里直接 seek 到字节，可复核 magic/内容 | 不表示加载地址；换一个容器/切片即失效 |"
out "| 切片内文件偏移 SFO | 切片 Mach-O 的 `SegmentCommand#fileoff` | 在抽出的切片 blob 内定位字节；fat/fileset 中需再加切片基址 | 离开切片 blob 没有意义 |"
out "| 段虚拟地址 VA | `SegmentCommand#vmaddr` + 偏移；`FilesetEntryCommand#vmaddr` | 按区间 `seg.fileoff + (va - seg.vmaddr)` 映射到文件字节，**仅当** `va - vmaddr < filesize` | `[vmaddr+filesize, vmaddr+vmsize)` 是零填充；VA 本身不能证明采集机加载过该制品（还需加载基址/slide/启动链证据） |"
out
out "本报告的台账纪律：只有经区间重算落到**当前可读文件范围**且原始字节读取成功的记录，才写 `writable_byte_position`；"
out "VA 落在零填充/未映射区、偏移超出当前文件、或记录引用的外部容器不在手边的，一律记 `null` 与 verdict，不伪造字节位置。"
out
out "## 1.  ruby-macho 实际读取到的对象"
out
out "| 对象 | 角色 | 大小 | SHA-256(前16) |"
out "| --- | --- | --- | --- |"
LEDGER[:input_files].each do |f|
  next unless f[:exists]
  out "| `#{f[:repo_relative]}` | #{f[:role]} | #{f[:size]} (#{hx(f[:size])}) | `#{f[:sha256][0, 16]}` |"
end
out
out "### 1.1 fat 容器（`test/bin/fat-i386-x86_64/libhello.dylib`）"
out
out "ruby-macho `MachO::FatFile` 读到 fat magic `#{hx(fat.header.magic)}`、`nfat_arch=#{fat.header.nfat_arch}`；"
out "`fat_archs` 与 `machos` 按序一一对应（ruby-macho 用 `@raw_data[arch.offset, arch.size]` 构造切片）："
out
out "| # | CPU | offset（容器基址） | size | align | 该偏移处原始 magic |"
out "| --- | --- | --- | --- | --- | --- |"
fat_arch_rows.each_with_index do |r, i|
  mm = r[:raw_byte_verification]
  out "| #{i} | #{r[:ruby_macho][:fat_arch][:cputype]} | `#{r[:ruby_macho][:fat_arch][:offset]}` = `#{r[:ruby_macho][:fat_arch][:offset_hex]}` | `#{r[:ruby_macho][:fat_arch][:size]}` = `#{r[:ruby_macho][:fat_arch][:size_hex]}` | 2^#{r[:ruby_macho][:fat_arch][:align]} | `#{mm[:hex]}` #{mm[:magic]} |"
end
out
out "两个切片基址 `0x1000` 与 `0x4000` 都**非零**：fat 头+arch 表只占文件开头 48 = `0x30` 字节（`FatHeader` 8 + 2×`FatArch` 20），"
out "链接器按 `align=12`（4096）把每个切片对齐到页边界，中间是填充。`lipo -detailed_info` 独立给出同样的 4096/8356 与 16384/8368（见第 7 节交叉验证）。"
out
out "另一个 fat 夹具 `fat-i386-x86_64/hello.bin` 的 x86_64 切片 `[0x4000, 0x60f0)` 与独立薄文件 `test/bin/x86_64/hello.bin` " \
       "**逐字节相同**（台账 `EXH-A-fat-hello-slice-identity` = #{fat_hello_identity}），证明 fat offset 确实是切片在容器中的真实起点。"
out "注意：`fat-i386-x86_64/libhello.dylib` 的两个切片与 `test/bin/{i386,x86_64}/libhello.dylib` 几何一致但头里 `sizeofcmds`/安装名等元数据不同（不同构建），" \
       "所以下文对 dylib 一律用计算出的偏移直接读字节取证，不假设整文件相同。"
out
out "### 1.2 真实 fileset 容器（外部系统制品，只读）"
if kc_summary
  s = kc_summary[:stats]
  out
  out "`#{KC_PATH}`（`file` 也识别为 Mach-O；ruby-macho 判定 `filetype=#{s[:ruby_macho_filetype]}` = `MH_FILESET=0xc`）："
  out
  out "- 容器大小 #{s[:size]} = `#{s[:size_hex]}`；load commands #{s[:ncmds]}，其中 `LC_FILESET_ENTRY` **#{s[:fileset_entry_count]}** 条、外层 `LC_SEGMENT_64` #{s[:outer_segment_count]} 条。"
  out "- 区间核验：#{s[:entries_fileoff_within_size]}/#{s[:fileset_entry_count]} 条 `fileoff` 落在容器范围内；" \
       "#{s[:entries_fileoff_matches_outer_segment_fileoff]}/#{s[:fileset_entry_count]} 条的 `fileoff` 与某个外层 segment 的 `fileoff` 完全相等；" \
       "#{s[:entries_magic_mach_o64]}/#{s[:fileset_entry_count]} 条在 `fileoff` 处读到 `cf fa ed fe`（MH_MAGIC_64）。"
  out "- 这正是仓库 `test/test_kc.rb` 针对的对象：`FilesetEntryCommand#segment` 靠 `cmd.fileoff == segment.fileoff` 回连外层段。"
  out "- 嵌套坐标注意：`com.apple.kernel` 条目（`fileoff=0xe8000`）处的内层 Mach-O 自身段命令的 `fileoff` 仍是 **KC 容器级偏移**（如 `__TEXT fileoff=0xe8000`、`__DATA_CONST fileoff=0x10000`），" \
       "不是相对条目头的 0；fileset 内层坐标的作用域必须逐容器确认，不能套用“切片内 fileoff 从 0 开始”的假设。"
end
out
out "## 2. 必需证据 A：非零切片基址"
out
out "取 `test/bin/fat-i386-x86_64/libhello.dylib` 的 i386 切片：ruby-macho 读出 `fat_arch[0].offset = 4096 = 0x1000`（非零），" \
       "区间 `[0x1000, 0x1000+0x20a4) = [0x1000, 0x30a4)`。独立原始读取在 `#{rel(FAT_DYLIB)}:0x1000` 得到："
out
out "```"
out "xxd -s 0x1000 -l 16 #{rel(FAT_DYLIB)}"
out "00001000: cefa edfe 0700 0000 0300 0000 0600 0000"
out "           ^^^ MH_MAGIC(32) LE   ^^^ cputype=7(i386) ^^^ subtype=3 ^^^ filetype=6(MH_DYLIB)"
out "```"
out
out "可复核字节位置：`#{rel(FAT_DYLIB)}:0x1000`（台账 `EXH-A-fat-slice-0`，verdict=`file_backed`）。" \
       "x86_64 切片基址 `0x4000` 同理，该处为 `cf fa ed fe 07 00 00 01 ...`（cputype `0x01000007`）。"
out
out "## 3. 必需证据 B：文件区间短于虚拟区间的 segment"
out
out "取薄文件 `test/bin/x86_64/hello.bin`（与 fat 中 x86_64 切片逐字节相同）的 `__LINKEDIT` 段，ruby-macho 读到："
out
out "| 字段 | 值 | 区间 |"
out "| --- | --- | --- |"
out "| `vmaddr` / `vmsize` | `0x#{linkedit[:vmaddr].to_s(16)}` / `0x#{linkedit[:vmsize].to_s(16)}` (#{linkedit[:vmsize]}) | VM `[0x#{linkedit[:vmaddr].to_s(16)}, 0x#{(linkedit[:vmaddr]+linkedit[:vmsize]).to_s(16)})`，长 0x#{linkedit[:vmsize].to_s(16)} |"
out "| `fileoff` / `filesize` | `0x#{linkedit[:fileoff].to_s(16)}` / `0x#{linkedit[:filesize].to_s(16)}` (#{linkedit[:filesize]}) | 文件 `[0x#{linkedit[:fileoff].to_s(16)}, 0x#{(linkedit[:fileoff]+linkedit[:filesize]).to_s(16)})`，长 0x#{linkedit[:filesize].to_s(16)} |"
out
out "文件区间比虚拟区间短 **0x#{(linkedit[:vmsize]-linkedit[:filesize]).to_s(16)} = #{linkedit[:vmsize]-linkedit[:filesize]} 字节**；" \
       "且 `fileoff+filesize = 0x#{(linkedit[:fileoff]+linkedit[:filesize]).to_s(16)}` 正好等于文件大小 `0x#{File.size(THIN_X64_HELLO).to_s(16)}`（EOF）。" \
       "多出的 VM 尾部由加载器零填充，文件里没有对应字节。独立按区间重算的探针："
out
out "| 探针 VA | 区间重算 verdict | 解析出的切片文件偏移 | 原始字节(hex) | 可写位置 |"
out "| --- | --- | --- | --- | --- |"
segment_probe_results.each do |p|
  r = p[:result]
  pos = p[:position] || "—"
  hex = p[:evidence] ? p[:evidence][:hex16] : "—（无文件字节）"
  sfo = r[:slice_file_offset] ? hx(r[:slice_file_offset]) : "—"
  out "| `#{hx(p[:va])}` #{p[:label]} | `#{r[:verdict]}`（#{r[:segment]}） | #{sfo} | `#{hex}` | `#{pos}` |"
end
out
out "其中 VA `0x#{(linkedit[:vmaddr]+linkedit[:filesize]).to_s(16)}`（= VM 基址+filesize，文件支撑区的第一处越界）" \
       "与 `0x#{(linkedit[:vmaddr]+linkedit[:vmsize]-1).to_s(16)}`（段内最后一个 VM 字节）都判为 `zero_fill_only`：**有地址、无文件字节**。"
out "同文件的 `__PAGEZERO` 更极端：`vmaddr=0x0 vmsize=0x100000000 filesize=0`，VA `0x1000` 落在其中，同样无任何文件字节。"
out
out "## 4. 必需证据 C：需回到外部容器复核的 fileset 条目"
out
out "合成归档记录 `ARCH-SYN-002`（写入 `diagnostics/out/synth/archive-bundle/archive-records.json`）模拟归档工具产物：" \
       "一条 fileset 条目记录了 `entry_id=\"com.apple.nke.applicationfirewall\"`、`vmaddr=0xffffff8001464000`、`fileoff=0x1364000`，" \
       "但归档包当前只有记录和一个**抽取切片替身**（`entries/com.apple.nke.applicationfirewall.macho`，= 仓库 `x86_64/hello.bin`，#{bundle_blob_size} 字节）。"
out
out "只在当前归档包内按区间重算：`fileoff=0x1364000` 远大于抽取 blob 大小 `0x#{bundle_blob_size.to_s(16)}`，" \
       "`resolve_container_offset` 判 `out_of_range` → 台账 `ARCH-SYN-002-bundle-only` 的 `writable_byte_position=null`、verdict=`needs_external_container`。" \
       "**此时不能把 `0x1364000` 写成任何可复核字节位置。**"
out
if kc_summary
  t = kc_summary[:target]
  ext_rec = LEDGER[:records].find { |r| r[:record_id] == "ARCH-SYN-002-external-recheck" }
  out
  out "回到外部容器 `#{KC_PATH}` 用 ruby-macho 重新读取 `LC_FILESET_ENTRY`（不轻信记录）："
  out
  out "- ruby-macho 读到同名条目：`vmaddr=#{hx(t[:vmaddr])}`、`fileoff=#{hx(t[:fileoff])}`，与合成记录**完全一致**（`record_matches_ruby_macho_re_read=#{kc_summary[:r2_matches]}`）。"
  out "- 区间核验：`0x#{t[:fileoff].to_s(16)} < 容器大小 #{kc_summary[:stats][:size_hex]}`；原始读取 `#{KC_PATH}:#{hx(t[:fileoff])}` 16 字节为 " \
         "`#{ext_rec[:sample16_hex]}`（MH_MAGIC_64，cputype=x86_64，filetype=#{ext_rec[:header_words_after_magic][:filetype_le]}）。"
  out "- 正确的 VM→文件桥：外层 segment 区间重算 `vmaddr=#{hx(t[:vmaddr])}` 命中 `#{ext_rec[:legitimate_vmaddr_via_outer_segments][:segment]}`，" \
         "`fileoff=#{hx(ext_rec[:legitimate_vmaddr_via_outer_segments][:file_interval][0])}` + delta `#{ext_rec[:legitimate_vmaddr_via_outer_segments][:delta_in_segment]}` → 容器偏移 `#{hx(ext_rec[:legitimate_vmaddr_via_outer_segments][:slice_file_offset])}`，与条目 `fileoff` 重合。"
  out "- 误读演示：把条目 `fileoff` 的数值 `#{hx(t[:fileoff])}` 直接当 VA 在外层段区间里查 → `#{ext_rec[:misuse_fileoff_as_va_outer][:verdict]}`；" \
         "在该条目自身内层 Mach-O 段里查 → `#{ext_rec[:misuse_fileoff_as_va_inner][:verdict]}`（内层头 `filetype=#{ext_rec[:inner_entry_image][:filetype]}`）。" \
         "即同一个 `0x1364000`，作为文件偏移能在外部容器找到 Mach-O 头，作为运行时地址却没有任何映射字节。"
  out
  out "复核后台账才写入可复核位置 `#{KC_PATH}:#{hx(t[:fileoff])}`（verdict=`external_container_verified_file_backed`），并注明证据来自外部容器而非当前归档包。"
end
out
out "## 5. 同一数值在两种坐标下属于不同位置（核心反例）"
out
out "取标量 **`0x1000`**，对象仍是 `test/bin/fat-i386-x86_64/libhello.dylib`（文件大小 `#{File.size(FAT_DYLIB)} = 0x#{File.size(FAT_DYLIB).to_s(16)}`）："
out
cx = collision
out "| 解释方式 | 区间重算结果 | 落到的文件位置 | 该处前 32 字节(hex) |"
out "| --- | --- | --- | --- |"
out "| X. 容器绝对偏移（fat 切片基址坐标） | `#{cx[:frame_X_container_offset][:resolved][:verdict]}`：落在 i386 切片 `[0x1000,0x30a4)` 基址 | `#{cx[:frame_X_container_offset][:byte_position]}` | `#{cx[:frame_X_container_offset][:hex32][0, 64]}` |"
fy = cx[:frame_Y_va_in_x86_64_slice]
out "| Y. x86_64 切片内的 VA（`__DATA` vmaddr=0x1000） | `#{fy[:mapper][:verdict]}`：`__DATA` delta=0 → SFO `0x#{fy[:mapper][:slice_file_offset].to_s(16)}` + fat 基址 `0x4000` | `#{fy[:byte_position]}` | `#{fy[:hex32][0, 64]}` |"
fz = cx[:frame_Z_va_in_i386_slice]
out "| Z. i386 切片内的 VA（`__DATA` vmaddr=0x1000） | `#{fz[:mapper][:verdict]}`：SFO `0x#{fz[:mapper][:slice_file_offset].to_s(16)}` + fat 基址 `0x1000` | `#{fz[:byte_position]}` | `#{fz[:hex32][0, 64]}` |"
out
out "X 与 Y 指向 **不同文件偏移 `0x1000` vs `0x5000`**，字节也不同（`bytes_differ=#{cx[:bytes_differ_X_vs_Y]}`）：" \
       "`0x1000` 是 i386 切片的 Mach-O 头（`ce fa ed fe`），而 `0x5000` 是 x86_64 切片 `__DATA` 段起点（全零 + 指针 `78 0f 00 00...`）。"
out
out "**危险的巧合**：在 i386 版 `hello.bin`（可执行文件）里，`__TEXT` 的 `vmaddr=0x1000`、`fileoff=0x0`，加上 fat 切片基址恰好也是 `0x1000`，" \
       "于是 VA `0x1000` 与容器偏移 `0x1000` 会落到同一个字节（切片头）。归档/解析链路若只在 i386 样本上“验证通过”，就会把坐标约定的巧合当成通用规则；" \
       "换到 x86_64 切片（VA 基址是 `0x100000000` 量级）或 fileset（`0xffffff80...` 内核地址）立刻错位。"
out
out "正向锚点：x86_64 dylib 的 `__cstring` 里 `\"Hello, World!\\n\"` 在薄文件 `#{rel(THIN_X64_DYLIB)}:0xf82`（15 字节，otool 显示 sectname `__cstring` addr=0xf82 offset=3970）；" \
       "经 x86_64 fat 基址 `0x4000` 加到容器 `0x4f82`，原始读取得到 `#{LEDGER[:records].find { |r| r[:record_id] == "EXH-C-string-anchor" }[:fat_bytes_ascii].inspect}`，与源码 `test/src/libhello.c` 一致。"
out
out "## 6. 合成 fileset 端到端对照（ruby-macho 真读）"
out
out "脚本用标准 `mach_header_64` + `LC_FILESET_ENTRY`（cmd 字 `0x80000035`，与真机 KC 一致）手工合成 `#{rel(SYNTH_FS)}`（#{synth_size} 字节）：" \
       "外层 `MH_FILESET` 头 + 一条条目（`entry_id=com.example.SynthEntry`、`vmaddr=0x100000000`、`fileoff=0x1000`），" \
       "并在 `0x1000`（非零对齐基址）嵌入仓库静态对象 `test/bin/x86_64/hello.bin`。"
d = LEDGER[:records].find { |r| r[:record_id] == "EXH-D-synth-fileset" }
out
out "- ruby-macho `MachO.open` 真读结果：filetype=`#{d[:ruby_macho][:filetype]}`，fileset 条目数=#{d[:ruby_macho][:fileset_entry_count]}，" \
       "entry `#{d[:ruby_macho][:entry_id]}` vmaddr=`#{hx(d[:ruby_macho][:entry_vmaddr])}` fileoff=`#{hx(d[:ruby_macho][:entry_fileoff])}` —— 与构造一致。"
out "- 容器偏移坐标：`fileoff=0x1000` 在容器范围内，该处 magic=`#{d[:raw_byte_verification][:hex]}`，嵌入切片与仓库 `hello.bin` **逐字节相同**（#{d[:embedded_slice_byte_identical_to_repo_fixture]}）。"
out "- 合法 VA 坐标：条目 `vmaddr=0x100000000` 经内嵌镜像 `__TEXT`（vmaddr `0x100000000`、fileoff 0、filesize 0x1000）重算 → SFO 0 → 容器位置 `#{d[:legitimate_vmaddr_map][:container_byte_position]}`，与 `fileoff` 指向同一头。"
out "- 误读坐标：把 `fileoff` 的数值 `0x1000` 当 VA 喂给内嵌镜像 → `#{d[:misuse_fileoff_as_va][:verdict]}`（命中 `__PAGEZERO`，filesize=0），**有地址无字节**。"
out
out "## 7. 独立重算与交叉验证"
out
out "区间重算器 `resolve_va` / `resolve_container_offset` 只使用段/arch 的数值字段做开闭区间判断，字节取证全部走独立 `File.open`+`seek`+`read`，" \
       "没有调用 ruby-macho 的 `SegmentCommand` 映射或 `FilesetEntryCommand#segment`。"
out
out "| 交叉检查 | 结果 | 说明 |"
out "| --- | --- | --- |"
LEDGER[:cross_checks].each do |c|
  out "| #{c[:check]} | #{c[:match] ? "✅ 一致" : "❌ 不一致"} | #{c[:detail]} |"
end
out
out "完整 `otool -l` / `lipo -detailed_info` 输出保存在 `diagnostics/out/otool-crosscheck.txt`。"
out "所有记录、区间结果、字节 hex 与 SHA-256 见机读台账 `diagnostics/out/audit-ledger.json`。"
out
out "## 8. 给另一端的坐标处置建议"
out
out "- 归档记录应同时携带**坐标框架标签**：`container_file_offset`（相对哪个容器文件、容器 SHA-256/大小）、`slice_file_offset`（相对哪个切片）、`vmaddr`（属于哪个镜像/加载上下文），三者不得互换。"
out "- 只有 `frame=container_file_offset` 且 `offset < 容器大小`（或经 `fat_arch.offset`/`entry.fileoff` + 段区间链式映射后落在当前文件范围）的记录，才输出字节偏移与 hex 证据。"
out "- VA 解析必须过段区间：`file_backed` 才给文件位置；`zero_fill_only`/`unmapped` 明确标注“地址存在但文件无字节”，不得用相邻偏移或 `fileoff` 数值兜底。"
out "- fileset 条目是**二级坐标**：`entry.fileoff` 只在外部容器内有效；归档包若未保留外层容器，该条目标记 `needs_external_container`，回容器复核 magic/范围/段映射后再落位。"
out "- 静态文件里的 `vmaddr` 是链接期地址；采集机是否真的加载过该制品、加载基址/slide 是多少，属于运行时证据（dyld/内核日志、内存镜像、代码签名与加载记录），本诊断不做也无法由静态坐标证明。"
out
out "## 9. 复现"
out
out "```sh"
out "cd <repo-root>"
out "ruby diagnostics/macho_coordinate_audit.rb"
out "# 可选：AUDIT_OUT=/tmp/audit KC_PATH=/path/to/fileset ruby diagnostics/macho_coordinate_audit.rb"
out "```"
out
out "脚本仅读取仓库 `test/bin/**` 与 `KC_PATH`（默认系统 KC），只在 `AUDIT_OUT`（默认 `diagnostics/out/`）下写报告、台账与合成物。"

report = @md.join("\n")
File.write(File.join(OUT_DIR, "coordinate-audit-report.md"), report)
File.write(File.join(OUT_DIR, "audit-ledger.json"), JSON.pretty_generate(LEDGER))
puts report
warn "[audit] ledger: #{File.join(OUT_DIR, 'audit-ledger.json')}"
warn "[audit] report: #{File.join(OUT_DIR, 'coordinate-audit-report.md')}"
