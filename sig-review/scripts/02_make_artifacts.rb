# frozen_string_literal: true

# Drives the repository's own ruby-macho write paths to produce the
# preserved original/modified sample artifacts for the signature-coverage
# review. All signatures created here are TEMPORARY ad-hoc local samples
# (MachO::CodeSigning::AdhocSigner); they never endorse any release.
#
# Scenario A: universal file relayout only (fat header offsets/order/padding
#             change; every slice byte-for-byte identical).
# Scenario B: one architecture's approved load record (LC_RPATH) is rewritten
#             through MachOFile#change_rpath; no re-signing.
# The thin arm64 track applies the same load-record rewrite to a single slice.

require "fileutils"
require "digest"
require "json"

$LOAD_PATH.unshift(File.expand_path("../../lib", __dir__))
require "macho"

ROOT = File.expand_path("..", __dir__)
BUILD = File.join(ROOT, "build")
ART = File.join(ROOT, "artifacts")
EVID = File.join(ROOT, "evidence")
FileUtils.mkdir_p(EVID)

OLD_RPATH = "/opt/approved/loader"
NEW_RPATH = "/opt/approved/loader-v2"

def sha256_file(path)
  Digest::SHA256.file(path).hexdigest
end

def sha256_bytes(bytes)
  Digest::SHA256.hexdigest(bytes)
end

summary = { "script" => "02_make_artifacts.rb", "tracks" => {} }

def record(summary, key, value)
  summary["tracks"][key] = value
  puts "[#{key}] #{JSON.generate(value)}"
end

# ---------------------------------------------------------------------------
# 1) Thin arm64 original: synthesized binary -> ruby-macho ad-hoc signature.
# ---------------------------------------------------------------------------
thin_orig = File.join(ART, "thin-arm64/original/hello_arm64_original.bin")
thin_mod  = File.join(ART, "thin-arm64/modified/hello_arm64_loadrecord.bin")
FileUtils.cp(File.join(BUILD, "hello-arm64"), thin_orig)
MachO.codesign!(thin_orig)

thin_m = MachO::MachOFile.new(thin_orig)
thin_sig = thin_m[:LC_CODE_SIGNATURE].first
thin_sig_range = thin_m.serialize.byteslice(thin_sig.dataoff, thin_sig.datasize)
record(summary, "thin-arm64-original", {
  "path" => thin_orig,
  "size" => File.size(thin_orig),
  "sha256" => sha256_file(thin_orig),
  "arch" => thin_m.cputype,
  "rpath" => thin_m[:LC_RPATH].first.path.to_s,
  "lc_code_signature" => { "dataoff" => thin_sig.dataoff, "datasize" => thin_sig.datasize },
  "signature_blob_sha256" => sha256_bytes(thin_sig_range),
})

# ---------------------------------------------------------------------------
# 2) Universal original master: lipo fat -> ruby-macho signs every slice and
#    rebuilds the fat layout via FatFile#codesign! / repopulate_resized.
#    A byte-identical copy is the preserved original for scenario B.
# ---------------------------------------------------------------------------
fat_layout_orig = File.join(ART, "fat-layout/original/hello_fat_original.bin")
fat_load_orig   = File.join(ART, "fat-loadmod/original/hello_fat_original.bin")
FileUtils.cp(File.join(BUILD, "hello-fat"), fat_layout_orig)
MachO.codesign!(fat_layout_orig)
FileUtils.cp(fat_layout_orig, fat_load_orig)
raise "fat original copies diverged" unless File.binread(fat_layout_orig) == File.binread(fat_load_orig)

fat0 = MachO::FatFile.new(fat_layout_orig)
fat_orig_table = fat0.fat_archs.zip(fat0.machos).map do |arch, macho|
  sig = macho[:LC_CODE_SIGNATURE].first
  {
    "arch" => macho.cputype.to_s,
    "cputype" => arch.cputype, "cpusubtype" => arch.cpusubtype,
    "fat_offset" => arch.offset, "fat_size" => arch.size, "align_log2" => arch.align,
    "slice_size" => macho.serialize.bytesize,
    "slice_sha256" => sha256_bytes(macho.serialize),
    "cd_dataoff" => sig.dataoff, "cd_datasize" => sig.datasize,
    "signature_blob_sha256" => sha256_bytes(macho.serialize.byteslice(sig.dataoff, sig.datasize)),
    "rpath" => macho[:LC_RPATH].first&.path&.to_s,
  }
end
record(summary, "fat-original-master", {
  "path" => fat_layout_orig,
  "copy_for_loadmod" => fat_load_orig,
  "size" => File.size(fat_layout_orig),
  "sha256" => sha256_file(fat_layout_orig),
  "copy_sha256_equal" => sha256_file(fat_layout_orig) == sha256_file(fat_load_orig),
  "slices" => fat_orig_table,
})

# ---------------------------------------------------------------------------
# 3) Scenario A: layout-only relayout of the signed universal file.
#    New order (reverse) and 2^14 alignment for every slice; slice payloads
#    are the exact MachOFile#serialize bytes from the original fat.
# ---------------------------------------------------------------------------
fat_layout_mod = File.join(ART, "fat-layout/modified/hello_fat_layout_only.bin")
fat = MachO::FatFile.new(fat_layout_orig)
source_entries = fat.fat_archs.zip(fat.machos).map do |arch, macho|
  {
    cputype: arch.cputype,
    cpusubtype: arch.cpusubtype,
    old_offset: arch.offset,
    old_size: arch.size,
    old_align: arch.align,
    arch_sym: macho.cputype,
    slice: macho.serialize,
  }
end

fa_klass = MachO::Headers::FatArch
fh_klass = MachO::Headers::FatHeader
header_size = MachO::Headers::FatHeader.bytesize + (source_entries.size * fa_klass.bytesize)

# New layout policy: reverse order, all slices on 16 KiB (2^14) boundaries.
new_layout = source_entries.reverse.map do |entry|
  align_log2 = 14
  alignment = 2**align_log2
  offset = (header_size + 0) # placeholder, recomputed sequentially below
  { entry: entry, align_log2: align_log2 }
end

cursor = header_size
planned = new_layout.map do |item|
  alignment = 2**item[:align_log2]
  new_offset = (cursor + alignment - 1) & ~(alignment - 1)
  pad = new_offset - cursor
  merged = item.merge(new_offset: new_offset,
                     padding: pad,
                     new_size: item[:entry][:slice].bytesize)
  cursor = new_offset + item[:entry][:slice].bytesize
  merged
end

out = +fh_klass.new(MachO::Headers::FAT_MAGIC, planned.size).serialize
arch_records = +""
bodies = +"".b
planned.each do |plan|
  e = plan[:entry]
  arch_records << fa_klass.new(e[:cputype], e[:cpusubtype],
                               plan[:new_offset], plan[:new_size],
                               plan[:align_log2]).serialize
  bodies << ("\x00".b * plan[:padding])
  bodies << e[:slice]
end
File.binwrite(fat_layout_mod, out + arch_records + bodies)

# Re-parse the relayout result with ruby-macho and prove slice identity.
relaid = MachO::FatFile.new_from_bin(File.binread(fat_layout_mod))
raise "relayout arch count mismatch" unless relaid.fat_archs.size == source_entries.size
relayout_table = relaid.fat_archs.zip(relaid.machos).map do |arch, macho|
  src = source_entries.find { |e| e[:arch_sym] == macho.cputype }
  identical = macho.serialize == src[:slice]
  raise "slice content changed during relayout for #{macho.cputype}" unless identical
  {
    "arch" => macho.cputype.to_s,
    "old_offset" => src[:old_offset], "old_size" => src[:old_size], "old_align_log2" => src[:old_align],
    "new_offset" => arch.offset, "new_size" => arch.size, "new_align_log2" => arch.align,
    "slice_byte_identical" => identical,
    "slice_sha256" => sha256_bytes(macho.serialize),
  }
end
# padding actually inserted before each new slice (planned order == reparse order)
relayout_table.each_with_index do |row, i|
  plan = planned[i]
  row["padding_bytes_before_slice"] = plan[:padding]
end
record(summary, "fat-layout-only-modified", {
  "path" => fat_layout_mod,
  "size" => File.size(fat_layout_mod),
  "sha256" => sha256_file(fat_layout_mod),
  "outer_sha_changed_vs_original" => sha256_file(fat_layout_mod) != sha256_file(fat_layout_orig),
  "slices" => relayout_table,
})

# ---------------------------------------------------------------------------
# 4) Thin modified: rewrite the LC_RPATH load record in the signed thin slice
#    via ruby-macho; the embedded signature directory is left untouched.
# ---------------------------------------------------------------------------
thin_mod_m = MachO::MachOFile.new(thin_orig)
raise "thin rpath mismatch" unless thin_mod_m[:LC_RPATH].first.path.to_s == OLD_RPATH
thin_mod_sig_before = thin_mod_m[:LC_CODE_SIGNATURE].first
thin_mod_sig_blob_before = thin_mod_m.serialize.byteslice(thin_mod_sig_before.dataoff, thin_mod_sig_before.datasize)
thin_mod_m.change_rpath(OLD_RPATH, NEW_RPATH)
thin_mod_m.write(thin_mod)

thin_reopen = MachO::MachOFile.new(thin_mod)
thin_sig_after = thin_reopen[:LC_CODE_SIGNATURE].first
thin_sig_blob_after = thin_reopen.serialize.byteslice(thin_sig_after.dataoff, thin_sig_after.datasize)
record(summary, "thin-loadrecord-modified", {
  "path" => thin_mod,
  "size" => File.size(thin_mod),
  "original_size" => File.size(thin_orig),
  "size_preserved" => File.size(thin_mod) == File.size(thin_orig),
  "sha256" => sha256_file(thin_mod),
  "outer_sha_changed" => sha256_file(thin_mod) != sha256_file(thin_orig),
  "rpath_after" => thin_reopen[:LC_RPATH].first.path.to_s,
  "lc_code_signature_unchanged" =>
    thin_sig_after.dataoff == thin_mod_sig_before.dataoff &&
    thin_sig_after.datasize == thin_mod_sig_before.datasize &&
    thin_sig_blob_after == thin_mod_sig_blob_before,
  "signature_blob_sha256" => sha256_bytes(thin_sig_blob_after),
})

# ---------------------------------------------------------------------------
# 5) Scenario B: modify ONLY the arm64 slice's LC_RPATH inside the universal
#    file; write back through FatFile's raw-slice repopulation path. The
#    x86_64 slice and every signature blob stay byte-identical.
# ---------------------------------------------------------------------------
fat_load_mod = File.join(ART, "fat-loadmod/modified/hello_fat_arm64_loadrecord.bin")
fl = MachO::FatFile.new(fat_load_orig)
arm_index = fl.machos.index { |m| m.cputype == :arm64 }
raise "arm64 slice not found" if arm_index.nil?
arm = fl.machos[arm_index]
x86 = fl.machos.find { |m| m.cputype == :x86_64 }
raise "x86_64 slice not found" if x86.nil?

arm_arch_before = fl.fat_archs[arm_index]
arm_slice_before = arm.serialize.dup
arm_sig_before_cmd = arm[:LC_CODE_SIGNATURE].first
arm_sig_blob_before = arm.serialize.byteslice(arm_sig_before_cmd.dataoff, arm_sig_before_cmd.datasize)
x86_slice_before = x86.serialize.dup
x86_sig_before_cmd = x86[:LC_CODE_SIGNATURE].first
x86_sig_blob_before = x86.serialize.byteslice(x86_sig_before_cmd.dataoff, x86_sig_before_cmd.datasize)
arch_header_before = fl.fat_archs.map { |a| [a.cputype, a.cpusubtype, a.offset, a.size, a.align] }

raise "arm64 rpath mismatch" unless arm[:LC_RPATH].first.path.to_s == OLD_RPATH
arm.change_rpath(OLD_RPATH, NEW_RPATH)
raise "arm64 slice length changed" unless arm.serialize.bytesize == arm_arch_before.size

fl.send(:repopulate_raw_machos)
fl.write(fat_load_mod)

fl2 = MachO::FatFile.new(fat_load_mod)
arm2 = fl2.machos[arm_index]
x862 = fl2.machos.find { |m| m.cputype == :x86_64 }
arm_sig_after_cmd = arm2[:LC_CODE_SIGNATURE].first
arm_sig_blob_after = arm2.serialize.byteslice(arm_sig_after_cmd.dataoff, arm_sig_after_cmd.datasize)
x86_sig_after_cmd = x862[:LC_CODE_SIGNATURE].first
x86_sig_blob_after = x862.serialize.byteslice(x86_sig_after_cmd.dataoff, x86_sig_after_cmd.datasize)
arch_header_after = fl2.fat_archs.map { |a| [a.cputype, a.cpusubtype, a.offset, a.size, a.align] }

record(summary, "fat-loadmod-modified", {
  "path" => fat_load_mod,
  "size" => File.size(fat_load_mod),
  "original_size" => File.size(fat_load_orig),
  "sha256" => sha256_file(fat_load_mod),
  "outer_sha_changed" => sha256_file(fat_load_mod) != sha256_file(fat_load_orig),
  "fat_header_layout_unchanged" => arch_header_before == arch_header_after,
  "modified_arch" => "arm64",
  "arm64" => {
    "rpath_after" => arm2[:LC_RPATH].first.path.to_s,
    "slice_sha_before" => sha256_bytes(arm_slice_before),
    "slice_sha_after" => sha256_bytes(arm2.serialize),
    "slice_content_changed" => arm2.serialize != arm_slice_before,
    "lc_code_signature_unchanged" =>
      arm_sig_after_cmd.dataoff == arm_sig_before_cmd.dataoff &&
      arm_sig_after_cmd.datasize == arm_sig_before_cmd.datasize &&
      arm_sig_blob_after == arm_sig_blob_before,
    "signature_blob_sha256" => sha256_bytes(arm_sig_blob_after),
  },
  "untouched_arch" => "x86_64",
  "x86_64" => {
    "slice_sha_before" => sha256_bytes(x86_slice_before),
    "slice_sha_after" => sha256_bytes(x862.serialize),
    "slice_byte_identical" => x862.serialize == x86_slice_before,
    "signature_blob_byte_identical" => x86_sig_blob_after == x86_sig_blob_before,
    "signature_blob_sha256" => sha256_bytes(x86_sig_blob_after),
    "rpath_still_approved" => x862[:LC_RPATH].first.path.to_s,
  },
})

File.write(File.join(EVID, "ruby_driver_summary.json"), JSON.pretty_generate(summary))
puts "[done] artifacts written under #{ART}"
