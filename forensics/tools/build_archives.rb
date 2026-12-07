# frozen_string_literal: true

# Deterministically builds the two supplier archives used by the encoding-evidence
# forensic walkthrough (forensics/REPORT.md):
#
#   archives/supplier_a_utf8_bom.csv  — supplier A: UTF-8 WITH a UTF-8 BOM,
#                                       multibyte Chinese fields (3 bytes/char)
#   archives/supplier_b_gb18030.csv   — supplier B: GB18030 WITHOUT BOM,
#                                       the SAME logical table (2 bytes/char)
#
# Both files are byte-deterministic: rerunning this script reproduces identical
# bytes and sha256 digests. The logical table is the single source of truth;
# only the character encoding (and the BOM prefix) differs.
#
# Usage (from the repository root):
#   .feedback/bundle-env exec ruby forensics/tools/build_archives.rb

require 'digest'
require 'json'
require 'fileutils'

ROOT = File.expand_path('..', __dir__)
ARCHIVE_DIR = File.join(ROOT, 'archives')
FileUtils.mkdir_p(ARCHIVE_DIR)

UTF8_BOM = "\xEF\xBB\xBF".b

# Canonical logical table — identical after correct decoding of either archive.
# Header is ASCII snake_case so row keys are stable across encodings; the
# `material` and `remark` columns carry the multibyte evidence (Chinese plus
# full-width punctuation; no ASCII comma/quote inside the values, so the
# minimal raw fragment is exactly the field's source bytes).
CANONICAL_TABLE = [
  %w[supplier_id batch_no material remark],
  ['SUP-001', 'PC-20261208-01', '铜接头', '华东仓补货（加急）'],
  ['SUP-002', 'PC-20261208-02', '密封圈', '质检合格·随附合格证'],
  ['SUP-003', 'PC-20261209-01', '不锈钢法兰', '西北项目备用·含质保书'],
].freeze

logical_csv = (CANONICAL_TABLE.map { |row| row.join(',') } + ['']).join("\n")
# The above produces "h\nd1\nd2\nd3\n" (the trailing '' joined after the last row).
raise 'generator internal error' unless logical_csv.end_with?("\n")

def write_archive(path, bytes)
  File.binwrite(path, bytes)
  {
    path: File.basename(path),
    absolute_path: path,
    size_bytes: bytes.bytesize,
    sha256: Digest::SHA256.hexdigest(bytes),
    bytes_hex_head: bytes.byteslice(0, 16).unpack1('H*'),
  }
end

a_path = File.join(ARCHIVE_DIR, 'supplier_a_utf8_bom.csv')
b_path = File.join(ARCHIVE_DIR, 'supplier_b_gb18030.csv')

a_bytes = UTF8_BOM + logical_csv.encode('UTF-8').b
b_bytes = logical_csv.encode('GB18030').b

a_meta = write_archive(a_path, a_bytes)
b_meta = write_archive(b_path, b_bytes)

manifest = {
  schema: 'supplier-encoding-evidence-archives/v1',
  generated_by: 'forensics/tools/build_archives.rb',
  coordinate_convention: 'zero_based_half_open_byte_offsets_from_original_source_start',
  canonical_table: CANONICAL_TABLE,
  logical_csv_utf8: logical_csv,
  archives: {
    supplier_a: a_meta.merge(
      encoding: 'UTF-8',
      has_bom: true,
      bom_bytes_hex: UTF8_BOM.unpack1('H*'),
      bom_bytesize: UTF8_BOM.bytesize,
      line_ending: 'LF',
      multibyte_fields: %w[material remark],
      bytes_per_multibyte_char: 'UTF-8: 3 for CJK/full-width punctuation'
    ),
    supplier_b: b_meta.merge(
      encoding: 'GB18030',
      has_bom: false,
      bom_bytes_hex: nil,
      bom_bytesize: 0,
      line_ending: 'LF',
      multibyte_fields: %w[material remark],
      bytes_per_multibyte_char: 'GB18030: 2 for CJK/full-width punctuation'
    ),
  },
  note: 'The two archives decode to the same logical table. Identical record ' \
        'values therefore map to different byte ranges because the encodings ' \
        'use different multibyte widths and only supplier A carries a BOM.',
}

File.write(File.join(ARCHIVE_DIR, 'MANIFEST.json'), JSON.pretty_generate(manifest) + "\n")

puts "Wrote #{a_meta[:path]}  #{a_meta[:size_bytes]} bytes  sha256=#{a_meta[:sha256][0, 16]}…  BOM efbbbf"
puts "Wrote #{b_meta[:path]}  #{b_meta[:size_bytes]} bytes  sha256=#{b_meta[:sha256][0, 16]}…  no BOM (GB18030)"
puts "Manifest: #{File.join(ARCHIVE_DIR, 'MANIFEST.json')}"
