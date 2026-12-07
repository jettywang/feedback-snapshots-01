# frozen_string_literal: true

# End-to-end acceptance driver for the encoding-evidence feature.
#
# It reconciles the two supplier archives (forensics/archives):
#   * supplier_a_utf8_bom.csv — UTF-8 + BOM + multibyte fields
#   * supplier_b_gb18030.csv  — GB18030, no BOM, same logical table
#
# For EVERY read it enables `encoding_evidence: true` and verifies:
#   1. explicit-encoding reads of both archives produce the identical table;
#   2. the normal automatic (default) read handles the BOM archive and honestly
#      flags the GB18030 archive as undecoded-by-default (negative control);
#   3. every evidenced multibyte field range is read back as the minimal raw
#      byte fragment from the original archive and compared to the output value;
#   4. byte ranges tile the original file, stay in bounds and are monotonic;
#   5. a forward-only (non-seekable) source yields the SAME coordinates as the
#      seekable file and its ranges are verifiable by a forward checkpoint
#      pass without seeking.
#
# Outputs:
#   forensics/evidence/verification_report.json  (machine-readable)
#   stdout is the human-readable audit log (tee it to verification_output.txt)
#
# Usage (repo root):
#   .feedback/bundle-env exec ruby forensics/tools/verify_evidence.rb

require 'json'
require 'digest'
require 'stringio'
require 'fileutils'
require 'time'

FORENSICS_DIR = File.expand_path('..', __dir__)
REPO_ROOT = File.expand_path('../..', __dir__)
ARCHIVE_DIR = File.join(FORENSICS_DIR, 'archives')
EVIDENCE_DIR = File.join(FORENSICS_DIR, 'evidence')
LIB_DIR = File.join(REPO_ROOT, 'lib')
$LOAD_PATH.unshift(LIB_DIR) unless $LOAD_PATH.include?(LIB_DIR)

require 'smarter_csv'

A_PATH = File.join(ARCHIVE_DIR, 'supplier_a_utf8_bom.csv')
B_PATH = File.join(ARCHIVE_DIR, 'supplier_b_gb18030.csv')
A_BYTES = File.binread(A_PATH)
B_BYTES = File.binread(B_PATH)
MANIFEST = JSON.parse(File.read(File.join(ARCHIVE_DIR, 'MANIFEST.json')))

# A source that can ONLY be read forward: it exposes #gets/#read but no
# #rewind/#pos/#seek, exactly like a pipe / STDIN / a one-pass network stream.
class ForwardOnlyIO
  def initialize(raw_bytes, external_encoding = nil)
    @io = StringIO.new(raw_bytes.b)
    @external_encoding = external_encoding ? Encoding.find(external_encoding) : nil
  end

  def read(num_bytes = nil)
    @io.read(num_bytes)
  end

  def gets(sep = $/, _limit = nil)
    @io.gets(sep)
  end

  def readline(sep = $/)
    @io.readline(sep)
  end

  def each_char(&block)
    @io.each_char(&block)
  end

  def eof?
    @io.eof?
  end

  def close
    nil
  end

  def external_encoding
    @external_encoding
  end

  def internal_encoding
    nil
  end
  # Intentionally no rewind / pos / seek / pos= — any attempt is NoMethodError.
end

$checks = []
$fragment_audits = []
$coordinate_tables = {}
$run_summaries = {}

def record_check(id, description, passed, detail = nil)
  $checks << { id: id, description: description, passed: !!passed, detail: detail }
  mark = passed ? 'PASS' : 'FAIL'
  puts "  [#{mark}] #{id}  #{description}"
  puts "         #{detail}" if detail && detail != true
  passed
end

def json_safe(value)
  case value
  when Hash
    value.each_with_object({}) { |(key, val), out| out[key.to_s] = json_safe(val) }
  when Array
    value.map { |item| json_safe(item) }
  when String
    value.valid_encoding? ? value : { '_invalid_utf8_bytes_hex' => value.b.unpack1('H*') }
  else
    value
  end
end

def run_read(label, input, options, source_bytes, source_encoding)
  puts "\n=== READ #{label} ==="
  puts "  input=#{input.inspect[0, 70]}  options=#{options.inspect}"
  reader = SmarterCSV::Reader.new(input, options.merge(encoding_evidence: true, verbose: :quiet))
  rows = reader.process
  evidence = reader.encoding_evidence

  coord = evidence[:records].map do |record|
    {
      role: record[:role],
      row_index: record[:row_index],
      csv_line_number: record[:csv_line_number],
      file_line_number: record[:file_line_number],
      byte_start: record[:byte_start],
      byte_end: record[:byte_end],
      byte_length: record[:byte_length],
      fields: Array(record[:fields]).map do |field|
        {
          name: field[:name],
          byte_start: field[:byte_start],
          byte_end: field[:byte_end],
          bytesize: field[:bytesize],
        }
      end,
    }
  end
  $coordinate_tables[label] = coord
  $run_summaries[label] = {
    basis: evidence[:encoding][:basis],
    effective_source_encoding: evidence[:encoding][:effective_source_encoding],
    requested_option: evidence[:encoding][:requested_option],
    bom: evidence[:encoding][:bom],
    input: evidence[:input],
    totals: evidence[:totals],
  }
  puts "  encoding=#{evidence[:encoding][:effective_source_encoding]} " \
       "basis=#{evidence[:encoding][:basis]} bom=#{evidence[:encoding][:bom] && evidence[:encoding][:bom][:bytes_hex]}"
  puts "  rows=#{rows.size} data_records_evidenced=#{evidence[:totals][:data_rows]}"

  audit_fragments(label, evidence, rows, source_bytes, source_encoding)
  audit_coordinates(label, evidence, source_bytes)
  [rows, evidence]
end

def audit_fragments(label, evidence, rows, source_bytes, source_encoding)
  evidence[:records].each do |record|
    next unless record[:role] == :data

    record[:fields].each do |field|
      next unless field[:output_value].is_a?(String)

      start = field[:byte_start]
      stop = field[:byte_end]
      next if start.nil? || stop.nil?

      fragment = source_bytes.b.byteslice(start, stop - start)
      output = field[:output_value]

      # First try the forensic readback: decode the minimal fragment with the
      # encoding the run actually used and compare against the output value.
      decoded = fragment.dup.force_encoding(source_encoding).encode(
        'UTF-8', invalid: :replace, undef: :replace, replace: ''
      )
      if output == decoded
        passed = true
        comparison = 'decoded-fragment == output value'
      else
        # The run used the UTF-8 default on bytes that are not valid UTF-8
        # (the GB18030 negative control). SmarterCSV's lenient path preserves
        # the raw bytes in the output, so the verifiable identity is now
        # byte-for-byte between the fragment and the output string.
        decoded = fragment.dup.force_encoding('UTF-8')
        passed = fragment.b == output.b
        comparison = 'raw-fragment bytes == output bytes (invalid-UTF-8 default read)'
      end

      audit = {
        run: label,
        row_index: record[:row_index],
        field: field[:name],
        range: [start, stop],
        fragment_bytesize: fragment&.bytesize,
        fragment_hex: fragment&.unpack1('H*'),
        source_encoding: source_encoding,
        comparison: comparison,
        decoded_fragment: decoded,
        output_value: output,
        passed: passed,
      }
      $fragment_audits << audit

      if %w[material remark].include?(field[:name])
        puts "  fragment #{label} row##{record[:row_index]} #{field[:name]} " \
             "[#{start},#{stop}) #{fragment&.bytesize}B #{fragment&.unpack1('H*')[0, 24]}… " \
             "=> #{output.inspect[0, 40]} #{passed ? 'MATCH' : 'MISMATCH'}"
      end
      record_check("fragment:#{label}:#{record[:row_index]}:#{field[:name]}",
                   "minimal raw fragment at #{field[:name]} range [#{start},#{stop}) matches output",
                   passed,
                   "comparison=#{comparison}")
    end
  end
end

def audit_coordinates(label, evidence, source_bytes)
  size = source_bytes.bytesize
  ranges = evidence[:records].map { |r| [r[:byte_start], r[:byte_end]] }.compact
  in_bounds = ranges.all? { |start, stop| start >= 0 && stop <= size && stop > start }
  record_check("coords-in-bounds:#{label}", 'all record ranges lie within the original bytes', in_bounds,
               "file_size=#{size} ranges=#{ranges.inspect}")

  monotonic = ranges.each_cons(2).all? { |(s1, e1), (s2, _e2)| s2 >= e1 }
  record_check("coords-monotonic:#{label}", 'record ranges are ordered and non-overlapping', monotonic, ranges.inspect)

  first = evidence[:records].first
  expected_first_start = evidence[:encoding][:bom] ? evidence[:encoding][:bom][:bytesize] : 0
  first_ok = first && first[:byte_start] == expected_first_start
  record_check("coords-first:#{label}",
               "first record starts after the BOM (#{expected_first_start})",
               first_ok, "first_start=#{first && first[:byte_start]}")

  last_end = evidence[:records].map { |r| r[:byte_end] }.compact.max
  tiling = last_end == size
  record_check("coords-tile-eof:#{label}", 'traced records tile the archive up to EOF', tiling,
               "last_end=#{last_end} file_size=#{size}")

  field_ok = evidence[:records].all? do |record|
    Array(record[:fields]).all? do |field|
      field[:byte_start].nil? ||
        (field[:byte_start] >= record[:byte_start] && field[:byte_end] <= record[:byte_end] &&
         field[:byte_end] >= field[:byte_start])
    end
  end
  record_check("coords-fields:#{label}", 'field ranges stay inside their record range', field_ok)
end

# Forward-only checkpoint capture: walk a FRESH forward-only source line by
# line with a byte cursor and harvest the exact target window using only the
# evidenced offsets — no seek/rewind.
def forward_checkpoint_harvest(source_bytes, target_start, target_end)
  io = ForwardOnlyIO.new(source_bytes, 'UTF-8')
  cursor = 0
  harvested = ''.b
  while (line = io.gets("\n"))
    raw = line.b
    line_start = cursor
    line_end = cursor + raw.bytesize
    cursor = line_end
    next if line_end <= target_start || line_start >= target_end

    overlap_start = [target_start - line_start, 0].max
    overlap_end = [target_end - line_start, raw.bytesize].min
    harvested << raw.byteslice(overlap_start, overlap_end - overlap_start)
    break if cursor >= target_end
  end
  harvested
end

puts '####################################################################'
puts '# Supplier encoding-evidence verification — FB-20261208-WORK-58613'
puts "Ruby #{RUBY_VERSION} (#{RUBY_ENGINE}), SmarterCSV #{SmarterCSV::VERSION}, " \
     "C acceleration loaded=#{SmarterCSV::Parser.respond_to?(:parse_csv_line_c)}"
puts "A=#{A_PATH} (#{A_BYTES.bytesize}B sha256=#{Digest::SHA256.hexdigest(A_BYTES)[0, 16]}…)"
puts "B=#{B_PATH} (#{B_BYTES.bytesize}B sha256=#{Digest::SHA256.hexdigest(B_BYTES)[0, 16]}…)"
puts '####################################################################'

# ---------------------------------------------------------------------------
# 1) Explicit encoding re-check (the mandated 显式编码复核)
# ---------------------------------------------------------------------------
rows_a_explicit, ev_a_explicit = run_read(
  'A_explicit_utf8', A_PATH, { file_encoding: 'utf-8' }, A_BYTES, 'UTF-8'
)
rows_b_explicit, ev_b_explicit = run_read(
  'B_explicit_gb18030', B_PATH, { file_encoding: 'gb18030' }, B_BYTES, 'GB18030'
)

# ---------------------------------------------------------------------------
# 2) Normal automatic read re-check (the mandated 正常自动读取复核)
#    Defaults: file_encoding 'utf-8', col_sep/row_sep :auto, BOM stripping.
# ---------------------------------------------------------------------------
rows_a_auto, ev_a_auto = run_read(
  'A_auto_default', A_PATH, {}, A_BYTES, 'UTF-8'
)
rows_b_auto, ev_b_auto = run_read(
  'B_auto_default_negative_control', B_PATH, {}, B_BYTES, 'UTF-8'
)

# ---------------------------------------------------------------------------
# 3) Forward-only sources (只能向前读) — same coordinates, verifiable checkpoints
# ---------------------------------------------------------------------------
rows_a_forward, ev_a_forward = run_read(
  'A_forward_only_utf8_bom', ForwardOnlyIO.new(A_BYTES, 'UTF-8'), {}, A_BYTES, 'UTF-8'
)
rows_b_forward, ev_b_forward = run_read(
  'B_forward_only_gb18030', ForwardOnlyIO.new(B_BYTES, 'GB18030'),
  { file_encoding: 'gb18030' }, B_BYTES, 'GB18030'
)

# ---------------------------------------------------------------------------
# 4) Table reconciliation: both archives decode to the SAME table
# ---------------------------------------------------------------------------
canonical = MANIFEST['canonical_table']
expected_rows = canonical[1..].map { |row| canonical[0].zip(row).to_h.transform_keys(&:to_sym) }

record_check('table:A_explicit==B_explicit',
             'explicit UTF-8(BOM) and explicit GB18030 reads yield identical rows',
             rows_a_explicit == rows_b_explicit,
             "rows=#{rows_a_explicit.size}")
record_check('table:A_auto==canonical',
             'normal automatic read of the BOM archive yields the canonical table',
             rows_a_auto == expected_rows,
             rows_a_auto.inspect[0, 160])
record_check('table:A_explicit==canonical',
             'explicit UTF-8 read of the BOM archive yields the canonical table',
             rows_a_explicit == expected_rows)
record_check('table:B_explicit==canonical',
             'explicit GB18030 read yields the canonical table',
             rows_b_explicit == expected_rows)
record_check('table:A_forward==canonical',
             'forward-only BOM stream yields the canonical table',
             rows_a_forward == expected_rows)
record_check('table:B_forward==canonical',
             'forward-only GB18030 stream with explicit encoding yields the canonical table',
             rows_b_forward == expected_rows)

# The default auto read of the GB archive must NOT silently equal the table:
# this is the forensic finding that surface ASCII columns agree while the
# multibyte field does not decode without an explicit encoding.
b_auto_remark = rows_b_auto.first[:remark]
record_check('negative:B_auto_multibyte_not_decoded',
             'default UTF-8 auto read of GB18030 leaves the multibyte field invalid',
             b_auto_remark.is_a?(String) && !b_auto_remark.valid_encoding?,
             "remark=#{b_auto_remark.inspect[0, 60]}")
record_check('negative:B_auto_ascii_columns_still_match',
             'ASCII surface columns (supplier_id/batch_no) still match under the default read',
             rows_b_auto.first[:supplier_id] == 'SUP-001' &&
               rows_b_auto.first[:batch_no] == 'PC-20261208-01')

# ---------------------------------------------------------------------------
# 5) Forward-only coordinate equivalence + checkpoint harvest
# ---------------------------------------------------------------------------
seek_coord = $coordinate_tables['A_explicit_utf8']
forward_coord = $coordinate_tables['A_forward_only_utf8_bom']
coord_equal = seek_coord.each_with_index.all? do |record, index|
  other = forward_coord[index]
  record[:byte_start] == other[:byte_start] && record[:byte_end] == other[:byte_end]
end
record_check('forward:coordinates_match_seekable_file',
             'forward-only PeekableIO run reports the same byte ranges as the file path run',
             coord_equal)

target = ev_a_explicit[:records].find { |r| r[:role] == :data && r[:row_index] == 0 }
target_field = target[:fields].find { |f| f[:name] == 'remark' }
harvested = forward_checkpoint_harvest(A_BYTES, target_field[:byte_start], target_field[:byte_end])
ground_truth = A_BYTES.byteslice(target_field[:byte_start], target_field[:byte_end] - target_field[:byte_start])
record_check('forward:checkpoint_harvest_matches_range',
             'a forward-only line pass harvests the evidenced window without seeking',
             harvested.b == ground_truth.b &&
               harvested.force_encoding('UTF-8') == target_field[:output_value],
             "window=[#{target_field[:byte_start]},#{target_field[:byte_end]}) harvested=#{harvested.bytesize}B")

# A consumed forward-only wrapper must not offer random re-access.
forward_io = ForwardOnlyIO.new(A_BYTES)
forward_io.gets("\n")
record_check('forward:no_rewind_api',
             'the forward-only source exposes no rewind/pos/seek (random re-access impossible)',
             !forward_io.respond_to?(:rewind) && !forward_io.respond_to?(:seek) && !forward_io.respond_to?(:pos))

# ---------------------------------------------------------------------------
# 6) Class-level API exposes the same evidence
# ---------------------------------------------------------------------------
SmarterCSV.process(B_PATH, file_encoding: 'gb18030', encoding_evidence: true, verbose: :quiet)
class_ev = SmarterCSV.encoding_evidence
record_check('api:SmarterCSV.encoding_evidence',
             'SmarterCSV.process stores evidence on the thread-local accessor',
             class_ev && class_ev[:encoding][:basis] == :explicit_option &&
               class_ev[:totals][:data_rows] == 3)

SmarterCSV.process(A_PATH, verbose: :quiet) # option absent -> no evidence
record_check('api:default_no_evidence',
             'ordinary reads without encoding_evidence: true return nil evidence',
             SmarterCSV.encoding_evidence.nil?)

# ---------------------------------------------------------------------------
# Report artifact
# ---------------------------------------------------------------------------
passed_count = $checks.count { |check| check[:passed] }
failed_checks = $checks.reject { |check| check[:passed] }

report = {
  question_id: 'FB-20261208-WORK-58613',
  generated_at: Time.now.utc.iso8601,
  environment: {
    ruby_version: RUBY_VERSION,
    ruby_engine: RUBY_ENGINE,
    smarter_csv_version: SmarterCSV::VERSION,
    c_acceleration_loaded: SmarterCSV::Parser.respond_to?(:parse_csv_line_c),
  },
  archives: {
    supplier_a: { path: A_PATH, bytesize: A_BYTES.bytesize, sha256: Digest::SHA256.hexdigest(A_BYTES),
                  encoding: 'UTF-8', bom: 'efbbbf' },
    supplier_b: { path: B_PATH, bytesize: B_BYTES.bytesize, sha256: Digest::SHA256.hexdigest(B_BYTES),
                  encoding: 'GB18030', bom: nil },
  },
  coordinate_convention: SmarterCSV::EncodingEvidence::COORDINATE_CONVENTION,
  run_summaries: $run_summaries,
  coordinate_tables: $coordinate_tables,
  fragment_audits: $fragment_audits.map { |audit| json_safe(audit) },
  checks: $checks,
  summary: { total: $checks.size, passed: passed_count, failed: failed_checks.size },
}

FileUtils.mkdir_p(EVIDENCE_DIR) unless Dir.exist?(EVIDENCE_DIR)
File.write(File.join(EVIDENCE_DIR, 'verification_report.json'),
           JSON.pretty_generate(json_safe(report)) + "\n")

puts "\n####################################################################"
puts "CHECKS: #{passed_count}/#{$checks.size} passed"
if failed_checks.empty?
  puts 'ALL VERIFICATION CHECKS PASSED'
else
  puts "FAILURES:"
  failed_checks.each { |check| puts "  - [#{check[:id]}] #{check[:description]} :: #{check[:detail].inspect[0, 200]}" }
end
puts "JSON report: #{File.join(EVIDENCE_DIR, 'verification_report.json')}"
puts '####################################################################'

exit(failed_checks.empty? ? 0 : 1)
