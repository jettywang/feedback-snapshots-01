# frozen_string_literal: true

# Forward-only read example for the encoding-evidence walkthrough.
#
# The two supplier archives are ordinary seekable files, so every evidenced
# byte range can afterwards be re-read randomly and compared. This script adds
# the constrained case the acceptance asks for: a source that can ONLY be read
# forward (a pipe / STDIN / a one-pass stream wrapper with no rewind, pos or
# seek). It shows:
#
#   1. SmarterCSV still produces the same table AND the same byte coordinates
#      through a forward-only source (PeekableIO replays its detection buffer
#      and corrects the BOM prefix);
#   2. the evidenced positions remain verifiable in a single forward pass by
#      using the offsets as checkpoints while the byte cursor advances — no
#      seeking required;
#   3. what can NOT be done on a true one-pass stream: randomly revisit a byte
#      range after it has passed (no rewind/seek; a real pipe raises ESPIPE).
#
# Run (repo root):
#   .feedback/bundle-env exec ruby forensics/tools/forward_only_example.rb
#
# It writes forensics/evidence/forward_only_report.json and prints a narrative
# audit log (tee to forward_only_output.txt when archiving).

require 'json'
require 'fileutils'
require 'time'

FORENSICS_DIR = File.expand_path('..', __dir__)
REPO_ROOT = File.expand_path('../..', __dir__)
ARCHIVE_DIR = File.join(FORENSICS_DIR, 'archives')
EVIDENCE_DIR = File.join(FORENSICS_DIR, 'evidence')
$LOAD_PATH.unshift(File.join(REPO_ROOT, 'lib'))

require 'smarter_csv'

A_PATH = File.join(ARCHIVE_DIR, 'supplier_a_utf8_bom.csv')
A_BYTES = File.binread(A_PATH)

# A minimal forward-only source: the read contract only. It backs onto a
# StringIO for deterministic bytes but deliberately does NOT expose
# rewind/pos/seek, so SmarterCSV treats it like a pipe and wraps it in
# PeekableIO. `external_encoding` mirrors a stream that reports UTF-8 metadata.
class ForwardOnlyStream
  def initialize(raw_bytes, external_encoding: 'UTF-8')
    @buffer = StringIO.new(raw_bytes.b)
    @external_encoding = Encoding.find(external_encoding)
  end

  def read(num_bytes = nil)
    @buffer.read(num_bytes)
  end

  def gets(sep = $/)
    @buffer.gets(sep)
  end

  def readline(sep = $/)
    @buffer.readline(sep)
  end

  def each_char(&block)
    @buffer.each_char(&block)
  end

  def eof?
    @buffer.eof?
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
  # No rewind / pos / seek / pos= on purpose.
end

def line(label)
  puts "\n--- #{label} ---"
end

results = { steps: [], verifiable_positions: [], limitations: [] }

def step(results, name, passed, detail)
  results[:steps] << { step: name, passed: !!passed, detail: detail }
  puts "#{passed ? '[OK]  ' : '[FAIL]'} #{name}: #{detail}"
end

puts '===================================================================='
puts ' Forward-only read example — supplier_a_utf8_bom.csv'
puts " Archive: #{A_PATH} (#{A_BYTES.bytesize} bytes, head=#{A_BYTES.byteslice(0, 3).unpack1('H*')} = UTF-8 BOM)"
puts '===================================================================='

# ---------------------------------------------------------------------------
# Step 1: evidence-enabled read through the forward-only stream.
# ---------------------------------------------------------------------------
line('Step 1 — SmarterCSV + encoding_evidence on a forward-only source')
stream = ForwardOnlyStream.new(A_BYTES)
reader = SmarterCSV::Reader.new(
  stream,
  encoding_evidence: true,
  verbose: :quiet
)
rows = reader.process
evidence = reader.encoding_evidence

target_record = evidence[:records].find { |record| record[:role] == :data && record[:row_index] == 0 }
target_field = target_record[:fields].find { |field| field[:name] == 'remark' }

puts "  decoded first data row remark = #{rows[0][:remark].inspect}"
puts "  encoding used = #{evidence[:encoding][:effective_source_encoding]} " \
     "(basis=#{evidence[:encoding][:basis]}; BOM=#{evidence[:encoding][:bom][:bytes_hex]})"
puts "  input meta    = #{evidence[:input].inspect}"
puts "  target record byte range = [#{target_record[:byte_start]}, #{target_record[:byte_end]})"
puts "  target remark field      = [#{target_field[:byte_start]}, #{target_field[:byte_end]}) " \
     "(#{target_field[:bytesize]} source bytes)"

step(results, 'forward-read-decodes-table',
     rows[0][:remark] == '华东仓补货（加急）',
     "remark=#{rows[0][:remark].inspect}")
step(results, 'forward-evidence-coordinates',
     target_record[:byte_start] == 40 && target_record[:byte_end] == 101 &&
       target_field[:byte_start] == 73 && target_field[:byte_end] == 100,
     "record=[40,101) field=[73,100) (same coordinates as the seekable file run)")

# ---------------------------------------------------------------------------
# Step 2: random-access readback on the stored archive (the normal case).
# ---------------------------------------------------------------------------
line('Step 2 — seekable archive: read back the minimal original fragment')
fragment = A_BYTES.byteslice(target_field[:byte_start], target_field[:byte_end] - target_field[:byte_start])
decoded = fragment.dup.force_encoding('UTF-8')
puts "  minimal fragment hex = #{fragment.unpack1('H*')}"
puts "  fragment decoded     = #{decoded.inspect}"
puts "  output value         = #{target_field[:output_value].inspect}"
step(results, 'seekable-fragment-readback',
     decoded == target_field[:output_value] && decoded == rows[0][:remark],
     "#{fragment.bytesize} bytes decode to the reported remark")

# ---------------------------------------------------------------------------
# Step 3: FORWARD-ONLY verification pass — walk lines with a byte cursor and
# harvest the evidenced window as the cursor crosses it (no seek).
# ---------------------------------------------------------------------------
line('Step 3 — forward-only checkpoint pass (cursor + evidenced offsets)')
check_stream = ForwardOnlyStream.new(A_BYTES)
cursor = 0
line_number = 0
captured_record_line = nil
harvested_window = ''.b
target_start = target_field[:byte_start]
target_end = target_field[:byte_end]

while (physical_line = check_stream.gets("\n"))
  raw = physical_line.b
  line_start = cursor
  line_end = cursor + raw.bytesize
  cursor = line_end
  line_number += 1

  # csv line 1 is the BOM-prefixed header; csv line 2 is the target data row.
  captured_record_line = raw if line_number == target_record[:csv_line_number]

  next if line_end <= target_start || line_start >= target_end

  overlap_start = [target_start - line_start, 0].max
  overlap_end = [target_end - line_start, raw.bytesize].min
  harvested_window << raw.byteslice(overlap_start, overlap_end - overlap_start)
  break if cursor >= target_end
end

record_ground_truth = A_BYTES.byteslice(target_record[:byte_start],
                                       target_record[:byte_end] - target_record[:byte_start])
window_ground_truth = A_BYTES.byteslice(target_start, target_end - target_start)

puts "  walked #{line_number} physical lines; cursor ended at byte #{cursor} (file size #{A_BYTES.bytesize})"
puts "  captured csv-line-#{target_record[:csv_line_number]} #{captured_record_line&.bytesize} bytes " \
     "(evidenced record span #{target_record[:byte_length]} bytes)"
puts "  harvested remark window #{harvested_window.bytesize} bytes; " \
     "hex=#{harvested_window.unpack1('H*')}"

step(results, 'forward-line-capture-matches-record-range',
     captured_record_line.b == record_ground_truth.b,
     'the line reached by forward line counting equals the evidenced record byte span')
step(results, 'forward-window-harvest-matches-minimal-fragment',
     harvested_window.b == window_ground_truth.b &&
       harvested_window.force_encoding('UTF-8') == rows[0][:remark],
     'the offset-checkpoint harvest equals the minimal original fragment and its decoded value')

# ---------------------------------------------------------------------------
# Step 4: prove the forward-only source cannot be randomly re-accessed.
# ---------------------------------------------------------------------------
line('Step 4 — forward-only limitation: no rewind/seek on the stream')
wrapper = ForwardOnlyStream.new(A_BYTES)
wrapper.gets("\n")
wrapper_has_no_rewind = !wrapper.respond_to?(:rewind) && !wrapper.respond_to?(:seek) && !wrapper.respond_to?(:pos)
puts "  ForwardOnlyStream after one line: rewind?=#{wrapper.respond_to?(:rewind)} " \
     "seek?=#{wrapper.respond_to?(:seek)} pos?=#{wrapper.respond_to?(:pos)}"
step(results, 'wrapper-has-no-random-access-api', wrapper_has_no_rewind,
     'the one-pass wrapper exposes only forward reads')

# A real OS pipe behaves the same way at the kernel level: lseek/rewind fails
# with ESPIPE once bytes have been read.
pipe_reader, pipe_writer = IO.pipe
pipe_writer.write(A_BYTES)
pipe_writer.close
pipe_reader.gets("\n")
pipe_error = nil
begin
  pipe_reader.rewind
  pipe_error = 'rewind unexpectedly succeeded'
rescue SystemCallError => error
  pipe_error = "#{error.class}: #{error.message}"
ensure
  pipe_reader.close unless pipe_reader.closed?
end
puts "  real IO.pipe read-end after one line, #rewind => #{pipe_error}"
step(results, 'real-pipe-rewind-raises-ESPIPE',
     pipe_error.is_a?(String) && pipe_error.include?('ESPIPE'),
     pipe_error)

# ---------------------------------------------------------------------------
# What remains verifiable — the explicit answer to the prompt's last clause.
# ---------------------------------------------------------------------------
results[:verifiable_positions] = [
  'All evidenced [byte_start, byte_end) ranges are verifiable on the original ' \
    'supplier archive file: reopen it binary and byteslice the range (Step 2).',
  'Through a forward-only stream, every range is verifiable during the single ' \
    'forward pass by advancing a byte cursor and harvesting the window when the ' \
    'cursor crosses it (Step 3); line numbers give an equivalent checkpoint.',
  'Coordinates produced through the PeekableIO forward path equal those of the ' \
    'seekable file path, including the 3-byte UTF-8 BOM prefix correction.',
  'The encoding/basis/BOM evidence is itself observable: basis=explicit_option ' \
    'or bom_signature/default_option and the BOM hex efbbbf are recorded per run.',
]
results[:limitations] = [
  'A true one-pass stream (pipe/STDIN/socket) cannot revisit a byte range after ' \
    'it has been consumed: there is no seek/rewind and the kernel rejects lseek ' \
    'on pipes (ESPIPE, Step 4). Post-hoc random fragment readback therefore ' \
    'requires the persisted archive file or an in-flight captured fragment/hash.',
  'SmarterCSV auto-detects separators and strips BOMs; it does not sniff ' \
    'non-BOM text encodings. A GB18030 archive read with the UTF-8 default ' \
    'keeps the raw bytes but yields invalid UTF-8 values (see ' \
    'verification_report.json run B_auto_default_negative_control).',
  'If only decoded result hashes are stored (no bytes, encoding basis, BOM, ' \
    'offsets or raw fragment hashes), the original bytes cannot be relocated ' \
    'and the two suppliers cannot be forensically reconciled.',
]

puts "\n===================================================================="
puts ' WHAT REMAINS VERIFIABLE WITH A FORWARD-ONLY READ'
results[:verifiable_positions].each { |item| puts "  + #{item}" }
puts ' --------------------------------------------------------------------'
puts ' LIMITATIONS / MISSING EVIDENCE'
results[:limitations].each { |item| puts "  - #{item}" }
puts '===================================================================='

failed = results[:steps].reject { |step| step[:passed] }
results[:all_passed] = failed.empty?
results[:generated_at] = Time.now.utc.iso8601

FileUtils.mkdir_p(EVIDENCE_DIR)
File.write(File.join(EVIDENCE_DIR, 'forward_only_report.json'),
           JSON.pretty_generate(results) + "\n")

puts "STEPS: #{results[:steps].count { |s| s[:passed] }}/#{results[:steps].size} passed; " \
     "report=#{File.join(EVIDENCE_DIR, 'forward_only_report.json')}"
exit(failed.empty? ? 0 : 1)
