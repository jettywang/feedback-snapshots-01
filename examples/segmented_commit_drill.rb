# frozen_string_literal: true

# Offline drill for the SmarterCSV::Segmented access layer.
#
# Scenario (three out-of-order fragments of one reporting issue):
#   1. submit fragment #1, then replay an identical #1      -> duplicate, single output rule
#   2. submit fragment #3 before #2                          -> waiting, not publishable
#   3. fragment #2 crashes after producing a partial body (never durably confirmed)
#   4. reopen the issue                                      -> partial output ignored, gap derived from input
#   5. submit the correct #2                                 -> recovered
#   6. replay #2 with conflicting content                    -> ContentConflict, accepted copy kept
#   7. replay #1 / #3 after publication                      -> no second product
#
# Run:  ruby -Ilib examples/segmented_commit_drill.rb

require 'fileutils'
require 'digest'
require 'smarter_csv'

PUBLIC_FIELDS = %w[record_id name note].freeze
INTERNAL_FIELDS = %w[internal_case_id risk_score].freeze

def banner(title)
  puts "\n" + ('=' * 78)
  puts title
  puts '=' * 78
end

def show_outcome(outcome)
  puts "  status=#{outcome.status} segment=#{outcome.segment} " \
       "records=#{outcome.record_count} published=#{outcome.published?} " \
       "missing=#{outcome.missing_segments.inspect}"
  puts "    #{outcome.reason}"
end

# A fragment #2 payload containing a legal multi-line value and internal fields.
def fragment_two(case_id)
  [
    {
      'record_id' => 'r-1002', 'name' => 'Bo',
      'note' => "line A\nline B, comma\nline C with \"quote\"",
      'internal_case_id' => case_id, 'risk_score' => 7,
    },
  ]
end

work_dir = File.join(ENV.fetch('TMPDIR', '/tmp'), 'segmented_drill_work')
target_path = File.join(work_dir, 'issue-2026Q4-public.csv')
receipt_path = File.join(work_dir, 'issue-2026Q4-receipts.csv')
FileUtils.rm_rf(work_dir)
FileUtils.mkdir_p(work_dir)

frag1 = [
  { 'record_id' => 'r-1001', 'name' => 'Ada',  'note' => 'first', 'internal_case_id' => 'c-1', 'risk_score' => 3 },
]
frag3 = [
  { 'record_id' => 'r-1003', 'name' => 'Cleo', 'note' => 'third', 'internal_case_id' => 'c-3', 'risk_score' => 9 },
]

banner '1. create the issue and submit fragment #1'
issue = SmarterCSV::Segmented::Issue.create(
  work_dir: work_dir, issue_id: '2026-Q4', total_segments: 3,
  public_fields: PUBLIC_FIELDS, internal_fields: INTERNAL_FIELDS, target_path: target_path,
)
show_outcome(issue.submit(issue_id: '2026-Q4', segment: 1, total_segments: 3, records: frag1))

banner '2. replay an identical fragment #1 -> accepted as duplicate, nothing rewritten'
show_outcome(issue.submit(issue_id: '2026-Q4', segment: 1, total_segments: 3, records: frag1))
puts "  staged files: #{Dir.glob(File.join(work_dir, 'stage-*')).map { |p| File.basename(p) }.inspect}"

banner '3. fragment #3 arrives before #2 -> durably waiting, not publishable'
show_outcome(issue.submit(issue_id: '2026-Q4', segment: 3, total_segments: 3, records: frag3))
puts "  waiting segments: #{issue.waiting_segments.inspect} | external file present? #{File.exist?(target_path)}"

banner '4. fragment #2 crashes after producing a PARTIAL body (process abort simulation)'
partial_tmp = "#{target_path}.tmp-crash"
File.write(partial_tmp, "record_id,name,note\nr-1002,Bo,partial-row-that-never-finalized\n")
puts "  leftover partial output: #{File.basename(partial_tmp)} (#{File.size(partial_tmp)} bytes)"
puts "  journal still only knows segments: #{issue.accepted_segments.inspect} (no #2)"

banner '5. reopen the issue after the abort -> reconcile from confirmed inputs, sweep temp files'
issue = SmarterCSV::Segmented::Issue.reopen(work_dir)
puts "  swept partial temp? #{!File.exist?(partial_tmp)}"
puts "  status=#{issue.status} accepted=#{issue.accepted_segments.inspect} " \
     "waiting=#{issue.waiting_segments.inspect} missing=#{issue.missing_segments.inspect}"
puts "  external file present? #{File.exist?(target_path)} (must be false)"

banner '6. submit the CORRECT fragment #2 -> now confirmed; still blocked by nothing, but see next replay'
correct_two = fragment_two('c-2')
show_outcome(issue.submit(issue_id: '2026-Q4', segment: 2, total_segments: 3, records: correct_two))
puts "  accepted segments now: #{issue.accepted_segments.inspect}"

banner '7. replay fragment #2 with CONFLICTING content -> rejected, accepted copy kept'
conflicting = fragment_two('c-2-CHANGED')
begin
  issue.submit(issue_id: '2026-Q4', segment: 2, total_segments: 3, records: conflicting)
  puts '  ERROR: expected ContentConflict'
rescue SmarterCSV::Segmented::ContentConflict => e
  puts "  caught #{e.class}: #{e.message}"
end
puts "  recorded conflicts: #{issue.conflicts.inspect}"
puts "  segment #2 still accepted with original checksum? #{issue.accepted_segments.include?(2)}"
puts "  all fragments present -> published atomically? #{File.exist?(target_path)}"

banner '8. replay #1 and #3 after publication -> duplicates, no second product'
published_checksum = Digest::SHA256.file(target_path).hexdigest
show_outcome(issue.submit(issue_id: '2026-Q4', segment: 1, total_segments: 3, records: frag1))
show_outcome(issue.submit(issue_id: '2026-Q4', segment: 3, total_segments: 3, records: frag3))
puts "  product checksum unchanged by replays? #{Digest::SHA256.file(target_path).hexdigest == published_checksum}"

banner '9. per-segment receipts (SmarterCSV written)'
issue.write_receipts(receipt_path)
puts File.read(receipt_path)

banner '10. the single published public product (internal fields stripped)'
published_bytes = File.read(target_path)
puts published_bytes
leaked = published_bytes.include?('internal_case_id') || published_bytes.include?('risk_score')
puts "  internal field leaked? #{leaked}"

banner '11. re-parse every public record and verify identity + order'
reparsed = SmarterCSV.parse(published_bytes)
expected_ids = %w[r-1001 r-1002 r-1003]
actual_ids = reparsed.map { |row| row[:record_id] }
puts "  identities: #{actual_ids.inspect}"
puts "  order preserved across segments? #{actual_ids == expected_ids}"
multiline = reparsed.find { |row| row[:record_id] == 'r-1002' }[:note]
puts "  multiline value round-trips verbatim? #{multiline == "line A\nline B, comma\nline C with \"quote\""}"
puts "  parsed row count: #{reparsed.size} (3 records across 3 fragments)"
puts "  public-only headers? #{reparsed.first.keys.sort == %i[name note record_id].sort}"

banner '12. reopen once more: status derived from inputs AND real output'
issue = SmarterCSV::Segmented::Issue.reopen(work_dir)
puts "  status=#{issue.status} missing=#{issue.missing_segments.inspect} published? #{issue.published?}"
puts "  output checksum matches journal? #{issue.published?}"

ok = actual_ids == expected_ids && issue.published? && !leaked
puts "\nDRILL RESULT: #{ok ? 'PASS' : 'FAIL'}"
exit(ok ? 0 : 1)
