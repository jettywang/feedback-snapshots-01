#!/usr/bin/env ruby
# frozen_string_literal: true

# Re-runnable handoff diagnostic for moving the release pipeline from
# file-committed zip packaging to in-memory artifacts that an independent
# publisher persists.
#
#   ruby -Ilib samples/release_handoff_diagnostic.rb [output_dir]
#
# Scenario A (file mode): the candidate is finalized on disk, then a
#   controlled IO error hits after the candidate completes and before the
#   target is replaced.
# Scenario B (memory mode): a complete in-memory candidate survives while
#   the downstream publisher short-writes the target; a normal retry aimed
#   at a different version then completes.
# After every step an independent reader reopens the real target and
# reconciles version, directory and readable content against an
# independent manifest, then reports whether deployment may advance and
# which materials remain usable for another release attempt.

require 'fileutils'
require 'json'
require 'stringio'
require 'tmpdir'
require 'zlib'

$LOAD_PATH.unshift File.expand_path('../lib', __dir__)
require 'zip'

module Handoff
  VERSION_ENTRY = 'app/version.txt'
  SEED_VERSION = '1.0.0'

  SEED_ENTRIES = {
    VERSION_ENTRY => "#{SEED_VERSION}\n",
    'lib/hello.rb' => "def hello\n  'hello from #{SEED_VERSION}'\nend\n",
    'docs/README.md' => "# demo package\n\nseed content\n"
  }.freeze

  def self.release_entries(version)
    {
      VERSION_ENTRY => "#{version}\n",
      'lib/hello.rb' => "def hello\n  'hello from #{version}'\nend\n",
      'docs/RELEASE_NOTES.md' => "# release #{version}\n\npackaged by the pipeline\n"
    }
  end

  # --- independent manifest -------------------------------------------------

  # Builds a manifest from a freshly opened zip: the release version plus
  # the directory listing with size and crc32 of every member.
  def self.manifest_from(zip)
    entries = {}
    zip.each do |entry|
      next if entry.directory?

      content = zip.read(entry.name)
      entries[entry.name] = { 'size' => content.bytesize, 'crc32' => Zlib.crc32(content) }
    end
    {
      'version' => entries.key?(VERSION_ENTRY) ? zip.read(VERSION_ENTRY).strip : nil,
      'entries' => entries
    }
  end

  def self.manifest_from_path(path)
    Zip::File.open(path) { |zip| manifest_from(zip) }
  end

  def self.manifest_from_bytes(bytes)
    manifest = nil
    # open_buffer's block form returns the buffer, not the block's value.
    Zip::File.open_buffer(StringIO.new(bytes)) { |zip| manifest = manifest_from(zip) }
    manifest
  end

  # --- independent reader / reconciliation ----------------------------------

  # Reopens the real target and checks it against the expected manifest:
  # container readable, version matches, directory matches, every member
  # readable with matching crc32.
  def self.reconcile(target_path, manifest)
    checks = []
    actual =
      begin
        manifest_from_path(target_path)
      rescue StandardError => e
        checks << ['target reopens as a readable zip', false, "#{e.class}: #{e.message}"]
        return { 'ok' => false, 'checks' => checks }
      end
    checks << ['target reopens as a readable zip', true, nil]

    version_ok = actual['version'] == manifest['version']
    checks << ["version is #{manifest['version']}", version_ok,
               version_ok ? nil : "found #{actual['version'].inspect}"]

    expected_names = manifest['entries'].keys.sort
    actual_names = actual['entries'].keys.sort
    dir_ok = actual_names == expected_names
    dir_detail = "missing=#{expected_names - actual_names} extra=#{actual_names - expected_names}"
    checks << ['directory listing matches manifest', dir_ok, dir_ok ? nil : dir_detail]

    content_ok = true
    manifest['entries'].each do |name, want|
      got = actual['entries'][name]
      ok = got && got['crc32'] == want['crc32'] && got['size'] == want['size']
      content_ok &&= ok
      checks << ["#{name} readable, crc32 matches", ok, ok ? nil : "got #{got.inspect}"] unless ok
    end
    checks << ['all member contents readable and intact', content_ok, nil]

    { 'ok' => checks.all? { |c| c[1] }, 'checks' => checks }
  end

  # --- release construction -------------------------------------------------

  def self.build_seed(path)
    Zip::OutputStream.open(path) do |zos|
      SEED_ENTRIES.each do |name, content|
        zos.put_next_entry(name)
        zos.write(content)
      end
    end
  end

  # File-mode entry point: update members through Zip::File on a real file;
  # closing commits via rubyzip's internal temp-file + rename.
  def self.update_members_file_mode(zip_path, version)
    Zip::File.open(zip_path) do |zip|
      release_entries(version).each do |name, content|
        zip.get_output_stream(name) { |io| io.write(content) }
      end
    end
  end

  # Memory-mode entry point: rebuild the package as one in-memory artifact
  # through Zip::OutputStream.write_buffer, applying the same member updates.
  def self.build_candidate_buffer(seed_path, version)
    updates = release_entries(version)
    Zip::OutputStream.write_buffer do |zos|
      Zip::File.open(seed_path) do |seed|
        seed.each do |entry|
          next if entry.directory? || updates.key?(entry.name)

          zos.put_next_entry(entry.name)
          zos.write(seed.read(entry.name))
        end
      end
      updates.each do |name, content|
        zos.put_next_entry(name)
        zos.write(content)
      end
    end.string
  end

  # --- publishers -----------------------------------------------------------

  # File-mode promotion: the only moment the deployment target switches.
  def self.promote_candidate(candidate_path, target_path, inject_io_error: false)
    raise Errno::EIO, 'controlled IO error before target replacement' if inject_io_error

    File.rename(candidate_path, target_path)
  end

  # Independent downstream publisher for in-memory artifacts.
  def self.persist_bytes(target_path, bytes, short_write: false)
    payload = short_write ? bytes[0...(bytes.bytesize * 2 / 3)] : bytes
    File.binwrite(target_path, payload)
    return unless short_write

    raise IOError, "downstream short write: #{payload.bytesize}/#{bytes.bytesize} bytes"
  end
end

module Report
  @lines = []

  class << self
    attr_reader :lines

    def emit(text = '')
      @lines << text
      puts text
    end

    def step(title)
      emit
      emit "== #{title}"
    end

    def evidence(result, label:)
      emit "  reconcile #{label}: #{result['ok'] ? 'MATCH' : 'MISMATCH'}"
      result['checks'].each do |name, ok, detail|
        emit "    [#{ok ? 'ok' : 'XX'}] #{name}#{detail ? " -- #{detail}" : ''}"
      end
    end

    def verdict(text)
      emit "  => #{text}"
    end
  end
end

out_dir = ARGV[0] || Dir.mktmpdir('rubyzip-handoff-')
file_dir = File.join(out_dir, 'file-mode')
mem_dir = File.join(out_dir, 'memory-mode')
FileUtils.mkdir_p([file_dir, mem_dir])

seed = File.join(out_dir, 'seed.zip')
Handoff.build_seed(seed)
seed_manifest = Handoff.manifest_from_path(seed)

Report.emit "handoff diagnostic run dir: #{out_dir}"
Report.emit "seed.zip: plain zip, version #{Handoff::SEED_VERSION}, " \
            "members #{seed_manifest['entries'].keys.join(', ')}"

# ---------------------------------------------------------------------------
Report.step 'A1. file mode: build candidate v1.1.0 through Zip::File commit'
# ---------------------------------------------------------------------------
file_target = File.join(file_dir, 'target.zip')
file_candidate = File.join(file_dir, 'candidate-v1.1.0.zip')
FileUtils.cp(seed, file_target)
FileUtils.cp(file_target, file_candidate)
Handoff.update_members_file_mode(file_candidate, '1.1.0')
manifest_v110 = Handoff.manifest_from_path(file_candidate)
File.write(File.join(file_dir, 'manifest-v1.1.0.json'), JSON.pretty_generate(manifest_v110))
Report.evidence(Handoff.reconcile(file_candidate, manifest_v110),
                label: 'candidate-v1.1.0.zip vs manifest-v1.1.0')
Report.verdict 'candidate complete: finalized on disk and reconciles against ' \
               'manifest-v1.1.0.json; deployment may proceed to target replacement.'

# ---------------------------------------------------------------------------
Report.step 'A2. file mode: controlled IO error before target replacement'
# ---------------------------------------------------------------------------
begin
  Handoff.promote_candidate(file_candidate, file_target, inject_io_error: true)
rescue Errno::EIO => e
  Report.emit "  publish raised #{e.class}: #{e.message}"
end
Report.evidence(Handoff.reconcile(file_target, manifest_v110),
                label: 'target.zip vs manifest-v1.1.0')
Report.evidence(Handoff.reconcile(file_target, seed_manifest), label: 'target.zip vs seed manifest')
Report.verdict 'target never switched: still serves 1.0.0 and reconciles against the seed ' \
               'manifest. Deployment must NOT advance; re-release material: candidate-v1.1.0.zip ' \
               '+ manifest-v1.1.0.json on disk, reusable as-is by a same-version retry.'

# ---------------------------------------------------------------------------
Report.step 'B1. memory mode: in-memory candidate v2.0.0, downstream short write'
# ---------------------------------------------------------------------------
mem_target = File.join(mem_dir, 'target.zip')
FileUtils.cp(seed, mem_target)
candidate_v200 = Handoff.build_candidate_buffer(seed, '2.0.0')
manifest_v200 = Handoff.manifest_from_bytes(candidate_v200)
File.write(File.join(mem_dir, 'manifest-v2.0.0.json'), JSON.pretty_generate(manifest_v200))
mem_candidate_spill = File.join(mem_dir, 'candidate-v2.0.0.zip')
File.binwrite(mem_candidate_spill, candidate_v200)
Report.evidence(Handoff.reconcile(mem_candidate_spill, manifest_v200),
                label: 'in-memory candidate (spilled) vs manifest-v2.0.0')
Report.verdict 'candidate complete in memory before any publish; spilled copy kept as ' \
               'handoff evidence.'

begin
  Handoff.persist_bytes(mem_target, candidate_v200, short_write: true)
rescue IOError => e
  Report.emit "  publisher raised #{e.class}: #{e.message}"
end
Report.evidence(Handoff.reconcile(mem_target, manifest_v200),
                label: 'target.zip vs manifest-v2.0.0')
Report.verdict 'target left truncated by the downstream short write and does not reconcile. ' \
               'Deployment must NOT advance; the complete v2.0.0 candidate exists but was never ' \
               'deployed, so it must not be reported as release success.'

# ---------------------------------------------------------------------------
Report.step 'B2. memory mode: controller retry aimed at a different version (v2.0.1)'
# ---------------------------------------------------------------------------
# The retry is keyed by its own target version: it rebuilds the candidate
# from the last-known-good base and issues its own manifest. The unsaved
# v2.0.0 candidate plays no part in v2.0.1 success.
candidate_v201 = Handoff.build_candidate_buffer(seed, '2.0.1')
manifest_v201 = Handoff.manifest_from_bytes(candidate_v201)
File.write(File.join(mem_dir, 'manifest-v2.0.1.json'), JSON.pretty_generate(manifest_v201))
Handoff.persist_bytes(mem_target, candidate_v201)
retry_result = Handoff.reconcile(mem_target, manifest_v201)
Report.evidence(retry_result, label: 'target.zip vs manifest-v2.0.1')
stale_result = Handoff.reconcile(mem_target, manifest_v200)
Report.evidence(stale_result, label: 'target.zip vs stale manifest-v2.0.0')
Report.verdict 'retry deployed v2.0.1: target reconciles against manifest-v2.0.1 and deployment ' \
               'is complete. The stale v2.0.0 manifest correctly mismatches, proving the ' \
               'controller credits only the version the retry actually targeted.'

# ---------------------------------------------------------------------------
Report.step 'handoff criteria'
# ---------------------------------------------------------------------------
[
  'candidate complete  = candidate finalized (file on disk / buffer in memory) AND reconciles ' \
    'against its own manifest when reopened independently.',
  'target switched     = the REAL target, reopened after publish, reconciles against the ' \
    'manifest of the run being deployed; nothing else counts.',
  'reader evidence     = manifest-<version>.json plus a fresh reopen of the target checking ' \
    'version, directory listing and per-member crc32/content.',
  'retry rule          = retries are keyed by their own target version; an unsaved or stale ' \
    'candidate from an earlier run is never release success.',
  're-release material = file mode: candidate-v1.1.0.zip + manifest-v1.1.0.json (same-version ' \
    'retry may reuse). memory mode: spilled candidate + manifest are evidence only; a new ' \
    'version rebuilds from the last-known-good base.'
].each { |line| Report.emit "  * #{line}" }

report_path = File.join(out_dir, 'report.txt')
File.write(report_path, Report.lines.join("\n") << "\n")
Report.emit
Report.emit "report written to #{report_path}"

expectations = {
  'file target still 1.0.0' => Handoff.reconcile(file_target, seed_manifest)['ok'],
  'file candidate intact' => Handoff.reconcile(file_candidate, manifest_v110)['ok'],
  'memory target is 2.0.1' => retry_result['ok'],
  'stale v2.0.0 manifest rejected' => !stale_result['ok']
}
failed = expectations.reject { |_, ok| ok }
if failed.empty?
  Report.emit 'all expectations hold'
else
  Report.emit "UNEXPECTED: #{failed.keys.join(', ')}"
  exit 1
end
