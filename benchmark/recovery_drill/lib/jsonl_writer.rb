# frozen_string_literal: true

require 'json'
require 'time'
require 'fileutils'

# Durable sink for ingested records. Each confirmed batch is appended to a
# JSONL file and flushed; the last acknowledged record sequence is persisted to
# a manifest atomically (temp file + rename). Records carry the business key so
# re-applying a batch on recovery is idempotent.
class JsonlWriter
  ACK_SUFFIX = '.ack.json'

  attr_reader :path, :manifest_path

  def initialize(path)
    @path = path
    @manifest_path = "#{path}#{ACK_SUFFIX}"
    FileUtils.mkdir_p(File.dirname(path))
    @file = File.open(path, 'ab')
    @last_ack_seq = read_manifest
  end

  # Atomically persist a batch. The crash hook (if given) runs *after* the
  # records are built but before anything is flushed/acknowledged, simulating a
  # batch that has been delivered to the consumer but never confirmed.
  def write_batch(records, crash_hook: nil)
    lines = records.map { |record| JSON.generate(record) + "\n" }
    crash_hook&.call if crash_hook
    @file.write(lines.join)
    @file.flush
    @file.fsync
    @last_ack_seq = records.last.fetch('seq')
    write_manifest(@last_ack_seq)
    @last_ack_seq
  end

  def last_ack_seq
    @last_ack_seq
  end

  def close
    @file.close
  end

  # All records that are actually durable on disk, in file order.
  def self.read_all(path)
    return [] unless File.exist?(path)

    File.readlines(path, chomp: true).reject(&:empty?).map { |line| JSON.parse(line) }
  end

  private

  def read_manifest
    return -1 unless File.exist?(@manifest_path)

    JSON.parse(File.read(@manifest_path)).fetch('last_ack_seq')
  end

  def write_manifest(seq)
    tmp = "#{@manifest_path}.tmp"
    File.write(tmp, JSON.generate(last_ack_seq: seq, updated_at: Time.now.utc.iso8601))
    File.rename(tmp, @manifest_path)
  end
end
