# frozen_string_literal: true

require 'json'
require 'digest'

module DriverSwitch
  # Append-only, hash-chained audit ledger.
  #
  # Every state transition, driver start, scan, gap and backfill is one JSON
  # line. A record is never mutated or deleted: old batches stay readable
  # forever, which is what "旧批次覆盖" is proven against. Each line carries
  # the hash of the previous line, so truncation or rewriting is detectable
  # via Ledger.verify.
  class Ledger
    GENESIS_HASH = '0' * 64

    attr_reader :path

    def initialize(path)
      @path = path
      @entries = load_existing
    end

    def append(record)
      previous = @entries.last&.fetch(:hash) || GENESIS_HASH
      entry = {
        seq: @entries.size + 1,
        at: record.delete(:at),
        kind: record.delete(:kind),
        data: record,
        prev_hash: previous
      }
      entry[:hash] = hash_line(entry)
      @entries << entry
      File.open(@path, 'a') { |file| file.puts(JSON.generate(entry)) }
      entry
    end

    def entries
      @entries.dup
    end

    def last(kind)
      @entries.reverse.find { |entry| entry[:kind] == kind }
    end

    def all(kind)
      @entries.select { |entry| entry[:kind] == kind }
    end

    # Re-walk the chain and confirm every prev_hash link. Returns a result
    # hash so the CLI can show a single readable verdict.
    def verify
      previous = GENESIS_HASH
      @entries.each do |entry|
        unless entry[:prev_hash] == previous
          return { ok: false, broken_at: entry[:seq], reason: 'prev_hash mismatch' }
        end

        expected = hash_line(entry)
        unless entry[:hash] == expected
          return { ok: false, broken_at: entry[:seq], reason: 'content hash mismatch' }
        end

        previous = entry[:hash]
      end
      { ok: true, records: @entries.size }
    end

    private

    def load_existing
      return [] unless File.exist?(@path)

      File.readlines(@path, chomp: true).reject(&:empty?).map do |line|
        JSON.parse(line, symbolize_names: true)
      end
    end

    def hash_line(entry)
      material = entry.except(:hash)
      Digest::SHA256.hexdigest(JSON.generate(material))
    end
  end
end
