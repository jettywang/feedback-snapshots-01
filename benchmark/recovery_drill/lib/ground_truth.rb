# frozen_string_literal: true

require 'csv'

# Whole-file reference read used as the control. CSV.parse reads the complete
# file and yields logical rows, so a quoted field spanning physical lines is
# exactly one row.
module GroundTruth
  Record = Struct.new(:seq, :fields, keyword_init: true)

  def self.read(path)
    rows = CSV.read(path, liberal_parsing: true)
    rows.each_with_index.map { |fields, seq| Record.new(seq: seq, fields: fields) }
  end

  # Byte offsets of every logical record, derived independently by a fresh
  # StreamingCsvParser over the full file (one big feed). end_pos excludes the
  # row separator; next_start is where the following record begins.
  # Accepts either a file path or raw CSV content.
  def self.offsets(source, parser_class)
    data = source.include?("\n") || !File.exist?(source) ? source : File.binread(source)
    parser = parser_class.new
    records = parser.feed(data, 0) + parser.finish
    records.each_with_index.to_h do |record, index|
      following = records[index + 1]
      [record.seq, {
        start_pos: record.start_pos,
        end_pos: record.end_pos,
        next_start: following ? following.start_pos : data.bytesize
      }]
    end
  end
end
