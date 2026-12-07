# frozen_string_literal: true
$LOAD_PATH.unshift(File.expand_path('../lib', __dir__))
require 'smarter_csv'

DATA = File.join(__dir__, 'data')

%w[truth_comma.csv truth_semicolon.csv].each do |fname|
  content = File.read(File.join(DATA, fname))

  # Non-seekable pipe: cannot rewind/seek at the OS level.
  rd, wr = IO.pipe
  Thread.new { wr.write(content); wr.close }

  seekable = begin; rd.pos; true; rescue SystemCallError, IOError; false; end
  reader = SmarterCSV::Reader.new(rd, {})
  pipe_rows = reader.process
  rd.close unless rd.closed?

  # Same bytes through a seekable StringIO for a byte-for-byte comparison.
  ref = SmarterCSV::Reader.new(StringIO.new(content), col_sep: reader.options[:col_sep]).process

  puts "#{fname}"
  puts "  underlying pipe seekable?            : #{seekable} (PeekableIO buffer path)"
  puts "  detected col_sep / row_sep            : #{reader.options[:col_sep].inspect} / #{reader.options[:row_sep].inspect}"
  puts "  rows from pipe                        : #{pipe_rows.size} (expected 3)"
  puts "  pipe rows == StringIO rows (content)  : #{pipe_rows == ref}"
  puts "  every approval value preserved        : #{pipe_rows.map { |r| r[:"approved?_(yes/no)"] }.inspect}"
  puts
end
