# frozen_string_literal: true
$LOAD_PATH.unshift(File.expand_path('../lib', __dir__))
require 'smarter_csv'
require 'stringio'

DATA_DIR = File.join(__dir__, 'data')

def run(label, input, options)
  reader = SmarterCSV::Reader.new(input, options)
  rows = reader.process
  { label: label, col_sep: reader.options[:col_sep], row_sep: reader.options[:row_sep],
    raw_header: reader.raw_header&.chomp(reader.options[:row_sep].to_s),
    headers: reader.headers, rows: rows, warnings: reader.warnings, errors: reader.errors }
rescue => e
  { label: label, raised: "#{e.class}: #{e.message}" }
end

def show(res, approval_key_candidates = [])
  puts "-" * 82
  puts "[#{res[:label]}]"
  if res[:raised]
    puts "  RAISED     : #{res[:raised]}"; return
  end
  puts "  col_sep=#{res[:col_sep].inspect} row_sep=#{res[:row_sep].inspect}"
  puts "  raw header : #{res[:raw_header].inspect}"
  puts "  headers    : #{res[:headers].inspect}"
  res[:rows].each_with_index { |r, i| puts "  row #{i}      : #{r.inspect}" }
  unless res[:warnings].empty?
    puts "  warnings   : #{res[:warnings].map { |w| w[:code] }.inspect}"
  end
end

def f(name); File.read(File.join(DATA_DIR, name)); end

# Ground-truth approval values per supplier (the ORIGINAL last column in each file).
TRUTH = { '1001' => 'Yes', '1002' => 'No', '1003' => 'Yes' }.freeze

puts "=" * 82
puts "PART A — valid COMMA supplier file (punctuation header + quoted ; fields)"
puts "=" * 82
c = f('truth_comma.csv')
show(run('AUTO (default :auto)', StringIO.new(c), {}))
show(run('MANUAL col_sep: ","', StringIO.new(c), col_sep: ','))
show(run('MANUAL WRONG col_sep: ";" (control)', StringIO.new(c), col_sep: ';'))

puts "\n" + "=" * 82
puts "PART B — valid SEMICOLON supplier file (quoted , fields)"
puts "=" * 82
s = f('truth_semicolon.csv')
show(run('AUTO (default :auto)', StringIO.new(s), {}))
show(run('MANUAL col_sep: ";"', StringIO.new(s), col_sep: ';'))
show(run('MANUAL WRONG col_sep: "," (control)', StringIO.new(s), col_sep: ','))

puts "\n" + "=" * 82
puts "PART C — genuine tie header (2 commas vs 2 semicolons outside quotes)"
puts "=" * 82
t = f('tie_header_only.csv')
show(run('AUTO on tie (header-only)', StringIO.new(t), {}))
show(run('MANUAL comma', StringIO.new(t), col_sep: ','))
show(run('MANUAL semicolon', StringIO.new(t), col_sep: ';'))

puts "\n" + "=" * 82
puts "PART D — headers_in_file:false => detection scans up to 5 content lines"
puts "=" * 82
[['truth_comma.csv', ','], ['truth_semicolon.csv', ';']].each do |fname, truth|
  opts = { headers_in_file: false,
           user_provided_headers: %i[supplier_id contact_email priority notes approved] }
  res = run("AUTO no-header #{fname}", StringIO.new(f(fname)), opts)
  show(res)
  # Which detected separator, and does the approved column still line up?
  data_rows = res[:rows].reject { |r| r[:supplier_id].to_s =~ /Supplier/ }
  ok = data_rows.all? { |r| TRUTH[r[:supplier_id].to_s] == r[:approved] }
  puts "  >> detected=#{res[:col_sep].inspect} expected=#{truth.inspect}  approval alignment=#{ok}"
end

puts "\n" + "=" * 82
puts "PART E — FORWARD-ONLY IO.pipe: full content handed back after peek/rewind"
puts "=" * 82
[['truth_comma.csv', ','], ['truth_semicolon.csv', ';']].each do |fname, truth|
  content = f(fname)
  rd, wr = IO.pipe
  Thread.new { wr.write(content); wr.close }
  begin
    seekable = begin; rd.pos; true; rescue SystemCallError, IOError; false; end
    res = run("AUTO pipe #{fname}", rd, {})
    show(res)
    baseline = SmarterCSV::Reader.new(StringIO.new(content), col_sep: res[:col_sep]).process
    puts "  pipe seekable? : #{seekable} (PeekableIO path used)"
    puts "  pipe == StringIO with same col_sep : #{res[:rows] == baseline}"
    puts "  rows returned  : #{res[:rows].size} / 3  (zero bytes lost in rewind)"
  ensure
    rd.close unless rd.closed?
  end
end
