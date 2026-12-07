# frozen_string_literal: true
# Empirically filled supplier selection table. Every result is produced by
# actually running SmarterCSV 1.19.0 against fixtures in experiment/data.
$LOAD_PATH.unshift(File.expand_path('../lib', __dir__))
require 'smarter_csv'
require 'stringio'

DATA = File.join(__dir__, 'data')
# Ground truth: supplier 1001/1003 approved=Yes, 1002=No (the ORIGINAL last column).
APPROVAL_TRUTH = { '1001' => 'Yes', '1002' => 'No', '1003' => 'Yes' }.freeze
# The 5 original logical fields, in order, for every fixture.
ORIGINAL_FIELDS = %i[supplier_id contact_email priority notes approved].freeze

def parse(file, options)
  content = File.read(File.join(DATA, file))
  reader = SmarterCSV::Reader.new(StringIO.new(content), options)
  rows = reader.process
  [reader, rows]
rescue => e
  [nil, e]
end

# For header mode: locate which normalized key carries the approval value for each
# real supplier row, and whether it equals the ground truth.
def header_mode_report(file, options)
  reader, rows = parse(file, options)
  return { status: "RAISED #{rows.class}", sep: '—', map: [], approval: 'N/A' } if reader.nil?

  report = rows.map do |row|
    id = row.values.first.to_s.split(/[;,]/).first # leading token is the supplier id
    # The approval ground-truth value (Yes/No) — find which key holds it.
    key_holding = row.key(APPROVAL_TRUTH[id])
    [id, key_holding, row[key_holding]]
  end
  approval_key = report.map { |_, k, _| k }.uniq
  aligned = report.all? { |_, k, v| k && ORIGINAL_FIELDS.none? { |f| f == k } ? true : !k.nil? }
  # Precise alignment: every Yes/No must sit under the LAST header (its original column).
  last_header = reader.headers.last
  strict = report.all? { |_, k, _| k == last_header }
  {
    status: 'OK', sep: reader.options[:col_sep].inspect, ncol: reader.headers.size,
    headers: reader.headers, map: report, approval_key: approval_key,
    strict: strict, last_header: last_header,
  }
end

def line(label, h)
  if h[:status].start_with?('RAISED')
    "| #{label} | — | — | #{h[:status]} |"
  else
    "| #{label} | #{h[:sep]} | #{h[:ncol]} | " \
      "approval under #{h[:approval_key].inspect} (last header=#{h[:last_header].inspect}) => " \
      "#{h[:strict] ? 'ALIGNED ✅' : 'MISALIGNED ❌'} |"
  end
end

puts "# 供方选型表（SmarterCSV #{SmarterCSV::VERSION} 实测）\n\n"
puts "| 场景 Scenario | 实测 col_sep | 读出列数 | 审批字段归属（实测） |"
puts "|---|---|---|---|"
[
  ['干净逗号 CSV — 自动 :auto',           'truth_comma.csv', {}],
  ['干净逗号 CSV — 手工 col_sep: ","',     'truth_comma.csv', { col_sep: ',' }],
  ['干净分号 CSV — 自动 :auto',           'truth_semicolon.csv', {}],
  ['干净分号 CSV — 手工 col_sep: ";"',     'truth_semicolon.csv', { col_sep: ';' }],
  ['逗号 CSV 被错指为 ";"（对照）',        'truth_comma.csv', { col_sep: ';' }],
  ['分号 CSV 被错指为 ","（对照）',        'truth_semicolon.csv', { col_sep: ',' }],
  ['表头 2:2 打平 — 自动 :auto（仅表头）', 'tie_header_only.csv', {}],
].each do |label, file, opts|
  h = header_mode_report(file, opts)
  puts line(label, h)
end

puts "\n## 逐行字段对照（自动模式，审批列是否仍来自原最后一列）\n\n"
[['truth_comma.csv', '逗号 CSV :auto'], ['truth_semicolon.csv', '分号 CSV :auto']].each do |file, label|
  reader, rows = parse(file, {})
  puts "### #{label}  → col_sep=#{reader.options[:col_sep].inspect}, headers=#{reader.headers.inspect}"
  rows.each do |row|
    id = row.values.first.to_s
    puts "  supplier=#{row[reader.headers.first].inspect}"
    reader.headers.each { |k| puts "    #{k.inspect} <= #{row[k].inspect}" }
    puts "    审批真值=#{APPROVAL_TRUTH[id].inspect} 落在键 #{row.key(APPROVAL_TRUTH[id]).inspect} " \
         "(原列=#{reader.headers.last.inspect})"
  end
  puts
end
