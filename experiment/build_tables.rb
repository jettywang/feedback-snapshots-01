# frozen_string_literal: true
require 'fileutils'
dir = File.join(__dir__, 'data')
FileUtils.mkdir_p(dir)

# Realistic supplier-approval table. Approval is the LAST column.
# 5 logical columns:
#   supplier_id | contact_email | priority | notes | approved (Yes/No)
#
# FILE 1 — valid COMMA csv. Semicolons appear only INSIDE quoted free text.
COMMA_HEADER = 'Supplier ID,Contact Email,"Prio; Level","Notes (internal)",Approved? (Yes/No)'
COMMA_ROWS = [
  '1001,sales@acme.com,"P;1","Dunnings; follow-up; call",Yes',
  '1002,it@globex.io,"P;2","OK; verified",No',
  '1003,hr@initech.biz,"P;1","Invoice #A-123; paid",Yes',
]

# FILE 2 — valid SEMICOLON csv. Commas appear only INSIDE quoted free text.
SEMI_HEADER = 'Supplier ID;Contact Email;"Prio, Level";"Notes (internal)";Approved? (Yes/No)'
SEMI_ROWS = [
  '1001;sales@acme.com;"P, 1";"Dunnings, follow-up, call";Yes',
  '1002;it@globex.io;"P, 2";"OK, verified";No',
  '1003;hr@initech.biz;"P, 1";"Invoice #A-123, paid";Yes',
]

# FILE 3 — genuine TIE header (outside quotes: 2 commas == 2 semicolons).
# Built so both delimiters look equally justified on the leading line alone.
TIE_HEADER = 'Supplier ID;Contact Email;"Notes, Internal",Priority,Approved? (Yes/No)'

def outside_counts(line, q = '"')
  stripped = line.split(/#{Regexp.escape(q)}[^#{Regexp.escape(q)}]*#{Regexp.escape(q)}/).join
  [',', "\t", ';', ':', '|'].map { |d| [d, stripped.scan(d).count] }.to_h
end

File.write(File.join(dir, 'truth_comma.csv'),     ([COMMA_HEADER] + COMMA_ROWS).join("\n") + "\n")
File.write(File.join(dir, 'truth_semicolon.csv'), ([SEMI_HEADER]  + SEMI_ROWS).join("\n") + "\n")
File.write(File.join(dir, 'tie_header_only.csv'), TIE_HEADER + "\n")

Dir.glob(File.join(dir, '*')).sort.each do |f|
  puts "=== #{File.basename(f)} ==="
  File.readlines(f).each { |l| puts "  #{l.chomp}   #{outside_counts(l.chomp)}" }
  puts
end
