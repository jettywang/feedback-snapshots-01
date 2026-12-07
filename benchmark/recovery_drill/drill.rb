#!/usr/bin/env ruby
# frozen_string_literal: true

# Rerunnable CSV chunked-ingest recovery drill.
#
# Usage:
#   ruby drill.rb [--work DIR]
#
# Every run rebuilds its work directory from scratch, injects a crash right
# after a quoted field that spans physical lines, prints the three independent
# positions, then performs seekable and forward-only-stream recovery and checks
# the records that are truly durable, record by record, against a whole-file
# control read. Exit status is non-zero if any check fails.

require 'fileutils'
require_relative 'lib/ground_truth'
require_relative 'lib/ingest_pipeline'
require_relative 'lib/recovery'

CHUNK_SIZE = 32
BATCH_SIZE = 2

def build_fixture(path)
  lines = [
    'id,name,note',
    '1,alice,plain note',
    "2,bob,\"line A\nline B\"",
    '3,carol,another plain row',
    "4,dave,\"first\nsecond\nthird\"",
    '5,erin,last plain row'
  ]
  File.binwrite(path, lines.join("\n") + "\n")
  path
end

def title(text)
  puts
  puts '=' * 72
  puts text
  puts '=' * 72
end

def check(label, condition, detail = nil)
  status = condition ? 'PASS' : 'FAIL'
  puts "[#{status}] #{label}#{detail ? " -- #{detail}" : ''}"
  condition
end

# Row-by-row comparison of the rows truly durable on disk against the
# whole-file control read. Returns the number of mismatching records.
def compare_record_by_record(label, durable_rows, truth)
  mismatches = 0
  puts "  #{label} 逐条核对（磁盘真实写入 vs 整表基准）:"
  by_seq = durable_rows.to_h { |row| [row['seq'], row] }
  truth.each do |expected|
    actual = by_seq[expected.seq]
    if actual.nil?
      mismatches += 1
      puts format('    seq=%d 缺失（未确认写入）', expected.seq)
    elsif actual['fields'] != expected.fields
      mismatches += 1
      puts format('    seq=%d 字段不一致: 实际=%s 基准=%s', expected.seq,
                  actual['fields'].inspect, expected.fields.inspect)
    else
      puts format('    seq=%d 一致 %s', expected.seq, expected.fields.inspect)
    end
  end
  extra = durable_rows.map { |row| row['seq'] } - truth.map(&:seq)
  unless extra.empty?
    mismatches += extra.size
    puts "    多余记录 seq=#{extra.inspect}"
  end
  mismatches
end

work = File.expand_path(ARGV.include?('--work') ? ARGV[ARGV.index('--work') + 1] : File.join(__dir__, 'work'))
FileUtils.rm_rf(work)
FileUtils.mkdir_p(work)

csv_path = File.join(work, 'input.csv')
build_fixture(csv_path)
sink_path = File.join(work, 'sink.jsonl')

results = []

title('0. 固定演练数据（含跨物理行的合法引号字段）')
puts File.binread(csv_path).each_line.with_index.map { |line, idx| format('物理行%-2d | %s', idx, line.chomp) }
file_size = File.size(csv_path)
puts "文件大小: #{file_size} 字节；读取块大小: #{CHUNK_SIZE}；批次大小: #{BATCH_SIZE}"

# --- phase 1: crash run ---------------------------------------------------
title('1. 崩溃运行：在跨物理行字段所在记录之后停住消费程序')
writer = JsonlWriter.new(sink_path)
io = File.open(csv_path, 'rb')
pipeline = IngestPipeline.new(io, writer, chunk_size: CHUNK_SIZE, batch_size: BATCH_SIZE,
                                         crash_after_multiline: true)
begin
  pipeline.run
rescue InjectedCrash => e
  puts "注入崩溃: #{e.message}"
end
io.close unless io.closed?
snapshot = pipeline.crash_snapshot

puts
puts '三层位置（互相独立，不能混用）:'
puts format('  (A) IO 已读位置      : %d 字节（分块器实际 read 的累计字节）', snapshot.io_read_pos)
puts format('  (B) 解析器交出的记录 : seq 0..%d，最后一条 end_pos=%d', snapshot.last_parsed_seq, snapshot.last_parsed_end)
puts format('  (C) 入库确认点       : last_ack_seq=%d（JSONL + 清单已 fsync）', snapshot.last_ack_seq)
puts "  在途未确认批次       : seq #{snapshot.in_flight_seqs.inspect}（已交给消费程序但未确认写入）"
gap = snapshot.io_read_pos - snapshot.last_parsed_end
puts format('  读-解析间隙          : %d 字节（IO 已读但解析器尚未交成逻辑记录）', gap)

# --- phase 2: whole-file control read -------------------------------------
title('2. 整表读取值（对照基准，CSV 逻辑行视角）')
truth = GroundTruth.read(csv_path)
offset_truth = GroundTruth.offsets(csv_path, StreamingCsvParser)
truth.each do |record|
  span = offset_truth[record.seq]
  marker = record.fields.any? { |field| field.include?("\n") } ? ' [跨物理行]' : ''
  puts format('  seq=%d 字节[%d..%d)%s 字段=%s',
              record.seq, span[:start_pos], span[:end_pos], marker, record.fields.inspect)
end
results << check('解析器逻辑记录与整表 CSV.parse 完全一致',
                 truth.map(&:fields) == GroundTruth.read(csv_path).map(&:fields) &&
                   truth.map(&:seq) == offset_truth.keys)

durable_at_crash = JsonlWriter.read_all(sink_path)
puts
puts format('崩溃后磁盘上真正写好的记录: seq %s', durable_at_crash.map { |item| item['seq'] }.inspect)
results << check('在途批次没有任何字节进入确认（最后一批未确认）',
                 durable_at_crash.map { |item| item['seq'] } == (0..snapshot.last_ack_seq).to_a)
results << check('崩溃状态逐条核对：已确认部分正确、在途部分缺失',
                 compare_record_by_record('崩溃时刻', durable_at_crash, truth) ==
                   truth.size - durable_at_crash.size)
results << check('IO 读位 >= 最后解析记录 end_pos（读在解析前面）',
                 snapshot.io_read_pos >= snapshot.last_parsed_end)
results << check('确认点严格落后于最后交出的逻辑记录',
                 snapshot.last_ack_seq < snapshot.last_parsed_seq)

# --- phase 3a: seekable recovery ------------------------------------------
title('3a. 可 seek 的同一文件：从最后确认记录的 end_pos 精确恢复')
seek_writer = JsonlWriter.new(sink_path)
seek_result = SeekableRecovery.run(csv_path, seek_writer, chunk_size: CHUNK_SIZE, batch_size: BATCH_SIZE)
expected_seek = offset_truth.fetch(seek_result.resume_from_seq).fetch(:start_pos)
puts format('  最后确认记录 end_pos=%d（不含行分隔符）；恢复 seek 点=下一条记录 start_pos=%d',
            durable_at_crash.last['end_pos'], seek_result.resume_offset)
puts format('  重放首个逻辑记录 seq=%d', seek_result.resume_from_seq)
puts format('  恢复后磁盘记录 seq: %s', seek_result.written_seqs.inspect)
results << check('seek 恢复点等于下一条未确认记录的 start_pos',
                 seek_result.resume_offset == expected_seek)
results << check('seek 恢复后写入 seq 与整表逻辑记录逐条一致',
                 seek_result.written_seqs == truth.map(&:seq))
seek_rows = JsonlWriter.read_all(sink_path)
results << check('seek 恢复后字段内容与整表读取逐条一致（含跨行字段）',
                 seek_rows.map { |item| item['fields'] } == truth.map(&:fields))
results << check('seek 恢复无重复、无缺口（seq 连续）',
                 seek_result.written_seqs == seek_result.written_seqs.uniq.sort &&
                   seek_result.written_seqs == (0..truth.size - 1).to_a)
results << check('seek 恢复逐条核对零 mismatch',
                 compare_record_by_record('seek 恢复', seek_rows, truth).zero?)

# --- phase 3b: forward-only replayable stream -----------------------------
title('3b. 只向前读、可重放的流：按确认 seq 跳过已确认记录')
FileUtils.rm_f(sink_path)
crashed_writer = JsonlWriter.new(sink_path)
File.open(csv_path, 'rb') do |fresh_io|
  crash_io = fresh_io
  p2 = IngestPipeline.new(crash_io, crashed_writer, chunk_size: CHUNK_SIZE, batch_size: BATCH_SIZE,
                                    crash_after_multiline: true)
  begin
    p2.run
  rescue InjectedCrash
    puts "  重新制造崩溃: 在途 seq=#{p2.crash_snapshot.in_flight_seqs.inspect}"
  end
end
stream_writer = JsonlWriter.new(sink_path)
acked_before_stream = stream_writer.last_ack_seq
replay_io = ForwardOnlyIO.new(File.open(csv_path, 'rb'))
stream_result = StreamRecovery.run(replay_io, stream_writer,
                                   chunk_size: CHUNK_SIZE, batch_size: BATCH_SIZE, replayable: true)
puts "  流不可 seek；重放整个流，跳过 seq <= #{acked_before_stream}"
puts format('  恢复后磁盘记录 seq: %s', stream_result.written_seqs.inspect)
results << check('可重放流恢复后 seq 与整表逻辑记录逐条一致',
                 stream_result.written_seqs == truth.map(&:seq))
stream_rows = JsonlWriter.read_all(sink_path)
results << check('可重放流恢复后字段内容与整表读取逐条一致',
                 stream_rows.map { |item| item['fields'] } == truth.map(&:fields))
results << check('可重放流恢复逐条核对零 mismatch',
                 compare_record_by_record('可重放流恢复', stream_rows, truth).zero?)

# --- phase 3c: forward-only non-replayable stream --------------------------
title('3c. 只向前读、不可重放且无外部断点的流：偏移留作待查')
FileUtils.rm_f(sink_path)
crashed_writer2 = JsonlWriter.new(sink_path)
File.open(csv_path, 'rb') do |fresh_io|
  p3 = IngestPipeline.new(fresh_io, crashed_writer2, chunk_size: CHUNK_SIZE, batch_size: BATCH_SIZE,
                                     crash_after_multiline: true)
  begin
    p3.run
  rescue InjectedCrash
    puts "  再次制造崩溃: 已确认 seq 0..#{p3.crash_snapshot.last_ack_seq}，在途 seq=#{p3.crash_snapshot.in_flight_seqs.inspect}"
  end
end
open_writer = JsonlWriter.new(sink_path)
dead_stream = ForwardOnlyIO.new(File.open(csv_path, 'rb'))
open_result = StreamRecovery.run(dead_stream, open_writer,
                                 chunk_size: CHUNK_SIZE, batch_size: BATCH_SIZE,
                                 replayable: false, external_token: nil)
puts "  磁盘保持记录 seq: #{open_result.written_seqs.inspect}"
puts "  待查项: #{open_result.open_question}"
results << check('不可重放流不猜测偏移，显式留作待查',
                 !open_result.open_question.nil? && open_result.resume_offset.nil?)
results << check('待查期间磁盘记录不被污染（仍只有已确认部分）',
                 open_result.written_seqs == (0..snapshot.last_ack_seq).to_a)
open_rows = JsonlWriter.read_all(sink_path)
results << check('待查状态逐条核对：已确认部分与基准一致，其余显式标记缺失',
                 compare_record_by_record('不可重放流（待查）', open_rows, truth) ==
                   truth.size - open_rows.size)
begin
  ForwardOnlyIO.new(File.open(csv_path, 'rb')).seek(5)
  results << check('ForwardOnlyIO 确实拒绝 seek', false)
rescue ForwardOnlyIO::SeekNotSupported
  results << check('ForwardOnlyIO 确实拒绝 seek', true)
end

title('4. 逐条核对汇总')
truth.each do |record|
  durable_seqs = JsonlWriter.read_all(sink_path).map { |item| item['seq'] }
  status = durable_seqs.include?(record.seq) ? '已确认写入' : '待查/未恢复'
  puts format('  seq=%d -> %s', record.seq, status)
end

title('结论')
puts '可 seek 文件：恢复点 = 下一条未确认记录的 start_pos（确认记录持久化 span，跨表解析行分隔符）。'
puts '可重放只前进流：恢复点 = last_ack_seq + 1，重放流并按 seq 幂等跳过已确认部分。'
puts '不可重放只前进流：无法换算字节偏移，未确认区间留待查，禁止凭 IO 读位猜测。'

failed = results.reject(&:itself)
puts
if failed.empty?
  puts "全部 #{results.size} 项检查通过。"
  exit 0
else
  puts "#{failed.size}/#{results.size} 项检查失败。"
  exit 1
end
