# frozen_string_literal: true

# Demonstrates controlled per-layer work shares for reading a ZIP nested
# inside a file package with rubyzip, including:
#
#   * a tiny standard fixture (four small text files + one inner ZIP + the
#     outer ticket-attachment package) with ordinary and nested entries
#     interleaved;
#   * the same input viewed in two entry orders (`:archive` central-directory
#     order and `:name` sorted order), with identical member sets and
#     per-layer work totals;
#   * a tight test quota that stops at the concrete inner layer and writes a
#     stop receipt;
#   * resuming the same JSON checkpoint with a normal quota, proving that
#     already-completed members are reused rather than counted as new outputs.
#
# Run from the repository root with the pinned feedback environment:
#
#   .feedback/bundle-env exec ruby -Ilib samples/nested_work_budget.rb
#
# or with any Ruby that has the standard library (this script adds ./lib to
# the load path itself):
#
#   ruby samples/nested_work_budget.rb
#
# Artifacts are written under demo-output/nested-work-budget/ (override with
# --output-dir=PATH or NWB_OUTPUT_DIR=PATH). The script self-checks every
# acceptance invariant and exits non-zero if any check fails.

require 'json'
require 'digest'
require 'fileutils'
require 'tmpdir'

LIB_DIR = ::File.expand_path('../lib', __dir__)
$LOAD_PATH.unshift(LIB_DIR) unless $LOAD_PATH.include?(LIB_DIR)

require 'zip'
require 'zip/nested_work_budget'

module NestedWorkBudgetDemo
  FIXED_TIME = ::Time.utc(2026, 12, 3, 9, 30, 0)
  INNER_LAYER = 'attachments/inner-ticket.zip'

  COVER_TEXT = "工单 WO-58346 附件核对包（外层封面）\n" \
               "本包用于核对工单附件：外层普通文件与一层合法的内层小归档交错存放。\n"
  MANIFEST_TEXT = "WO-58346 attachment manifest\n" \
                  "1. ticket-cover.txt        外层普通说明\n" \
                  "2. attachments/inner-ticket.zip  内层工单小归档\n" \
                  "3. manifest.txt             本清单\n"
  INNER_NOTE_TEXT = "内层便签 WO-58346：附件已核对，内容为标准小文本。\n"
  INNER_SLIP_TEXT = "内层回执 WO-58346：内层归档第二个普通条目。\n"

  SOURCE_FILES = {
    'outer/ticket-cover.txt' => COVER_TEXT,
    'outer/manifest.txt' => MANIFEST_TEXT,
    'inner/inner-note.txt' => INNER_NOTE_TEXT,
    'inner/inner-slip.txt' => INNER_SLIP_TEXT
  }.freeze

  module_function

  def main(argv)
    options = parse_args(argv)
    out_root = options[:output_dir] ||
               ENV.fetch('NWB_OUTPUT_DIR',
                         ::File.expand_path('../demo-output/nested-work-budget', __dir__))

    FileUtils.rm_rf(out_root)
    dirs = %w[sources package views records receipts deliverables]
    dirs.each { |name| FileUtils.mkdir_p(::File.join(out_root, name)) }

    puts '=' * 72
    puts '嵌套工单附件：逐层工作份额、两种顺序与可继续回执'
    puts "输出目录：#{out_root}"
    puts '=' * 72

    package_path = build_fixture(out_root)
    identity = digest_identity(package_path)
    puts "\n[1] 标准小文件夹具已生成：#{::File.basename(package_path)} " \
         "(#{identity['size']} 字节, sha256 #{identity['sha256'][0, 16]}...)"

    archive_view = run_order_view(out_root, package_path, identity, :archive)
    name_view = run_order_view(out_root, package_path, identity, :name)
    comparison = build_comparison(out_root, archive_view, name_view)
    crosscheck = stream_crosscheck(out_root, package_path, archive_view)

    stop_info = run_quota_stop_and_resume(out_root, package_path)

    report = build_report(out_root, identity, comparison, crosscheck, stop_info)
    report_path = ::File.join(out_root, 'run-report.json')
    write_json(report_path, report)

    print_summary(report, out_root)
    failed = report['checks'].reject { |check| check['ok'] }
    if failed.empty?
      puts "\n全部自检通过：#{report['checks'].length} 项。"
      puts "结果记录：#{::File.join(out_root, 'records', 'processing-record.json')}"
      puts "停止回执：#{::File.join(out_root, 'receipts', 'stop-receipt.json')}"
      puts "顺序对照：#{::File.join(out_root, 'views', 'comparison.json')}"
      return 0
    end

    warn "\n自检失败："
    failed.each { |check| warn "  - #{check['name']}: #{check['detail']}" }
    return 1
  rescue StandardError => e
    warn "演示运行出错：#{e.class}: #{e.message}"
    warn e.backtrace.first(12).join("\n")
    1
  end

  def parse_args(argv)
    options = {}
    argv.each do |arg|
      if arg.start_with?('--output-dir=')
        options[:output_dir] = arg.split('=', 2).last
      elsif arg == '--help' || arg == '-h'
        puts 'usage: samples/nested_work_budget.rb [--output-dir=PATH]'
        exit 0
      end
    end
    options
  end

  # Build the four plain source files, the inner ZIP and the outer package
  # with a fixed timestamp so the fixture bytes are reproducible.
  def build_fixture(out_root)
    SOURCE_FILES.each do |relative, content|
      path = ::File.join(out_root, 'sources', relative)
      FileUtils.mkdir_p(::File.dirname(path))
      ::File.write(path, content)
    end

    inner_path = ::File.join(out_root, 'package', 'inner-ticket.zip')
    Zip::File.open(inner_path, create: true) do |zip|
      zip.get_output_stream('inner-note.txt', time: FIXED_TIME) do |io|
        io.write(INNER_NOTE_TEXT)
      end
      zip.get_output_stream('inner-slip.txt', time: FIXED_TIME) do |io|
        io.write(INNER_SLIP_TEXT)
      end
    end

    package_path = ::File.join(out_root, 'package', 'ticket-package.zip')
    Zip::File.open(package_path, create: true) do |zip|
      # Deliberate interleaving: ordinary outer file, nested archive, then
      # another ordinary outer file.
      zip.get_output_stream('ticket-cover.txt', time: FIXED_TIME) do |io|
        io.write(COVER_TEXT)
      end
      zip.get_output_stream(INNER_LAYER, time: FIXED_TIME) do |io|
        io.write(::File.binread(inner_path))
      end
      zip.get_output_stream('manifest.txt', time: FIXED_TIME) do |io|
        io.write(MANIFEST_TEXT)
      end
    end
    package_path
  end

  def digest_identity(path)
    digest = Digest::SHA256.new
    ::File.open(path, 'rb') do |file|
      while (chunk = file.read(64 * 1024))
        digest.update(chunk)
      end
    end
    { 'path' => ::File.expand_path(path), 'size' => ::File.size(path),
      'sha256' => digest.hexdigest }
  end

  # Full, unrestricted view of the package in one entry order.
  def run_order_view(out_root, package_path, _identity, order)
    record_path = ::File.join(out_root, 'records', "full-#{order}-record.json")
    FileUtils.rm_f(record_path)
    record = Zip::NestedWorkBudget::ProcessingRecord.new(path: record_path, order: order)
    result = Zip::NestedWorkBudget::Processor.new(
      input_path: package_path, record: record,
      budget: Zip::NestedWorkBudget::Budget.new,
      order: order,
      output_dir: ::File.join(out_root, 'deliverables')).run

    view_path = ::File.join(out_root, 'views', "view-#{order}-order.json")
    write_json(view_path, result.view_h)

    puts "\n[2] 顺序=#{order} 状态=#{result.status} 成员=#{record.member_records.size}"
    record.layers.each_value do |layer|
      puts format('    层 depth=%d %-42s 父层工作=%2d 普通文件工作=%2d 条目扫描=%d',
                  layer['depth'], layer['layer_id'],
                  layer['parent_work'], layer['file_work'], layer['entries_seen'])
    end
    sequence = result.trace
      .select { |event| event['status'] == 'completed' }
      .map { |event| "#{event['layer_id']}:#{event['member']}" }
    puts "    完成顺序: #{sequence.join(' -> ')}"
    result
  end

  def build_comparison(out_root, archive_result, name_result)
    archive_ids = archive_result.record.member_records.map { |m| m['id'] }.sort
    name_ids = name_result.record.member_records.map { |m| m['id'] }.sort

    layer_summary = lambda do |result|
      result.record.layers.to_h do |layer_id, layer|
        [layer_id, {
          'depth' => layer['depth'],
          'parent_work' => layer['parent_work'],
          'file_work' => layer['file_work'],
          'entries_seen' => layer['entries_seen'],
          'bytes_read' => layer['bytes_read']
        }]
      end
    end

    outer_sequence = lambda do |result|
      result.trace
        .select { |event| event['status'] == 'completed' && event['layer_id'] == 'outer' }
        .map { |event| event['member'] }
    end

    comparison = {
      'schema' => 'nested-work-budget/order-comparison/1',
      'orders' => %w[archive name],
      'member_sets_equal' => archive_ids == name_ids,
      'member_count' => archive_ids.length,
      'member_ids_by_order' => { 'archive' => archive_ids, 'name' => name_ids },
      'layer_work_equal' => layer_summary.call(archive_result) ==
                            layer_summary.call(name_result),
      'layer_totals_by_order' => {
        'archive' => layer_summary.call(archive_result),
        'name' => layer_summary.call(name_result)
      },
      'outer_completed_sequence' => {
        'archive' => outer_sequence.call(archive_result),
        'name' => outer_sequence.call(name_result)
      },
      'sequences_differ' => outer_sequence.call(archive_result) !=
                            outer_sequence.call(name_result)
    }
    write_json(::File.join(out_root, 'views', 'comparison.json'), comparison)

    puts "\n[3] 两种顺序对照：成员集合一致=#{comparison['member_sets_equal']}，" \
         "各层工作一致=#{comparison['layer_work_equal']}，" \
         "外层顺序不同=#{comparison['sequences_differ']}"
    comparison
  end

  # Independent verification through Zip::InputStream's sequential boundary.
  def stream_crosscheck(out_root, package_path, archive_result)
    expected = archive_result.record.member_records
      .select { |m| m['kind'] == 'file' }
      .to_h { |m| [[m['layer_id'], m['name']], m['content_sha256']] }

    observed = {}
    Zip::InputStream.open(package_path) do |stream|
      while (entry = stream.get_next_entry)
        content = stream.read
        observed[['outer', entry.name]] = Digest::SHA256.hexdigest(content.b)
        if entry.name == INNER_LAYER
          Zip::InputStream.open(StringIO.new(content)) do |inner|
            while (inner_entry = inner.get_next_entry)
              inner_content = inner.read
              observed[[INNER_LAYER, inner_entry.name]] =
                Digest::SHA256.hexdigest(inner_content.b)
            end
          end
        end
      end
    end

    matches = expected.map do |key, sha|
      { 'layer_id' => key[0], 'name' => key[1],
        'record_sha256' => sha, 'stream_sha256' => observed[key],
        'match' => observed[key] == sha }
    end
    crosscheck = {
      'schema' => 'nested-work-budget/stream-crosscheck/1',
      'all_match' => matches.all? { |m| m['match'] },
      'matches' => matches
    }
    write_json(::File.join(out_root, 'views', 'stream-crosscheck.json'), crosscheck)
    puts "[4] 流式读取入口独立核对：#{matches.count { |m| m['match'] }}/#{matches.length} 个普通条目摘要一致"
    crosscheck
  end

  # The required quota-stop receipt plus a resumable continuation.
  def run_quota_stop_and_resume(out_root, package_path)
    record_path = ::File.join(out_root, 'records', 'processing-record.json')
    receipt_path = ::File.join(out_root, 'receipts', 'stop-receipt.json')
    checkpoint_snapshot = ::File.join(out_root, 'records', 'stop-checkpoint.json')
    resume_path = ::File.join(out_root, 'records', 'resume-result.json')
    deliverables = ::File.join(out_root, 'deliverables')
    FileUtils.rm_f(record_path)

    tight_budget = Zip::NestedWorkBudget::Budget.new(
      layer_shares: {
        INNER_LAYER => Zip::NestedWorkBudget::SharePolicy.new(parent: 100, file: 1)
      })

    record = Zip::NestedWorkBudget::ProcessingRecord.new(path: record_path, order: :archive)
    stopped = Zip::NestedWorkBudget::Processor.new(
      input_path: package_path, record: record, budget: tight_budget,
      order: :archive, output_dir: deliverables, receipt_path: receipt_path).run

    puts "\n[5] 测试额度（内层普通文件份额=1）首次运行：status=#{stopped.status}"
    if stopped.receipt
      r = stopped.receipt
      puts "    停止层：depth=#{r.layer[:depth]} id=#{r.layer[:id]}"
      puts "    配额：#{r.quota[:role]}/#{r.quota[:kind]} 上限=#{r.quota[:limit]} " \
           "已用=#{r.quota[:used]} 待处理=#{r.pending_member}"
      puts "    回执：#{receipt_path}"
    end
    FileUtils.cp(record_path, checkpoint_snapshot)

    # Continue from the persisted checkpoint with a normal share allocation.
    loaded = Zip::NestedWorkBudget::ProcessingRecord.load(record_path)
    resumed = Zip::NestedWorkBudget::Processor.new(
      input_path: package_path, record: loaded,
      budget: Zip::NestedWorkBudget::Budget.new,
      order: :archive, output_dir: deliverables).run
    write_json(resume_path, resumed.view_h)

    puts "[6] 同一记录继续：status=#{resumed.status}，" \
         "新输出=#{resumed.new_member_ids.length}，复用已完成=#{resumed.reused_member_ids.length}"
    resumed_names = loaded.member_records
      .select { |m| resumed.new_member_ids.include?(m['id']) }
      .map { |m| "#{m['layer_id']}/#{m['name']}" }
    reused_names = loaded.member_records
      .select { |m| resumed.reused_member_ids.include?(m['id']) }
      .map { |m| "#{m['layer_id']}/#{m['name']}" }
    puts "    本次新完成: #{resumed_names.join(', ')}"
    puts "    本次复用: #{reused_names.join(', ')}"

    {
      stopped: stopped,
      resumed: resumed,
      receipt_path: receipt_path,
      record_path: record_path,
      checkpoint_snapshot: checkpoint_snapshot,
      resume_path: resume_path
    }
  end

  def build_report(out_root, identity, comparison, crosscheck, stop_info)
    stopped = stop_info[:stopped]
    resumed = stop_info[:resumed]
    final_record = resumed.record
    receipt_json = JSON.parse(::File.read(stop_info[:receipt_path])) rescue nil

    checks = []
    add_check = lambda do |name, ok, detail|
      checks << { 'name' => name, 'ok' => !!ok, 'detail' => detail.to_s }
    end

    add_check.call('fixture_contains_outer_inner_and_ordinary_entries',
                   ::File.file?(::File.join(out_root, 'package', 'ticket-package.zip')),
                   'ticket-package.zip built from four standard small texts')
    add_check.call('both_orders_completed',
                   comparison['member_count'] == 5,
                   "member count per order=#{comparison['member_count']}")
    add_check.call('two_orders_have_same_member_set',
                   comparison['member_sets_equal'],
                   "archive=#{comparison['member_ids_by_order']['archive'].length} " \
                   "name=#{comparison['member_ids_by_order']['name'].length}")
    add_check.call('two_orders_have_same_per_layer_work',
                   comparison['layer_work_equal'],
                   JSON.generate(comparison['layer_totals_by_order']))
    add_check.call('two_orders_use_different_sequences',
                   comparison['sequences_differ'],
                   "archive=#{comparison['outer_completed_sequence']['archive'].join('>')} " \
                   "name=#{comparison['outer_completed_sequence']['name'].join('>')}")
    add_check.call('stream_read_boundary_matches_record',
                   crosscheck['all_match'],
                   "#{crosscheck['matches'].count { |m| m['match'] }}/#{crosscheck['matches'].length}")

    add_check.call('quota_run_stops_at_inner_layer',
                   stopped.stopped? &&
                     stopped.receipt&.layer&.dig(:id) == INNER_LAYER &&
                     stopped.receipt&.pending_member == 'inner-slip.txt',
                   "status=#{stopped.status} layer=#{stopped.receipt&.layer.inspect}")
    add_check.call('stop_receipt_artifact_names_specific_layer',
                   receipt_json &&
                     receipt_json['status'] == 'stopped' &&
                     receipt_json['layer']['id'] == INNER_LAYER &&
                     receipt_json['pending_member'] == 'inner-slip.txt',
                   stop_info[:receipt_path])
    stopped_snapshot = Zip::NestedWorkBudget::ProcessingRecord
      .load(stop_info[:checkpoint_snapshot])
    add_check.call('stop_checkpoint_keeps_completed_members',
                   stopped_snapshot.member_records.map { |m| m['name'] }.sort ==
                     %w[inner-note.txt ticket-cover.txt],
                   stopped_snapshot.member_records.map { |m| m['name'] }.inspect)

    add_check.call('resume_completes_same_input',
                   resumed.completed? && final_record.status == 'completed',
                   "status=#{resumed.status} attempts=#{final_record.attempts.length}")
    add_check.call('resume_does_not_recount_completed_members',
                   resumed.reused_member_ids.length == 2 &&
                     resumed.new_member_ids.length == 3 &&
                     final_record.member_records.length == 5 &&
                     final_record.member_records.map { |m| m['id'] }.uniq.length == 5,
                   "new=#{resumed.new_member_ids.length} reused=#{resumed.reused_member_ids.length} " \
                   "total=#{final_record.member_records.length}")
    add_check.call('resume_attempts_record_actual_work',
                   final_record.attempts.length == 2 &&
                     final_record.attempts.first['status'] == 'stopped' &&
                     final_record.attempts.last['status'] == 'completed',
                   final_record.attempts.map { |a| a['status'] }.inspect)

    deliverable_checks = SOURCE_FILES.keys.all? do |source_relative|
      # sources are outer/* and inner/*; deliverables mirror layer chains.
      expected_deliverable =
        if source_relative.start_with?('outer/')
          ::File.join(out_root, 'deliverables', source_relative)
        else
          name = ::File.basename(source_relative)
          ::File.join(out_root, 'deliverables', INNER_LAYER, name)
        end
      ::File.file?(expected_deliverable) &&
        ::File.binread(expected_deliverable).b == SOURCE_FILES[source_relative].b
    end
    add_check.call('delivered_contents_match_standard_sources',
                   deliverable_checks, 'four small text files verified byte-for-byte')

    {
      'schema' => 'nested-work-budget/run-report/1',
      'generated_at' => Time.now.utc.iso8601,
      'input' => identity,
      'out_root' => out_root,
      'artifacts' => {
        'package' => 'package/ticket-package.zip',
        'sources' => 'sources/',
        'view_archive_order' => 'views/view-archive-order.json',
        'view_name_order' => 'views/view-name-order.json',
        'comparison' => 'views/comparison.json',
        'stream_crosscheck' => 'views/stream-crosscheck.json',
        'processing_record' => 'records/processing-record.json',
        'stop_checkpoint' => 'records/stop-checkpoint.json',
        'resume_result' => 'records/resume-result.json',
        'stop_receipt' => 'receipts/stop-receipt.json',
        'deliverables' => 'deliverables/'
      },
      'checks' => checks
    }
  end

  def print_summary(report, out_root)
    puts "\n" + '-' * 72
    puts '自检结果：'
    report['checks'].each do |check|
      puts "  [#{check['ok'] ? 'PASS' : 'FAIL'}] #{check['name']}"
    end
    puts '-' * 72
    puts "产物根目录：#{out_root}"
  end

  def write_json(path, data)
    FileUtils.mkdir_p(::File.dirname(path))
    ::File.write(path, JSON.pretty_generate(data) + "\n")
    path
  end
end

if __FILE__ == $PROGRAM_NAME
  exit NestedWorkBudgetDemo.main(ARGV)
end
