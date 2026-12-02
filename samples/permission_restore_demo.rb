# frozen_string_literal: true

# Offline backup restore with an operations-approved permission decision.
#
# Builds a small backup ZIP whose entries carry distinct Unix modes, stages
# the source tree in one temporary path and restores into a second temporary
# path through Zip::PermissionRestore. The policy approves only the `bin/`
# prefix and one exact config file; one approved `chmod` is fault-injected to
# observe the failure path. Every decision is then reconciled against the
# archive metadata and the real files on disk.
#
# Run from the repository root:
#   ruby samples/permission_restore_demo.rb
#   ruby samples/permission_restore_demo.rb /path/to/run-root
#
# The script exits non-zero if any reconciliation check fails.

require 'fileutils'
require 'tmpdir'

$LOAD_PATH.unshift(File.expand_path('../lib', __dir__))
require 'zip'

File.umask(0o022)

RUN_ROOT   = File.expand_path(ARGV[0] || File.join(Dir.tmpdir, 'rubyzip-permission-restore-demo'))
STAGE_DIR  = File.join(RUN_ROOT, 'stage')     # temporary path #1: archive authoring tree
RESTORE_DIR = File.join(RUN_ROOT, 'restore')  # temporary path #2: restore destination
ZIP_PATH   = File.join(RUN_ROOT, 'backup-20261203.zip')

FAULT_ENTRY        = 'bin/hook.sh'
UNCONFIRMED_ENTRY  = 'secrets/key.pem'
APPROVED_PATHS     = %w[conf/app.conf].freeze
APPROVED_PREFIXES  = %w[bin/].freeze

PLAN = [
  { name: 'bin/', type: :dir, mode: 0o755 },
  { name: 'bin/tool.sh', type: :file, mode: 0o755,
    content: "#!/bin/sh\necho restore-tool\n" },
  { name: 'bin/hook.sh', type: :file, mode: 0o755,
    content: "#!/bin/sh\necho restore-hook\n" },
  { name: 'conf/', type: :dir, mode: 0o750 },
  { name: 'conf/app.conf', type: :file, mode: 0o640,
    content: "service=offline-backup\npermission=archive\n" },
  { name: 'conf/notes.txt', type: :file, mode: 0o640,
    content: "ops note: only conf/app.conf is approved\n" },
  { name: 'data/ledger.db', type: :file, mode: 0o600, content: "ledger-bytes\n" },
  { name: 'secrets/key.pem', type: :file, mode: 0o600,
    content: "-----BEGIN PRIVATE KEY-----\nDEMO-KEY\n-----END PRIVATE KEY-----\n" }
].freeze

# Expected outcome after the decision run and the injected chmod fault.
EXPECTED = {
  'bin/' => { status: :restored, mode: 0o755 },
  'bin/tool.sh' => { status: :restored, mode: 0o755 },
  'bin/hook.sh' => { status: :failed, mode: 0o644 },
  'conf/' => { status: :kept, mode: 0o755 },
  'conf/app.conf' => { status: :restored, mode: 0o640 },
  'conf/notes.txt' => { status: :kept, mode: 0o644 },
  'data/ledger.db' => { status: :kept, mode: 0o644 },
  'secrets/key.pem' => { status: :unconfirmed, mode: 0o644 }
}.freeze

def octal_mode(mode)
  mode ? format('%04o', mode & 0o7777) : '----'
end

def hr(char = '=')
  puts char * 104
end

def build_stage_and_zip
  FileUtils.rm_rf(RUN_ROOT)
  FileUtils.mkdir_p(STAGE_DIR)

  PLAN.each do |item|
    source = File.join(STAGE_DIR, item[:name].delete_suffix('/'))
    if item[:type] == :dir
      FileUtils.mkdir_p(source)
    else
      FileUtils.mkdir_p(File.dirname(source))
      File.write(source, item[:content])
    end
    File.chmod(item[:mode], source)
  end

  Zip::File.open(ZIP_PATH, create: true) do |zip|
    PLAN.each do |item|
      source = File.join(STAGE_DIR, item[:name].delete_suffix('/'))
      zip.add(item[:name], source)
    end
  end
end

def print_archive_inventory
  puts '【1】归档（rubyzip 读取 ZIP 中央目录中的权限位）'
  hr('-')
  puts format('  %-22s %-6s %-8s %-10s', 'entry', 'type', 'archive_mode', 'size')
  Zip::File.open(ZIP_PATH) do |zip|
    zip.entries.each do |entry|
      puts format('  %-22s %-6s %-8s %-10d', entry.name, entry.ftype,
                  octal_mode(entry.unix_perms), entry.size || 0)
    end
  end
  puts
end

def build_decider
  lambda do |context|
    approved = APPROVED_PATHS.include?(context.name) ||
               APPROVED_PREFIXES.any? { |prefix| context.name.start_with?(prefix) }

    decision =
      if context.name == UNCONFIRMED_ENTRY
        Zip::PermissionRestore::Decision.unconfirmed(
          'secrets 路径缺少运维批准工单，决定来源未确认'
        )
      elsif approved
        Zip::PermissionRestore::Decision.restore('命中运维批准路径清单')
      else
        Zip::PermissionRestore::Decision.keep('不在运维批准的路径范围内')
      end

    puts format('  decide %-20s archive=%s written=%s -> %-11s %s',
                context.name, context.archive_mode_octal,
                context.current_mode_octal, decision.action, decision.reason)
    decision
  end
end

def build_faulty_applier
  lambda do |path, mode|
    if File.basename(path) == File.basename(FAULT_ENTRY)
      raise Errno::EPERM, "fault-injected chmod failure on #{path}"
    end
    File.chmod(mode, path)
  end
end

def run_restore
  FileUtils.mkdir_p(RESTORE_DIR)
  restore = Zip::PermissionRestore.new(decider: build_decider,
                                        applier: build_faulty_applier)

  puts '【2】写入 + 权限恢复决定（每个条目写入完成后才征询决定）'
  hr('-')
  Zip::File.open(ZIP_PATH) do |zip|
    zip.extract_all(RESTORE_DIR, permission_restore: restore)
  end
  puts
  restore
end

def print_disk_tree
  puts '【3】实际文件树（stat 实测权限，含未作为归档条目显式登记的父目录）'
  hr('-')
  paths = [RESTORE_DIR] + Dir.glob(File.join(RESTORE_DIR, '**', '*')).sort
  paths.each do |path|
    stat = File.stat(path)
    relative = path.delete_prefix(RESTORE_DIR).delete_prefix(File::SEPARATOR)
    label = relative.empty? ? '(restore root)' : relative
    type = File.directory?(path) ? 'd' : '-'
    puts format('  %s %s  %s', type, octal_mode(stat.mode), label)
  end
  puts
end

def reconcile(restore)
  puts '【4】逐项核对：归档权限 × 决定台账 × 实际文件'
  hr('-')
  print_reconcile_header
  hr('-')

  checks = []
  Zip::File.open(ZIP_PATH) do |zip|
    zip.entries.each do |entry|
      ok, line = reconcile_row(zip, entry, restore)
      checks << ok
      puts line
    end
  end
  puts

  print_failure_observation(restore)
  print_summary(restore, checks)
  checks.all?
end

def print_reconcile_header
  puts format('  %-20s %-5s %-7s %-11s %-12s %-6s %-6s %-8s %s',
              'entry', 'type', 'archive', 'decision', 'record', 'before',
              'actual', 'content', 'check')
end

def reconcile_row(zip, entry, restore)
  name        = entry.name
  record      = restore.records.find { |candidate| candidate.name == name }
  actual_path = File.join(RESTORE_DIR, name.delete_suffix('/'))
  actual_mode = File.stat(actual_path).mode & 0o7777
  expected    = EXPECTED.fetch(name)
  plan        = PLAN.find { |item| item[:name] == name }

  archive_ok = (entry.unix_perms & 0o7777) == plan[:mode]
  record_ok  = !record.nil? && record.status == expected[:status]
  mode_ok    = actual_mode == expected[:mode]
  content_ok = !entry.file? || zip.read(name) == File.binread(actual_path)
  ok         = archive_ok && record_ok && mode_ok && content_ok

  check_note = ok ? 'OK' : "MISMATCH #{mismatch_note(record)}"
  line = format('  %-20s %-5s %-7s %-11s %-12s %-6s %-6s %-8s %s',
                name, entry.ftype, octal_mode(entry.unix_perms),
                record&.decision || 'MISSING', record&.status || 'MISSING',
                record ? octal_mode(record.before_mode) : '----',
                octal_mode(actual_mode),
                content_ok ? 'ok' : 'DIFF', check_note)
  [ok, line]
end

def mismatch_note(record)
  return record.error if record&.failed?

  'one of archive-mode, ledger-status, disk-mode or content checks failed'
end

def print_failure_observation(restore)
  puts '【5】一次失败的观察（故障注入：已批准条目 chmod 返回 EPERM）'
  hr('-')
  failed = restore.failed_records.first
  if failed
    actual_path = File.join(RESTORE_DIR, failed.name.delete_suffix('/'))
    puts "  条目            : #{failed.name}"
    puts "  归档权限        : #{failed.archive_mode_octal}"
    puts "  决定            : #{failed.decision}（#{failed.reason}）"
    puts "  请求应用模式    : #{octal_mode(failed.requested_mode)}"
    puts "  写入后模式      : #{octal_mode(failed.before_mode)}"
    puts "  失败原因        : #{failed.error}"
    puts "  台账状态        : #{failed.status}（verified=#{failed.verified}）"
    puts "  实际文件权限    : #{octal_mode(File.stat(actual_path).mode)}（写入内容仍完整）"
    puts '  结论            : 写入已完成，但权限变化未通过读回验证，' \
         '因此未登记为可验证变更；文件保留写入后的原权限。'
  else
    puts '  未观察到失败记录。'
  end
  puts
end

def print_summary(restore, checks)
  puts '【6】核对汇总'
  hr('-')
  puts "  临时 ZIP        : #{ZIP_PATH}"
  puts "  临时路径 1 (stage)  : #{STAGE_DIR}"
  puts "  临时路径 2 (restore) : #{RESTORE_DIR}"
  puts "  Ruby             : #{RUBY_VERSION} (#{RUBY_PLATFORM})；进程 umask=#{octal_mode(File.umask)}"
  puts "  台账记录总数    : #{restore.records.size}"
  verified = restore.verified_records.map(&:name).join(', ')
  kept = restore.records.select { |r| r.status == :kept }.map(&:name).join(', ')
  unconfirmed = restore.records.select { |r| r.status == :unconfirmed }.map(&:name).join(', ')
  failed = restore.failed_records.map(&:name).join(', ')
  puts "  已验证权限恢复  : #{verified}"
  puts "  显式保留原权限  : #{kept}"
  puts "  未确认而保留    : #{unconfirmed}"
  puts "  失败记录        : #{failed}"
  puts "  逐项核对通过    : #{checks.count(true)}/#{checks.size}"
  puts
  if checks.all? && restore.failed_records.size == 1
    puts '  最终结论: 全部决定均与归档权限和实际文件一致；失败项按预期保留原权限且未登记验证变更。'
  else
    puts '  最终结论: 存在核对不一致，请检查上方 MISMATCH 行。'
  end
  hr('=')
end

puts '离线恢复权限决定演示（rubyzip Zip::PermissionRestore）'
hr('=')
puts "  运行根目录: #{RUN_ROOT}"
puts

build_stage_and_zip
print_archive_inventory
restore = run_restore
print_disk_tree
success = reconcile(restore)

exit(success ? 0 : 1)
