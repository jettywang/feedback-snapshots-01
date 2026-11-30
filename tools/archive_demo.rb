# frozen_string_literal: true
# End-to-end demonstration of Mail::ArchiveDelivery.
#
# Runs entirely inside a temporary directory:
#   1. Two fictional recipients are configured with different archive approval.
#   2. A normal delivery writes the approved recipient and rejects the other.
#   3. A second delivery is interrupted mid-write, then resumed.
#   4. Every receipt is matched back to its file and the payload is read back.
require 'fileutils'
require 'tmpdir'
require 'json'
require 'digest'

$LOAD_PATH.unshift(File.expand_path('../lib', __dir__))
require 'mail'

ALICE = 'alice@demo.test'
BOB = 'bob@demo.test'

def heading(text)
  puts "\n== #{text} #{'=' * (68 - text.size)}"
end

def show_receipt(receipt)
  puts format('  %-18<recipient>s %<status>-16s attempt=%<attempt>d resumed=%<resumed>s path=%<path>s',
              receipt)
end

def verify(receipts, delivery, root)
  heading '回执与落盘文件对账'
  receipts.each do |receipt|
    case receipt[:status]
    when 'written'
      on_disk = File.file?(receipt[:path])
      checksum = on_disk && Digest::SHA256.hexdigest(File.read(receipt[:path])) == receipt[:sha256]
      inside = receipt[:path].start_with?(root)
      puts "  [OK]   #{receipt[:recipient]} 文件存在=#{on_disk} 校验和匹配=#{checksum} 位于归档内=#{inside}"
      puts "         回读内容首行: #{delivery.read_receipt(receipt).lines.first.chomp}"
    when 'pending_approval'
      leaked = Dir.glob(File.join(root, '**', "*#{receipt[:recipient].split('@').first}*")).any?
      puts "  [OK]   #{receipt[:recipient]} 待审批, 无任何落盘文件 (泄露=#{leaked})"
    when 'aborted'
      partial = File.file?(receipt[:path]) && receipt[:path].end_with?('.partial')
      puts "  [WARN] #{receipt[:recipient]} 中止于提交前, 残留分片存在=#{partial}: #{receipt[:error]}"
    end
  end
end

root = File.join(Dir.tmpdir, "mail-archive-demo-#{Process.pid}")
FileUtils.rm_rf(root)
FileUtils.mkdir_p(root)
puts "归档根目录: #{root}"

# 1. 两个虚构收件对象, 只有 Alice 获得归档许可。
heading '1. 归档许可: Alice 已批准, Bob 待审批'
puts "  approved_recipients = [#{ALICE.inspect}]"

# 2. 一次正常写入。
heading '2. 正常发送'
mail = Mail.new do
  from 'noreply@demo.test'
  to "#{ALICE}, #{BOB}"
  subject '第一次正常投递'
  content_type 'text/plain; charset=UTF-8'
  body '普通内容, 成功后应可回读。'
  message_id '<normal-delivery-0001@archive.demo>'
end
delivery = Mail::ArchiveDelivery.new(
  :location => root,
  :approved_recipients => [ALICE]
)
first_receipts = delivery.deliver!(mail)
first_receipts.each { |receipt| show_receipt(receipt) }
verify(first_receipts, delivery, root)

# 3. Bob 获得许可后, 第二次发送在 Bob 落盘途中退出, 然后续做。
heading '3. 中止后的续做'
resume_mail = Mail.new do
  from 'noreply@demo.test'
  to "#{ALICE}, #{BOB}"
  subject '第二次投递: 中止再续做'
  content_type 'text/plain; charset=UTF-8'
  body '该消息先留下分片, 再由下一次发送补齐。'
  message_id '<resume-delivery-0002@archive.demo>'
end

aborted = Mail::ArchiveDelivery.new(
  :location => root,
  :approved_recipients => [ALICE, BOB],
  :abort_after_partial => [BOB]
)
aborted_receipts = aborted.deliver!(resume_mail)
aborted_receipts.each { |receipt| show_receipt(receipt) }
verify(aborted_receipts, aborted, root)

puts '  -- 移除中止注入, 重新发送同一消息 --'
resumed = Mail::ArchiveDelivery.new(
  :location => root,
  :approved_recipients => [ALICE, BOB]
)
resumed_receipts = resumed.deliver!(resume_mail)
resumed_receipts.each { |receipt| show_receipt(receipt) }
verify(resumed_receipts, resumed, root)

heading '最终目录结构'
Dir.glob(File.join(root, '**', '*')).sort.each do |path|
  puts "  #{path.sub(root, '<archive>')}#{'/' if File.directory?(path)}"
end

heading '持久化回执 receipts.json (按收件人汇总状态)'
manifest = JSON.parse(File.read(File.join(root, Mail::ArchiveDelivery::MANIFEST_FILE)))
manifest['receipts'].group_by { |entry| entry['recipient'] }.each do |address, entries|
  chain = entries.map { |entry| "#{entry['status']}(##{entry['attempt']})" }.join(' -> ')
  puts "  #{address}: #{chain}"
end

# 4. 全局断言: 每个 written 回执都能对到相应文件, 且不存在游离分片。
heading '4. 最终断言'
written = manifest['receipts'].select { |entry| entry['status'] == 'written' }
all_match = written.all? do |entry|
  File.file?(entry['path']) && Digest::SHA256.hexdigest(File.read(entry['path'])) == entry['sha256']
end
partials = Dir.glob(File.join(root, '**', '*.partial'))
puts "  全部 written 回执与文件一一对应: #{all_match}"
puts "  残留分片数量: #{partials.size} (期望 0)"
raise 'demo verification failed' unless all_match && partials.empty?
puts "\n演示完成。归档保留在: #{root}"
