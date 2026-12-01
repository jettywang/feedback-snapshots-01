# frozen_string_literal: true

$LOAD_PATH.unshift(__dir__)
require "date"
require "time"
require_relative "version_store"
require_relative "versioned_record"
require_relative "holds"
require_relative "cleaner"
require_relative "compliance"

module Demo
  def self.say(title)
    puts
    puts "=" * 78
    puts title
    puts "=" * 78
  end

  def self.list_versions(record, store, deleted_store)
    store.for_item(record).each do |version|
      puts "  v%-2d %-10s %s  whodunnit=%-14s %s" % [
        version.id, version.event, version.created_at.iso8601,
        version.whodunnit, version.summary
      ]
    end
    deleted_store.select { |version| version.item_id == record.id }.each do |version|
      puts "  v%-2d %-10s %s  (DELETED) %s" % [
        version.id, version.event, version.created_at.iso8601, version.summary
      ]
    end
  end

  def self.run
    store = Contract.version_store
    registry = HoldRegistry.new
    audit = AuditLog.new
    gateway = ComplianceGateway.new(available: true)
    policy = RetentionPolicy.new(keep_last: 3)

    say "0. 合成历史（字段对应 PaperTrail versions 表；时间均为 2026 年）"
    vendor = Contract.create!(
      title: "Vendor Master Agreement", status: "draft", amount: 0,
      owner: "procurement", whodunnit: "alice", at: Time.utc(2026, 9, 1, 9, 0)
    )
    vendor.update!(status: "in_review", whodunnit: "alice",
                   at: Time.utc(2026, 9, 5, 10, 30))
    vendor.update!(amount: 120_000, whodunnit: "bob",
                   at: Time.utc(2026, 9, 12, 14, 0))
    vendor.update!(owner: "legal", whodunnit: "bob",
                   at: Time.utc(2026, 9, 20, 16, 15))
    vendor.update!(status: "signed", amount: 118_000, whodunnit: "carol",
                   at: Time.utc(2026, 9, 28, 11, 0))
    vendor.update!(status: "amending", whodunnit: "carol",
                   at: Time.utc(2026, 10, 8, 9, 45))
    vendor.update!(amount: 121_000, whodunnit: "carol",
                   at: Time.utc(2026, 10, 20, 15, 10))
    vendor.update!(status: "signed", whodunnit: "dave",
                   at: Time.utc(2026, 11, 1, 10, 0))
    vendor.update!(amount: 125_000, whodunnit: "dave",
                   at: Time.utc(2026, 11, 12, 13, 20))
    vendor.update!(status: "signed", whodunnit: "dave",
                   at: Time.utc(2026, 11, 24, 10, 0))

    nda = Contract.create!(
      title: "Mutual NDA", status: "draft", amount: 0,
      owner: "legal", whodunnit: "erin", at: Time.utc(2026, 3, 2, 8, 30)
    )
    nda.update!(status: "in_review", whodunnit: "erin",
                at: Time.utc(2026, 4, 10, 9, 0))
    nda.update!(status: "signed", whodunnit: "frank",
                at: Time.utc(2026, 5, 1, 15, 0))
    nda.update!(owner: "legal-apac", whodunnit: "frank",
                at: Time.utc(2026, 7, 19, 17, 30))
    nda.update!(amount: 5_000, whodunnit: "grace",
                at: Time.utc(2026, 9, 23, 12, 0))
    nda.update!(status: "renewed", whodunnit: "grace",
                at: Time.utc(2026, 11, 11, 10, 15))

    puts "记录 A: #{vendor.id} #{vendor.title}"
    list_versions(vendor, store, store.deleted)
    puts "记录 B: #{nda.id} #{nda.title}"
    list_versions(nda, store, store.deleted)

    say "1. 人工审批：两条不同期限 + 一条故意无效的审批（窗口倒置，必须被拒收）"
    hold_30d = RetentionHold.new(
      id: "HOLD-30D", item: vendor,
      window_start: Date.new(2026, 9, 1), window_end: Date.new(2026, 9, 30),
      reason: "legal review of signing dispute (30-day extension)",
      approver: "compliance.lead@example.com"
    )
    hold_2y = RetentionHold.new(
      id: "HOLD-2Y", item: nda,
      window_start: Date.new(2026, 3, 1), window_end: Date.new(2028, 2, 28),
      reason: "regulatory retention obligation (2 years)",
      approver: "dpo@example.com"
    )
    registry.submit(hold_30d)
    registry.submit(hold_2y)
    invalid = RetentionHold.build_unsafe(
      id: "HOLD-BAD", item_type: vendor.class.name, item_id: vendor.id,
      window_start: Date.new(2026, 10, 1), window_end: Date.new(2026, 9, 1),
      reason: "bad window", approver: "someone@example.com"
    )
    registry.submit(invalid)

    puts "已接受: #{registry.all.map { |hold|
      "#{hold.id} 窗口=#{hold.window_start}..#{hold.window_end} 审批人=#{hold.approver}"
    }.join("\n        ")}"
    registry.rejected.each do |entry|
      puts "已拒收: #{entry[:error]}"
    end
    covered = store.for_item(vendor).select { |version| hold_30d.covers?(version) }
    puts "核对 HOLD-30D 实际覆盖 A 的版本: #{covered.map(&:id).inspect}（仅窗口内、且仅限指定记录）"

    cleaner = VersionCleaner.new(
      store: store, registry: registry, audit_log: audit,
      policy: policy, gateway: gateway
    )

    say "2. 第一次清理：合规网关查询中断 -> 合格的旧版本只能 PENDING，不删除"
    gateway.available = false
    run_ids = [vendor, nda].map { |record|
      cleaner.run!(record, now: Time.utc(2026, 12, 2, 2, 0))
    }
    raise "expected two separate run ids" unless run_ids == %w[run-1 run-2]
    puts "A 现存版本: #{store.for_item(vendor).map(&:id).inspect}（一个都没删）"
    puts "B 现存版本: #{store.for_item(nda).map(&:id).inspect}（一个都没删）"
    pending = audit.all.select { |entry| entry.decision == RetentionDecisions::PENDING_REVIEW }
    puts "PENDING_REVIEW 条目: #{pending.map { |entry|
      "#{entry.item_id}/v#{entry.version_id}"
    }.inspect}"
    puts "原因示例: #{pending.map(&:detail).uniq.first}"

    say "3. 第二次清理：网关恢复，同批待审版本重新判定（逐条决策，绝不整对象删除）"
    gateway.available = true
    [vendor, nda].each { |record| cleaner.run!(record, now: Time.utc(2026, 12, 2, 3, 0)) }
    puts "A 现存版本: #{store.for_item(vendor).map(&:id).inspect}（v6/v7 超窗且在近 3 条之外，删除）"
    puts "B 现存版本: #{store.for_item(nda).map(&:id).inspect}（全部在 HOLD-2Y 窗口内，全留）"
    puts "已物理删除: #{store.deleted.map { |version|
      "#{version.item_id}/v#{version.id}"
    }.inspect}"

    say "4. 合规岗查询：为什么留下 / 为什么删除（含审批与原因码）"
    query = ComplianceQuery.new(store: store, registry: registry, audit_log: audit)
    [vendor, nda].each do |record|
      puts "-- #{record.id} 留存解释"
      query.why_kept(record).each do |row|
        line = "  v%-2d %-14s %s" % [row[:version_id], row[:reason_code], row[:detail]]
        line += " [审批=#{row[:hold_id]} 审批人=#{row[:approver]} 窗口=#{row[:window]}]" if row[:hold_id]
        puts line
      end
    end
    puts "-- 已删除版本的解释"
    query.destroyed_for(vendor).each do |row|
      puts "  v%d 在 #{row[:run_id]} 删除：#{row[:detail]}" % row[:version_id]
    end

    say "5. 正常读取保持：当前记录与旧版本 reify 都仍可用"
    puts "当前 A 实时状态: #{Contract.find(vendor.id).attributes.inspect}"
    old = store.for_item(vendor).find { |version| version.id == 3 }
    puts "reify v3 的快照: #{old.reify.inspect}（金额还是 120000，未受清理影响）"

    say "6. 新增事件后第三次清理：新版本照常记录；hold 是窗口化的，到期不再无限保护"
    vendor.update!(amount: 130_000, whodunnit: "dave",
                   at: Time.utc(2026, 12, 5, 9, 0))
    vendor.update!(status: "archived", whodunnit: "dave",
                   at: Time.utc(2026, 12, 8, 9, 0))
    nda.update!(status: "archived", whodunnit: "grace",
                at: Time.utc(2026, 12, 9, 9, 0))
    puts "新增后、清理前 A: #{store.for_item(vendor).map(&:id).inspect}"
    puts "新增后、清理前 B: #{store.for_item(nda).map(&:id).inspect}"
    [vendor, nda].each { |record| cleaner.run!(record, now: Time.utc(2026, 12, 10, 1, 0)) }
    puts "第三次清理后 A: #{store.for_item(vendor).map(&:id).inspect}（v8 也滑出近 3 条，被删；v1-v5 仍受 HOLD-30D 保护）"
    puts "第三次清理后 B: #{store.for_item(nda).map(&:id).inspect}"
    puts "累计删除: #{store.deleted.map { |version|
      "#{version.item_id}/v#{version.id}"
    }.inspect}"
    puts
    puts "A 最终留存解释:"
    query.why_kept(vendor).each do |row|
      line = "  v%-2d %-14s %s" % [row[:version_id], row[:reason_code], row[:detail]]
      line += " [审批=#{row[:hold_id]}]" if row[:hold_id]
      puts line
    end
    puts "B 最终留存解释（HOLD-2Y 窗口到 2028-02-28，含新增 v17 在内全部 HELD）:"
    query.why_kept(nda).each do |row|
      puts "  v%-2d %-14s [审批=%s]" % [row[:version_id], row[:reason_code], row[:hold_id]]
    end

    say "7. 审计轨迹完整性：每次运行、每个版本的决定都可追溯"
    audit.all.group_by(&:run_id).each do |run_id, entries|
      puts "#{run_id}: #{entries.map { |entry|
        "#{entry.item_id}/v#{entry.version_id}=#{entry.decision}"
      }.join(' ')}"
    end
  end
end

Demo.run
