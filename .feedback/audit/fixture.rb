# frozen_string_literal: true

require "fileutils"
require_relative "archive"

module PaperTrailAudit
  # A fixed, reproducible investigation scenario. Two purported operators
  # ("alice" and "bob") edit the same Document. Their versions include an
  # exact-timestamp tie, a missing-id gap, and one rollback-generated version.
  # A second Document contributes a cross-item same-second row. Everything is
  # static so the archive can be rebuilt and checksummed offline.
  module Fixture
    T = "2026-11-30T09:00:00Z"
    TIE = "2026-11-30T09:06:00Z"

    def self.rows
      [
        row(101, PaperTrailAudit::LOCAL_SEQUENCE, "Document", "42", "create", "alice", "2026-11-30T09:00:00Z",
            object: { title: "采购合同", status: "draft", amount: 1000 },
            changes: { title: [nil, "采购合同"], status: [nil, "draft"], amount: [nil, 1000] },
            note: "对象创建"),
        row(102, PaperTrailAudit::LOCAL_SEQUENCE, "Document", "42", "update", "alice", "2026-11-30T09:01:00Z",
            object: { title: "采购合同", status: "submitted", amount: 1000 },
            changes: { status: %w[draft submitted] },
            note: "提交审批"),
        row(103, PaperTrailAudit::LOCAL_SEQUENCE, "Document", "42", "update", "bob", "2026-11-30T09:02:00Z",
            object: { title: "采购合同", status: "submitted", amount: 2500 },
            changes: { amount: [1000, 2500] },
            note: "调整金额"),
        # 104 缺失：versions 表中的连续 id 在这里断开，制造可报告的缺口。
        row(105, PaperTrailAudit::LOCAL_SEQUENCE, "Document", "42", "update", "alice", "2026-11-30T09:03:00Z",
            object: { title: "采购合同-修订", status: "submitted", amount: 2500 },
            changes: { title: ["采购合同", "采购合同-修订"] },
            note: "改名修订"),
        # 回滚：bob 把对象恢复到 id=102 的状态，PaperTrail 因此再写一条 update。
        row(106, PaperTrailAudit::LOCAL_SEQUENCE, "Document", "42", "update", "bob", "2026-11-30T09:04:00Z",
            object: { title: "采购合同", status: "submitted", amount: 1000 },
            changes: { title: ["采购合同-修订", "采购合同"], amount: [2500, 1000] },
            cause: PaperTrailAudit::ROLLBACK, reified_from: "102",
            note: "回滚到版本 102，记录的是恢复动作"),
        # 同秒的三条版本：两条本地连续序列（可用 id 定序），一条外部导入
        # （与本地 id 不同源，只能保留不确定次序），时间戳完全相同。
        row(107, PaperTrailAudit::LOCAL_SEQUENCE, "Document", "42", "update", "alice", TIE,
            object: { title: "采购合同", status: "approved", amount: 1000 },
            changes: { status: %w[submitted approved] },
            note: "同秒版本 A（本地序列）"),
        row(108, PaperTrailAudit::LOCAL_SEQUENCE, "Document", "42", "update", "alice", TIE,
            object: { title: "采购合同", status: "approved", amount: 1100 },
            changes: { amount: [1000, 1100] },
            note: "同秒版本 C（本地序列，与 107 同秒，按 id 推断在其后）"),
        row("X-204", PaperTrailAudit::IMPORT, "Document", "42", "update", "bob", TIE,
            object: { title: "采购合同", status: "approved", amount: 1200 },
            changes: { amount: [1100, 1200] },
            note: "同秒版本 B（外部导入，id 不可与本地序列比较）"),
        # 另一对象在同一秒也有版本，用于演示跨对象不能合并历史。
        row(77, PaperTrailAudit::LOCAL_SEQUENCE, "Document", "99", "create", "bob", TIE,
            object: { title: "备忘单", status: "draft" },
            changes: { title: [nil, "备忘单"], status: [nil, "draft"] },
            note: "跨对象同秒版本")
      ]
    end

    def self.build!(path)
      FileUtils.mkdir_p(File.dirname(path))
      PaperTrailAudit::Archive.write!(path, rows)
    end

    def self.row(id, source, type, item_id, event, actor, time, **extra)
      PaperTrailAudit::VersionRow.new(
        id: id.to_s,
        id_source: source,
        item_type: type,
        item_id: item_id,
        event: event,
        whodunnit: actor,
        created_at: time,
        cause: extra[:cause] || PaperTrailAudit::DIRECT,
        reified_from: extra[:reified_from],
        object: JSON.generate(extra[:object]),
        object_changes: JSON.generate(extra[:changes] || {}),
        note: extra[:note]
      )
    end
  end
end
