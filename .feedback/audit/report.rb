# frozen_string_literal: true

require_relative "archive"

module PaperTrailAudit
  # Renders a human-readable, investigator-facing report from an Archive.
  # The report states evidence for every ordering decision and explicitly
  # marks what cannot be judged.
  class Report
    def initialize(archive)
      @archive = archive
    end

    def render
      lines = []
      lines << "PaperTrail 离线调查报告"
      lines << "========================"
      lines << "归档文件: #{@archive.path}"
      lines << "SHA-256 : #{@archive.checksum}"
      lines << "版本行数: #{@archive.rows.size}，涉及对象: #{@archive.item_keys.size}"
      lines << ""
      lines << "定序规则（与 PaperTrail 一致）"
      lines << "- 同对象版本按 (created_at, 整数 id) 排序，参照 " \
               "PaperTrail::VersionConcern#timestamp_sort_order。"
      lines << "- created_at 不同：按时间定序。"
      lines << "- created_at 相同且 id 同属本地连续序列：用 id 定序，标注为同秒推断。"
      lines << "- created_at 相同但 id 来源不同/缺失：标记为不作判断，保留不确定次序。"
      lines << "- 不同对象的版本即使同秒也不能并入同一条历史。"
      lines << "- cause=rollback 的行是回滚产生的版本，单独核验，不与普通变更混同。"
      lines << ""
      lines.concat(render_ties)
      lines << ""
      lines.concat(render_items)
      lines.concat(render_rollbacks)
      lines << ""
      lines << "不作判断（不确定）清单"
      undetermined = collect_undetermined
      if undetermined.empty?
        lines << "- 无。"
      else
        undetermined.each { |entry| lines << "- #{entry}" }
      end
      lines.join("\n") + "\n"
    end

    private

    def render_ties
      lines = ["同时间戳版本核对"]
      ties = @archive.timestamp_ties
      if ties.empty?
        lines << "- 没有 created_at 完全相同的版本。"
        return lines
      end
      ties.each do |tie|
        lines << "- 时间戳 #{tie[:timestamp]} 下有 #{tie[:rows].size} 条版本："
        tie[:rows].each do |row|
          lines << "    id=#{row.id} [#{row.id_source}] #{row.item_type}##{row.item_id} " \
                   "event=#{row.event} actor=#{row.whodunnit} cause=#{row.cause}"
        end
        if tie[:cross_item]
          lines << "    判断: 跨对象同秒，时间戳相同不能说明任何先后，也不能合并为一条历史。"
        end
        tie[:same_item].each do |(item_key, group)|
          lines << "    同对象 #{item_key.join('#')} 的同秒版本按 id 序列在对象历史中单独给证。"
        end
      end
      lines
    end

    def render_items
      lines = ["逐对象历史（原有逐实体历史的离线视图）"]
      @archive.item_keys.each do |(item_type, item_id)|
        history = @archive.timeline(item_type, item_id)
        lines << "- #{item_type}##{item_id}（#{history.size} 条版本）"
        history.each do |row|
          marker = row.rollback? ? "回滚" : "变更"
          lines << "    #{ordinal(row)} id=#{row.id} [#{row.id_source}] #{row.created_at} " \
                   "event=#{row.event} actor=#{row.whodunnit} (#{marker})"
        end
        @archive.chain_gaps(item_type, item_id).each do |gap|
          lines << "    缺口: id=#{gap[:after].id} 与 id=#{gap[:before].id} 之间缺少 " \
                   "#{gap[:missing]} 个本地序列版本，状态重建不完整。"
        end
        history.each_cons(2) do |previous, current|
          evidence = @archive.transition_evidence(previous, current)
          lines << "    先后证据 #{previous.id} -> #{current.id}: #{evidence[:basis]}"
          lines << "      保留意见: #{evidence[:uncertainty]}" if evidence[:uncertainty]
        end
      end
      lines
    end

    def render_rollbacks
      lines = ["", "回滚记录区分与核验"]
      rollbacks = @archive.rollback_rows
      if rollbacks.empty?
        lines << "- 没有回滚产生的版本。"
        return lines
      end
      rollbacks.each do |row|
        result = @archive.verify_rollback(row)
        lines << "- id=#{row.id} #{row.item_type}##{row.item_id} actor=#{row.whodunnit} " \
                 "声明回滚自 id=#{row.reified_from}"
        case result[:status]
        when :verified
          lines << "    核验通过: 该行 object 与版本 #{result[:target].id} 的 object 一致。"
        when :mismatch
          lines << "    核验异常: object 与版本 #{result[:target].id} 不一致，需人工复核。"
        when :unverifiable
          lines << "    无法核验: #{result[:reason]}。"
        end
        lines << "    说明: 这是回滚事件产生的新版本，记录的是操作者的恢复动作，" \
                 "不代表该时刻出现了原创内容变更。"
      end
      lines
    end

    def collect_undetermined
      entries = []
      @archive.item_keys.each do |(item_type, item_id)|
        history = @archive.timeline(item_type, item_id)
        history.each_cons(2) do |previous, current|
          evidence = @archive.transition_evidence(previous, current)
          next unless evidence[:status] == :undetermined
          entries << "#{item_type}##{item_id}: #{previous.id} 与 #{current.id} — #{evidence[:basis]}"
        end
        @archive.chain_gaps(item_type, item_id).each do |gap|
          entries << "#{item_type}##{item_id}: id=#{gap[:after].id} 与 id=#{gap[:before].id} " \
                     "之间有 #{gap[:missing]} 个版本缺口，缺口内次序无法判断"
        end
      end
      @archive.timestamp_ties.each do |tie|
        entries << "时间戳 #{tie[:timestamp]}: 跨对象版本之间不排序、不合并历史" if tie[:cross_item]
      end
      entries
    end

    def ordinal(row)
      item_type, item_id = row.item_key
      @archive.timeline(item_type, item_id).index(row)
    end
  end

  class CLI
    USAGE = <<~TEXT
      用法:
        ruby .feedback/audit/cli.rb build              # 从内置事件生成归档小表
        ruby .feedback/audit/cli.rb report [归档路径]   # 输出离线调查报告
        ruby .feedback/audit/cli.rb item 类型 id [路径] # 回查单个对象的历史与证据
        ruby .feedback/audit/cli.rb ties [归档路径]     # 只看同时间戳版本
    TEXT

    DEFAULT_ARCHIVE = File.expand_path("data/versions_archive.jsonl", __dir__)

    def self.run(argv)
      command = argv.shift
      case command
      when "build"
        path = argv.first || DEFAULT_ARCHIVE
        require_relative "fixture"
        archive = Fixture.build!(path)
        puts "已写入 #{archive.rows.size} 行到 #{path}"
        puts "SHA-256 #{archive.checksum}"
      when "report"
        puts Report.new(Archive.load!(argv.first || DEFAULT_ARCHIVE)).render
      when "item"
        item_type, item_id, path = argv
        archive = Archive.load!(path || DEFAULT_ARCHIVE)
        puts item_section(archive, item_type, item_id)
      when "ties"
        archive = Archive.load!(argv.first || DEFAULT_ARCHIVE)
        puts tie_section(archive)
      else
        puts USAGE
      end
    end

    def self.item_section(archive, item_type, item_id)
      lines = ["#{item_type}##{item_id} 离线回查"]
      history = archive.timeline(item_type, item_id)
      return lines.concat(["未找到该对象的版本。"]).join("\n") + "\n" if history.empty?
      history.each do |row|
        lines << "id=#{row.id} [#{row.id_source}] #{row.created_at} event=#{row.event} " \
                 "actor=#{row.whodunnit} cause=#{row.cause}"
        changes = row.changes_hash
        lines << "  变更字段: #{changes}" unless changes.empty?
      end
      archive.chain_gaps(item_type, item_id).each do |gap|
        lines << "缺口: #{gap[:after].id} -> #{gap[:before].id} 缺 #{gap[:missing]} 行"
      end
      history.each_cons(2) do |previous, current|
        evidence = archive.transition_evidence(previous, current)
        lines << "先后 #{previous.id} -> #{current.id} [#{evidence[:status]}]: #{evidence[:basis]}"
        lines << "  保留意见: #{evidence[:uncertainty]}" if evidence[:uncertainty]
      end
      lines.join("\n") + "\n"
    end

    def self.tie_section(archive)
      lines = ["同时间戳版本"]
      ties = archive.timestamp_ties
      return lines.concat(["无。"]).join("\n") + "\n" if ties.empty?
      ties.each do |tie|
        lines << "#{tie[:timestamp]} (#{tie[:rows].size} 条, " \
                 "#{tie[:cross_item] ? '含跨对象' : '同一对象'})"
        tie[:rows].each do |row|
          lines << "  id=#{row.id} [#{row.id_source}] #{row.item_type}##{row.item_id} " \
                   "#{row.event} actor=#{row.whodunnit}"
        end
      end
      lines.join("\n") + "\n"
    end
  end
end
