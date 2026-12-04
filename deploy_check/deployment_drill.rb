# frozen_string_literal: true

# 可复跑的部署锁定检查（部署演练）。
#
# 演练拓扑（与验收要求一一对应）：
#   * 两个读取者：DeploymentLockCheck::StatsReader（统计读取者）
#                 DeploymentLockCheck::SecurityReader（安全读取者）
#   * 一次临时对象更新：向获准的 RuntimeStatistics 登记一个 TemporaryProbe。
#   * 分别对“正在使用的统计值”和“启动时已批准的固定安全配置”做真实读值核对。
#   * 另建两个使用相同默认的在跑实例，核对默认共享/独立锁定行为。
#
# 用法：
#   .feedback/bundle-env exec ruby deploy_check/deployment_drill.rb
#   deploy_check/run_drill.sh
#
# 退出码：全部检查通过为 0，否则为 1（可直接放进部署流水线 / 值班巡检）。

require_relative "lock_boundary"

module DeploymentLockCheck
  # 单个检查点结果。
  Check = Struct.new(:id, :title, :ok, :detail, keyword_init: true) do
    def passed?
      ok
    end
  end

  # 演练报告：检查点列表 + 关键真实读值，可打印为值班证据。
  class Report
    attr_reader :checks, :read_values, :run_id

    def initialize(run_id, checks, read_values)
      @run_id = run_id
      @checks = checks
      @read_values = read_values
    end

    def passed?
      checks.all?(&:passed?)
    end

    def failures
      checks.reject(&:passed?)
    end

    def text
      passed_count = checks.count(&:passed?)
      total = checks.size

      lines = []
      lines << "=" * 78
      lines << "部署锁定演练 / Deployment configuration-lock drill"
      lines << "run_id: #{run_id}"
      lines << "ruby: #{RUBY_VERSION} (#{RUBY_PLATFORM})"
      lines << "dry-configurable: #{Dry::Configurable::VERSION} (snapshot: #{DeploymentLockCheck::REPO_ROOT})"
      lines << "=" * 78

      checks.each do |check|
        marker = check.passed? ? "[PASS]" : "[FAIL]"
        lines << format("%s %-10s %s", marker, check.id, check.title)
        lines << "           #{check.detail}" if check.detail && !check.detail.empty?
      end

      lines << "-" * 78
      lines << "真实读值证据 / observed values through the readers:"
      read_values.each { |name, value| lines << "  #{name} = #{value.inspect}" }
      lines << "-" * 78
      lines << if passed?
                 "RESULT: ALL CHECKS PASSED (#{passed_count}/#{total}) — 锁定边界符合预期"
               else
                 "RESULT: CHECKS FAILED (#{passed_count}/#{total} passed) — 见上方 [FAIL] 项"
               end
      lines << "=" * 78
      lines.join("\n")
    end
  end

  # 部署演练执行器。每个进程运行一次；断言采用“更新前后差值”，
  # 因此在同一进程内重复调用 Drill.run 也不会因累计计数而误报。
  class Drill
    def self.run
      new.run
    end

    def initialize
      @checks = []
      @read_values = {}
      @run_id = "drill-#{Time.now.strftime('%Y%m%d%H%M%S')}-#{Process.pid}-#{rand(1000..9999)}"
    end

    def run
      boot_locked_service
      verify_declared_closure
      verify_direct_assignment_closure
      verify_legacy_instances_sharing_defaults
      perform_temporary_update_with_two_readers
      verify_freeze_values_contrast

      Report.new(@run_id, @checks, @read_values)
    end

    private

    def add_check(id, title, ok, detail = "")
      @checks << Check.new(id: id, title: title, ok: ok ? true : false, detail: detail.to_s)
    end

    # 期望某个写入入口抛出 FrozenConfigError；任何其他结果都视为锁定失效。
    def expect_frozen_rejection(id, title, &block)
      raised = nil
      begin
        block.call
      rescue Dry::Configurable::FrozenConfigError => error
        raised = error
      rescue StandardError => error
        raised = error
      end

      if raised.is_a?(Dry::Configurable::FrozenConfigError)
        add_check(id, title, true, "已拒绝：#{raised.class}: #{raised.message}")
      else
        add_check(id, title, false,
                  "预期 FrozenConfigError，但实际#{raised.nil? ? "写入被允许（锁定缺失）" : "抛出 #{raised.class}: #{raised.message}"}")
      end
    end

    # 阶段一：模拟启动引导并执行启动时锁定。
    def boot_locked_service
      @service = GatewayService.new
      @config = @service.config
      @stats = @config.runtime_stats
      @metrics_reader = StatsReader.new(@config)
      @security_reader = SecurityReader.new(@config)

      @read_values["boot.approved_security"] = APPROVED_SECURITY

      @service.finalize!
      @service.finalize! # 第二次调用必须是幂等 no-op，不抛异常

      add_check(
        "LOCK-01",
        "声明已关闭：finalize! 后宿主对象与 Config 均为 frozen",
        @service.frozen? && @config.frozen?,
        "GatewayService#frozen?=#{@service.frozen?}，config.frozen?=#{@config.frozen?}，二次 finalize! 幂等返回 #{@service.class} 实例"
      )

      nested_security = @config.security
      add_check(
        "LOCK-02",
        "嵌套对象处理①：嵌套 security Config 被递归冻结（声明面闭合）",
        nested_security.is_a?(Dry::Configurable::Config) && nested_security.frozen?,
        "config.security.class=#{nested_security.class.name}，frozen?=#{nested_security.frozen?}"
      )

      add_check(
        "LOCK-08",
        "嵌套对象处理②：作为值持有的统计对象默认不被冻结（活边界保留）",
        !@stats.frozen?,
        "config.runtime_stats.class=#{@stats.class.name}，frozen?=#{@stats.frozen?}（默认 finalize! 不冻结值）"
      )
    end

    # 阶段二：“声明已关闭”的只读旁证：frozen? 标志与真实读值。
    def verify_declared_closure
      @read_values["lock.config.frozen?"] = @config.frozen?
      @read_values["lock.service.frozen?"] = @service.frozen?
      @read_values["lock.security_config.frozen?"] = @config.security.frozen?
      @read_values["lock.stats_object.frozen?"] = @stats.frozen?
    end

    # 阶段三：所有直接赋值 / 批量写入入口都必须被锁定拒绝。
    def verify_direct_assignment_closure
      expect_frozen_rejection(
        "LOCK-03",
        "直接赋值已关闭：嵌套写入 config.security.mode= :permissive 被拒"
      ) do
        @config.security.mode = :permissive
      end

      expect_frozen_rejection(
        "LOCK-04",
        "直接赋值已关闭：替换统计对象引用 config.runtime_stats= ... 被拒（对象内部更新仍放行）"
      ) do
        @config.runtime_stats = RuntimeStatistics.new
      end

      expect_frozen_rejection(
        "LOCK-05",
        "直接赋值已关闭：方括号写入 config[:node_name] = \"changed\" 被拒"
      ) do
        @config[:node_name] = "changed"
      end

      expect_frozen_rejection(
        "LOCK-06",
        "直接赋值已关闭：configure { |c| ... } 块入口被拒"
      ) do
        @service.configure { |config| config.node_name = "changed" }
      end

      expect_frozen_rejection(
        "LOCK-07",
        "直接赋值已关闭：config.update(security: { mode: :open }) 递归批量写入被拒"
      ) do
        @config.update(security: { mode: :open })
      end

      # 拒绝之后，原统计对象引用与安全批准值都必须保持。
      add_check(
        "LOCK-10",
        "写入被拒后未发生替换：统计对象仍是演练持有的同一引用",
        @config.runtime_stats.equal?(@stats),
        "config.runtime_stats.object_id=#{@config.runtime_stats.object_id}，演练引用 object_id=#{@stats.object_id}"
      )

      snapshot_after_rejections = @security_reader.security_snapshot
      add_check(
        "DRILL-06",
        "所有写入尝试后，已批准安全配置真实读值保持启动批准值",
        snapshot_after_rejections == APPROVED_SECURITY,
        "security_reader.security_snapshot=#{snapshot_after_rejections.inspect}"
      )
      @read_values["security.after_rejected_writes"] = snapshot_after_rejections
    end

    # 阶段四：两个“既有实例”使用相同默认，核对可核对的共享/锁定行为。
    def verify_legacy_instances_sharing_defaults
      @legacy_a = GatewayService.new
      @legacy_b = GatewayService.new
      @legacy_a.finalize!
      @legacy_b.finalize!

      stats_a = @legacy_a.config.runtime_stats
      stats_b = @legacy_b.config.runtime_stats

      add_check(
        "DEFAULT-01",
        "既有实例使用相同默认：自定义统计默认对象按引用共享（不 dup）",
        stats_a.equal?(@stats) && stats_b.equal?(@stats) && stats_a.equal?(stats_b),
        "primary##{@stats.object_id} / legacy_a##{stats_a.object_id} / legacy_b##{stats_b.object_id}；" \
        "三者同一对象=#{stats_a.equal?(@stats) && stats_b.equal?(@stats)}"
      )

      security_a = SecurityReader.new(@legacy_a.config).security_snapshot
      security_b = SecurityReader.new(@legacy_b.config).security_snapshot
      add_check(
        "DEFAULT-02",
        "既有实例的安全设置读到同一启动批准值，且各自嵌套 Config 已冻结",
        security_a == APPROVED_SECURITY && security_b == APPROVED_SECURITY &&
          @legacy_a.config.security.frozen? && @legacy_b.config.security.frozen?,
        "legacy_a.security=#{security_a.inspect}；legacy_b.security=#{security_b.inspect}"
      )
      @read_values["legacy_a.security"] = security_a
      @read_values["legacy_b.security"] = security_b

      expect_frozen_rejection(
        "DEFAULT-03",
        "既有实例同样受锁：legacy_a.config.security.approval_id= 被拒",
        ) do
        @legacy_a.config.security.approval_id = "FORGED-APPROVAL"
      end
    end

    # 阶段五：两个读取者 + 一次临时对象更新，核对真实读值。
    def perform_temporary_update_with_two_readers
      before_marker = @metrics_reader.marker
      before_counter = @metrics_reader.temporary_probe_counter
      @read_values["stats.before_update.marker"] = before_marker
      @read_values["stats.before_update.counter"] = before_counter

      @probe = TemporaryProbe.new(@run_id, "DEPLOY-DRILL-58444-#{@run_id}", @stats.probe_count + 1)

      # 全演练唯一一次临时对象更新：走获准的统计对象 API，而不是配置赋值。
      @stats.apply_probe(@probe)

      after_counter = @stats.counter(:temporary_probe)
      after_marker = @metrics_reader.marker

      add_check(
        "DRILL-01",
        "两个读取者复用同一配置源：StatsReader 与 SecurityReader 读到同一统计对象",
        @metrics_reader.stats_object.equal?(@security_reader.stats_object) &&
          @metrics_reader.stats_object.equal?(@stats),
        "metrics_stats##{@metrics_reader.stats_object.object_id} / " \
        "compliance_stats##{@security_reader.stats_object.object_id}"
      )

      add_check(
        "DRILL-02",
        "一次临时对象更新经获准 API 生效：探针登记一次、计数增量恰为 1",
        after_counter - before_counter == 1 && @stats.latest_probe.equal?(@probe),
        "counter #{before_counter} -> #{after_counter}；latest_probe.marker=#{@stats.latest_probe&.marker.inspect}"
      )

      reader_one_marker = @metrics_reader.marker
      reader_one_counter = @metrics_reader.temporary_probe_counter
      add_check(
        "DRILL-03",
        "读取者一（统计读取者）真实读值等于刚写入的统计值",
        reader_one_marker == @probe.marker && reader_one_counter == after_counter,
        "StatsReader#marker=#{reader_one_marker.inspect}，StatsReader#temporary_probe_counter=#{reader_one_counter}"
      )
      @read_values["reader_1_stats.marker"] = reader_one_marker
      @read_values["reader_1_stats.counter"] = reader_one_counter

      reader_two_stats_marker = @security_reader.stats_marker
      add_check(
        "DRILL-04",
        "读取者二（安全读取者）经同一来源独立读到同一更新后的统计值",
        reader_two_stats_marker == @probe.marker,
        "SecurityReader#stats_marker=#{reader_two_stats_marker.inspect}（与读取者一一致=#{reader_two_stats_marker == reader_one_marker}）"
      )
      @read_values["reader_2_stats.marker"] = reader_two_stats_marker

      approved_snapshot = @security_reader.security_snapshot
      add_check(
        "DRILL-05",
        "读取者二对已批准固定安全配置的真实读值仍为启动批准基线",
        approved_snapshot == APPROVED_SECURITY,
        "SecurityReader#security_snapshot=#{approved_snapshot.inspect}"
      )
      @read_values["reader_2_security.snapshot"] = approved_snapshot

      legacy_marker_a = @legacy_a.config.runtime_stats.latest_probe&.marker
      legacy_marker_b = @legacy_b.config.runtime_stats.latest_probe&.marker
      add_check(
        "DEFAULT-04",
        "既有实例通过共享默认对象读到本次演练更新（相同默认可核对行为）",
        legacy_marker_a == @probe.marker && legacy_marker_b == @probe.marker,
        "legacy_a marker=#{legacy_marker_a.inspect}；legacy_b marker=#{legacy_marker_b.inspect}"
      )
      @read_values["legacy_a.stats.marker"] = legacy_marker_a
      @read_values["legacy_b.stats.marker"] = legacy_marker_b
    end

    # 阶段六：对照实验——若启动时使用 freeze_values: true，值对象本身也会被冻结，
    # 统计边界的自有更新会抛 FrozenError。用独立类/独立统计对象，避免污染主演练。
    def verify_freeze_values_contrast
      contrast_class = Class.new do
        include Dry::Configurable

        setting :runtime_stats, default: RuntimeStatistics.new
      end

      contrast_service = contrast_class.new
      contrast_service.finalize!(freeze_values: true)
      contrast_stats = contrast_service.config.runtime_stats

      frozen = contrast_stats.frozen?
      mutation_raised = false
      begin
        contrast_stats.apply_probe(TemporaryProbe.new(@run_id, "CONTRAST", 1))
      rescue FrozenError
        mutation_raised = true
      end

      add_check(
        "LOCK-09",
        "对照：finalize!(freeze_values: true) 连值对象一起冻结，统计自有更新抛 FrozenError",
        frozen && mutation_raised,
        "contrast stats frozen?=#{frozen}；apply_probe 抛出 FrozenError=#{mutation_raised}；" \
        "本接入据此选择默认 finalize! 以保留获准统计边界"
      )
    end
  end
end

if __FILE__ == $PROGRAM_NAME
  report = DeploymentLockCheck::Drill.run
  puts report.text
  exit(report.passed? ? 0 : 1)
end
