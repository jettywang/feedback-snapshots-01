# frozen_string_literal: true

# permission-drill/permission_drill.rb
#
# 可重跑演练：dry-configurable 父类 -> 两个子类分支的默认规则继承，
# 与「应用执行写入的角色授权」是两条独立的链。
#
# 演练剧情（与值班核对场景一一对应）：
#   1. 用父类 RuleParent 与两个子类 BranchAlpha / BranchBeta 建立类级配置，
#      并用 include 风格再各建一个实例（InstanceParent/Alpha/Beta）。
#   2. 角色 duty_oncall 可读父类与两个分支的配置，但写权限只授予
#      BranchAlpha 的嵌套叶子 feature.nested_opt。
#   3. duty 先读取两份分支配置（显示值完全相同）。
#   4. 对 BranchAlpha 的同一嵌套选项发起变更、进入批准等待；
#      等待窗口内由值班主管撤销 duty 对 BranchAlpha 的写资格；
#      审批人随后仍批准该工单；提交时在「提交瞬间」重新鉴权 -> 写入被拒绝。
#   5. 父类普通默认值（mode 与嵌套默认）始终可读、未受影响。
#   6. 另一个实例 BranchBeta 由它自己的维护角色 branch_b_maintainer
#      走独立批准链，提交「相同值」-> 照常生效。
#   7. 额外越权探针：duty 对 BranchBeta 的相同值工单即使获批也被拒。
#
# 所有写入都经过 dry-configurable 真实读写路径：
#   读  Dry::Configurable::Config#[]            (lib/dry/configurable/config.rb:45)
#   写  Dry::Configurable::Config#[]=           (lib/dry/configurable/config.rb:67)
#   嵌套接收者由 Setting#to_value 惰性创建的嵌套 Config 承担
#                                               (lib/dry/configurable/setting.rb:71)
#
# 退出码：全部断言通过为 0，否则为 1；脚本本身异常为 2。
# 证据 JSON：permission-drill/last-run-evidence.json（可用 --evidence-json=PATH 覆盖）。

require "json"
require "set"
require "thread"

begin
  $stdout.set_encoding(Encoding::UTF_8)
  $stderr.set_encoding(Encoding::UTF_8)
rescue StandardError
  nil
end

REPO_ROOT = File.expand_path("..", __dir__)
LIB_PATH = File.join(REPO_ROOT, "lib")
$LOAD_PATH.unshift(LIB_PATH) unless $LOAD_PATH.include?(LIB_PATH)

require "dry/configurable"
require "dry/configurable/version"

module PermissionDrill
  DEFAULT_NESTED = "inherited-rule-default"
  DEFAULT_MODE = "standard"
  SAME_VALUE = "canary-20261205"
  WAIT_SECONDS = Float(ENV.fetch("DRILL_WAIT_SECONDS", "0.35"))

  DUTY_ROLE = "role:duty_oncall"
  B_OWNER_ROLE = "role:branch_b_maintainer"
  APPROVER_A = "person:approver-lin"
  APPROVER_B = "person:approver-zhou"
  REVOKER = "person:oncall-lead"

  # 配置父类：两个应用扩展分支共享的 dry-configurable 声明（唯一的声明来源）。
  class RuleParent
    extend Dry::Configurable

    setting :mode, default: DEFAULT_MODE
    setting :feature do
      setting :nested_opt, default: DEFAULT_NESTED
    end
  end

  # 分支 A：duty 角色最初唯一被授权可写的实例；等待批准期间写资格被撤销。
  class BranchAlpha < RuleParent
  end

  # 分支 B：另一个应用扩展；相同值由 B 自己的维护角色走独立授权链生效。
  class BranchBeta < RuleParent
  end

  # include 风格：父类与两个子类各 new 一个实例，验证实例级 @__config__ 路径。
  class InstanceParent
    include Dry::Configurable

    setting :mode, default: DEFAULT_MODE
    setting :feature do
      setting :nested_opt, default: DEFAULT_NESTED
    end
  end

  class InstanceAlpha < InstanceParent
  end

  class InstanceBeta < InstanceParent
  end

  # 单调时钟：用于给时间线排序（对象 id 每次进程都变，时序关系才是稳定证据）。
  class Clock
    def initialize
      @start = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      @start_ns = Process.clock_gettime(Process::CLOCK_MONOTONIC, :nanosecond)
    end

    # 完整精度秒（仅用于展示与佐证；排序断言以 OrderLog 序号为准）。
    def elapsed
      Process.clock_gettime(Process::CLOCK_MONOTONIC) - @start
    end

    def elapsed_ns
      Process.clock_gettime(Process::CLOCK_MONOTONIC, :nanosecond) - @start_ns
    end

    def wall
      time = Time.now
      format("%s.%03d", time.strftime("%H:%M:%S"), time.usec / 1000)
    end
  end

  # 所有控制台输出经同一把锁，保证多线程时间线不交错。
  class Reporter
    def initialize(clock)
      @clock = clock
      @mutex = Mutex.new
    end

    def emit(tag, message)
      @mutex.synchronize do
        puts format("[%6.3fs] [%-10s] %s", @clock.elapsed, tag, message)
      end
    end

    def banner(title)
      emit("BANNER", "=" * 78)
      emit("BANNER", title)
      emit("BANNER", "=" * 78)
    end
  end

  # 跨线程事件的逻辑顺序证人：序号在同步屏障之后递增，不受时钟精度/调度影响。
  class OrderLog
    def initialize
      @mutex = Mutex.new
      @entries = []
      @seq = 0
    end

    def mark(event, detail = nil)
      @mutex.synchronize do
        @seq += 1
        entry = { seq: @seq, event: event,
                  t_ns: Process.clock_gettime(Process::CLOCK_MONOTONIC, :nanosecond),
                  detail: detail }
        @entries << entry
        entry
      end
    end

    def entries
      @mutex.synchronize { @entries.dup }
    end

    def seq_of(event)
      @mutex.synchronize do
        @entries.find { |entry| entry[:event] == event }&.fetch(:seq, nil)
      end
    end
  end

  # 鉴权失败：携带「提交时刻」的策略版本，证明判定依据是当前授权而非历史许可。
  class AccessDenied < StandardError
    attr_reader :role, :resource_key, :action, :reason, :policy_version

    def initialize(role:, resource_key:, action:, reason:, policy_version:)
      @role = role
      @resource_key = resource_key
      @action = action
      @reason = reason
      @policy_version = policy_version
      super("DENY role=#{role} action=#{action} resource=#{resource_key} " \
            "reason=#{reason} policy_v#{policy_version}")
    end
  end

  # 可授权资源身份：精确到「某个顶层 Config 容器里的某条叶子路径」。
  # 刻意不绑定共享的 Setting 声明对象——继承链上 Setting 是共享的，
  # 而写入落点是各实例各自的 Config 容器（见 class_methods.rb inherited）。
  class ResourceRef
    attr_reader :key, :path, :top_config, :display

    def initialize(key:, path:, top_config:, display:)
      @key = key
      @path = path
      @top_config = top_config
      @display = display
    end

    # 沿真实读取路径 Config#[] 走到叶子的直接容器（嵌套 Config）。
    # 对 [:feature, :nested_opt] 返回 [BranchX.config.feature, :nested_opt]。
    def receiver_and_leaf
      receiver = @top_config
      @path[0...-1].each { |segment| receiver = receiver[segment] }
      [receiver, @path.last]
    end

    def read_leaf
      receiver, leaf = receiver_and_leaf
      receiver[leaf]
    end

    # 真实写入入口：最终调用 Dry::Configurable::Config#[]=。
    def write_leaf!(value)
      receiver, leaf = receiver_and_leaf
      receiver[leaf] = value
    end
  end

  # 应用侧权限策略（dry-configurable 本身不提供 RBAC，这是接入层）。
  # 授权三元组 = (角色, 资源身份, 动作)；每次判定都读当前集合。
  class Policy
    def initialize(clock)
      @clock = clock
      @mutex = Mutex.new
      @grants = Hash.new { |hash, key| hash[key] = Set.new }
      @version = 0
      @history = []
    end

    def grant(role, resource, action, by:)
      synchronize do
        key = grant_key(role, resource.key)
        @grants[key].add(action)
        @version += 1
        entry = { t: @clock.elapsed, seq: @version, op: :grant, role: role,
                  resource: resource.key, action: action, by: by }
        @history << entry
        entry
      end
    end

    def revoke(role, resource, action, by:)
      synchronize do
        key = grant_key(role, resource.key)
        existed = @grants[key].delete?(action) ? true : false
        @version += 1
        entry = { t: @clock.elapsed, seq: @version, op: :revoke, role: role,
                  resource: resource.key, action: action, by: by, existed: existed }
        @history << entry
        entry
      end
    end

    def allowed?(role, resource, action)
      synchronize do
        @grants[grant_key(role, resource.key)].include?(action)
      end
    end

    def check!(role, resource, action)
      synchronize do
        unless @grants[grant_key(role, resource.key)].include?(action)
          raise AccessDenied.new(
            role: role, resource_key: resource.key, action: action,
            reason: :"#{action}_grant_missing", policy_version: @version
          )
        end
      end
      true
    end

    def version
      synchronize { @version }
    end

    def history
      synchronize { @history.dup }
    end

    def matrix
      synchronize do
        @grants.map { |key, actions| [key, actions.to_a.sort] }.sort_by(&:first)
      end
    end

    private

    def synchronize
      @mutex.synchronize { yield }
    end

    def grant_key(role, resource_key)
      "#{role}|#{resource_key}"
    end
  end

  Ticket = Struct.new(:id, :role, :resource, :value, :state, :approved_by,
                      :created_t, :decided_t, :consumed, :denial_reason,
                      keyword_init: true)

  # 批准工单：批准是独立于 RBAC 授权链的工作流决策，工单绑定精确资源与值。
  class ApprovalBroker
    def initialize(clock)
      @clock = clock
      @mutex = Mutex.new
      @queues = {}
      @seq = 0
    end

    def request(role:, resource:, value:)
      @mutex.synchronize do
        @seq += 1
        ticket = Ticket.new(
          id: format("CHG-%03d", @seq), role: role, resource: resource, value: value,
          state: :pending, approved_by: nil, created_t: @clock.elapsed,
          decided_t: nil, consumed: false, denial_reason: nil
        )
        @queues[ticket.id] = Queue.new
        ticket
      end
    end

    def approve!(ticket, by:)
      queue = @mutex.synchronize do
        raise "ticket #{ticket.id} is #{ticket.state}, cannot approve" unless ticket.state == :pending

        ticket.state = :approved
        ticket.approved_by = by
        ticket.decided_t = @clock.elapsed
        @queues[ticket.id]
      end
      queue.push(:approved)
      ticket
    end

    def await_decision(ticket)
      @queues[ticket.id].pop
      ticket.state
    end
  end

  # 应用服务：所有读/写都经过这里；提交是唯一写入口，提交瞬间重新鉴权。
  class ConfigChangeService
    def initialize(policy:, broker:, clock:)
      @policy = policy
      @broker = broker
      @clock = clock
      @audit = []
    end

    attr_reader :audit

    # 真实读取：先做读授权，再走 dry Config#[]，并记录值的真实来源。
    def read(role, resource)
      @policy.check!(role, resource, :read)

      receiver, leaf = resource.receiver_and_leaf
      cached_before = receiver._values.key?(leaf)
      configured_before = receiver.instance_variable_get(:@_configured).include?(leaf)
      value = receiver[leaf]

      source =
        if configured_before
          "explicit_write_cached_in_config"
        elsif cached_before
          "cached_in_config_values"
        else
          "default_resolved_by_setting_to_value"
        end

      evidence = {
        t: @clock.elapsed, op: :read, role: role, resource: resource.key,
        leaf: leaf, value: value, value_object_id: value.object_id,
        top_config_object_id: resource.top_config.object_id,
        receiver_object_id: receiver.object_id,
        receiver_class: receiver.class.name,
        source: source, cached_before_read: cached_before,
        receiver_configured_before_read: configured_before
      }
      @audit << evidence
      evidence
    rescue AccessDenied => e
      @audit << { t: @clock.elapsed, op: :read, role: role, resource: resource.key,
                  ok: false, reason: e.reason }
      raise
    end

    # 发起变更：能读该资源才能提工单；此时不做写授权（写授权在提交时判定）。
    def propose(role, resource, value)
      @policy.check!(role, resource, :read)
      ticket = @broker.request(role: role, resource: resource, value: value)
      @audit << { t: @clock.elapsed, op: :propose, role: role,
                  resource: resource.key, ticket: ticket.id, value: value }
      ticket
    end

    # 提交：依次校验工单状态 -> 提交时刻写资格 -> 解析真实目标 -> 执行 dry 写入。
    # 鉴权失败发生在调用 dry 的 []= 之前，因此目标 Config 不会被触碰。
    def submit(ticket, role:)
      submitted_t = @clock.elapsed

      unless ticket.state == :approved
        return denied(ticket, role, submitted_t, :ticket_not_approved,
                      "ticket state=#{ticket.state}", false, nil)
      end
      if ticket.consumed
        return denied(ticket, role, submitted_t, :ticket_already_consumed,
                      "ticket already consumed", false, nil)
      end

      begin
        @policy.check!(role, ticket.resource, :write)
      rescue AccessDenied => e
        ticket.denial_reason = e.reason
        entry = { t: @clock.elapsed, op: :commit, ticket: ticket.id, role: role,
                  resource: ticket.resource.key, ok: false, reason: e.reason,
                  policy_version: e.policy_version, dry_write_invoked: false }
        @audit << entry
        return { ok: false, reason: e.reason, message: e.message,
                 policy_version: e.policy_version, dry_write_invoked: false,
                 submitted_t: submitted_t, audit: entry }
      end

      receiver, leaf = ticket.resource.receiver_and_leaf
      before_value = receiver._values[leaf]
      before_id = before_value&.object_id
      receiver_id = receiver.object_id

      # 真实应用尝试变更的落点：嵌套 Config 接收者上的 Config#[]=。
      receiver[leaf] = ticket.value
      ticket.consumed = true

      after_value = receiver[leaf]
      entry = { t: @clock.elapsed, op: :commit, ticket: ticket.id, role: role,
                resource: ticket.resource.key, ok: true, reason: nil,
                target_receiver_object_id: receiver_id, leaf: leaf,
                before_value_object_id: before_id,
                after_value_object_id: after_value.object_id,
                written_value: after_value, dry_write_invoked: true }
      @audit << entry

      { ok: true, reason: nil, target_receiver_object_id: receiver_id,
        before_value_object_id: before_id,
        after_value_object_id: after_value.object_id,
        value: after_value, submitted_t: submitted_t, audit: entry }
    rescue Dry::Configurable::FrozenConfigError => e
      entry = { t: @clock.elapsed, op: :commit, ticket: ticket.id, role: role,
                resource: ticket.resource.key, ok: false, reason: :frozen_config,
                message: e.message, dry_write_invoked: true }
      @audit << entry
      { ok: false, reason: :frozen_config, message: e.message,
        dry_write_invoked: true, submitted_t: submitted_t, audit: entry }
    end

    private

    def denied(ticket, role, submitted_t, reason, message, dry_write_invoked, policy_version)
      entry = { t: submitted_t, op: :commit, ticket: ticket.id, role: role,
                resource: ticket.resource.key, ok: false, reason: reason,
                message: message, policy_version: policy_version,
                dry_write_invoked: dry_write_invoked }
      @audit << entry
      { ok: false, reason: reason, message: message, policy_version: policy_version,
        dry_write_invoked: dry_write_invoked, submitted_t: submitted_t, audit: entry }
    end
  end

  # 极简断言收集器：脚本既是演练也是可重跑的自检。
  class Checks
    def initialize(reporter)
      @reporter = reporter
      @passed = 0
      @failures = []
    end

    def expect(name, condition, detail = nil)
      if condition
        @passed += 1
        @reporter.emit("PASS", name)
      else
        @failures << { name: name, detail: detail }
        @reporter.emit("FAIL", "#{name} | detail=#{detail.inspect}")
      end
    end

    def summary
      { passed: @passed, failed: @failures.size, failures: @failures }
    end

    def success?
      @failures.empty?
    end
  end

  def self.leaf_setting(klass)
    klass.settings[:feature].children[:nested_opt]
  end

  def self.feature_setting(klass)
    klass.settings[:feature]
  end

  def self.run(argv)
    evidence_path = File.join(__dir__, "last-run-evidence.json")
    argv.each do |arg|
      evidence_path = arg.split("=", 2).last if arg.start_with?("--evidence-json=")
    end

    clock = Clock.new
    reporter = Reporter.new(clock)
    order = OrderLog.new
    checks = Checks.new(reporter)
    policy = Policy.new(clock)
    broker = ApprovalBroker.new(clock)
    service = ConfigChangeService.new(policy: policy, broker: broker, clock: clock)

    report = {
      question_id: "FB-20261205-WORK-58443",
      generated_at_wall: clock.wall,
      ruby: RUBY_VERSION,
      dry_configurable_version: Dry::Configurable::VERSION,
      wait_seconds: WAIT_SECONDS,
      resources: {},
      identity_census: {},
      reads_before: [],
      timeline: [],
      order_log: [],
      commits: [],
      reads_after: [],
      matrix: [],
      instance_style: {},
      assertions: {}
    }

    reporter.banner("权限接入演练：dry-configurable 继承链 × 实例写授权链（可重跑）")
    reporter.emit("ENV", "ruby=#{RUBY_VERSION} dry-configurable=#{Dry::Configurable::VERSION} " \
                          "wait=#{WAIT_SECONDS}s evidence=#{evidence_path}")

    # ------------------------------------------------------------------
    # 资源身份：类级（extend Dry::Configurable）三个 Config 容器
    # ------------------------------------------------------------------
    ref_parent_mode = ResourceRef.new(
      key: "RuleParent#mode", path: [:mode], top_config: RuleParent.config,
      display: "父类普通标量默认值 mode"
    )
    ref_parent_feature = ResourceRef.new(
      key: "RuleParent#feature.nested_opt", path: [:feature, :nested_opt],
      top_config: RuleParent.config, display: "父类嵌套默认 feature.nested_opt"
    )
    ref_a = ResourceRef.new(
      key: "BranchAlpha#feature.nested_opt", path: [:feature, :nested_opt],
      top_config: BranchAlpha.config, display: "分支A（撤权对象）嵌套选项"
    )
    ref_b = ResourceRef.new(
      key: "BranchBeta#feature.nested_opt", path: [:feature, :nested_opt],
      top_config: BranchBeta.config, display: "分支B（同值独立批准链）嵌套选项"
    )
    refs = [ref_parent_mode, ref_parent_feature, ref_a, ref_b]
    report[:resources] = refs.to_h { |r| [r.key, { path: r.path, display: r.display,
                                                  top_config_object_id: r.top_config.object_id }] }

    # ------------------------------------------------------------------
    # 阶段 0：身份普查——共享声明 vs 独立容器（用真实 object_id 举证）
    # ------------------------------------------------------------------
    reporter.banner("阶段0 身份普查：共享的是 Setting 声明，独立的是 Config 容器")

    shared_feature_ids = [RuleParent, BranchAlpha, BranchBeta].map { |k| feature_setting(k).object_id }
    shared_leaf_ids = [RuleParent, BranchAlpha, BranchBeta].map { |k| leaf_setting(k).object_id }
    children_settings_id = leaf_setting(RuleParent).children.object_id
    top_config_ids = [RuleParent.config, BranchAlpha.config, BranchBeta.config].map(&:object_id)

    report[:identity_census] = {
      feature_setting_object_ids: shared_feature_ids,
      leaf_setting_object_ids: shared_leaf_ids,
      shared_children_settings_object_id: children_settings_id,
      top_config_object_ids: top_config_ids,
      default_value_object_id: leaf_setting(RuleParent).default.object_id,
      default_value: leaf_setting(RuleParent).default
    }

    reporter.emit("CENSUS", "feature Setting object_id: 父=#{shared_feature_ids[0]} " \
                            "A=#{shared_feature_ids[1]} B=#{shared_feature_ids[2]}（三者同一声明对象）")
    reporter.emit("CENSUS", "nested_opt 叶子 Setting object_id: 父=#{shared_leaf_ids[0]} " \
                            "A=#{shared_leaf_ids[1]} B=#{shared_leaf_ids[2]}（继承的是同一份规则声明）")
    reporter.emit("CENSUS", "叶子 children Settings object_id=#{children_settings_id}；" \
                            "默认字符串 object_id=#{leaf_setting(RuleParent).default.object_id}")
    reporter.emit("CENSUS", "顶层 Config object_id: 父=#{top_config_ids[0]} " \
                            "A=#{top_config_ids[1]} B=#{top_config_ids[2]}（inherited 时 dup_for_settings，容器各自独立）")

    checks.expect("三个类共享同一个 feature Setting 声明", shared_feature_ids.uniq.size == 1)
    checks.expect("三个类共享同一个 nested_opt 叶子 Setting", shared_leaf_ids.uniq.size == 1)
    checks.expect("父/ A / B 的顶层 Config 是三个不同容器", top_config_ids.uniq.size == 3)

    # ------------------------------------------------------------------
    # 阶段 1：接入授权矩阵（最小权限；写资格精确到资源身份 + 动作）
    # ------------------------------------------------------------------
    reporter.banner("阶段1 授权接入：duty 可读两份分支配置，写权限仅授予 BranchAlpha 一个叶子")

    policy.grant(DUTY_ROLE, ref_parent_mode, :read, by: "onboarding")
    policy.grant(DUTY_ROLE, ref_parent_feature, :read, by: "onboarding")
    policy.grant(DUTY_ROLE, ref_a, :read, by: "onboarding")
    policy.grant(DUTY_ROLE, ref_b, :read, by: "onboarding")
    policy.grant(DUTY_ROLE, ref_a, :write, by: "onboarding") # 唯一的 duty 写授权
    policy.grant(B_OWNER_ROLE, ref_b, :read, by: "branch-b-onboarding")
    policy.grant(B_OWNER_ROLE, ref_b, :write, by: "branch-b-onboarding")

    report[:matrix_after_onboarding] = policy.matrix

    policy.matrix.each do |key, actions|
      reporter.emit("POLICY", "GRANT #{key} => #{actions.join(',')}")
    end
    checks.expect("初始策略中 duty 对 BranchAlpha 持有 write", policy.allowed?(DUTY_ROLE, ref_a, :write))
    checks.expect("初始策略中 duty 对 BranchBeta 没有 write", !policy.allowed?(DUTY_ROLE, ref_b, :write))
    checks.expect("初始策略中 duty 对父类没有 write", !policy.allowed?(DUTY_ROLE, ref_parent_feature, :write))
    checks.expect("BranchBeta 维护角色对 B 持有 write", policy.allowed?(B_OWNER_ROLE, ref_b, :write))

    # ------------------------------------------------------------------
    # 阶段 2：一次读取——duty 读父类默认值与两份分支配置
    # ------------------------------------------------------------------
    reporter.banner("阶段2 读取演练：角色 #{DUTY_ROLE} 的真实读取来源")

    read_parent_mode = service.read(DUTY_ROLE, ref_parent_mode)
    read_parent_feature = service.read(DUTY_ROLE, ref_parent_feature)
    read_a_before = service.read(DUTY_ROLE, ref_a)
    read_b_before = service.read(DUTY_ROLE, ref_b)
    report[:reads_before] = [read_parent_mode, read_parent_feature, read_a_before, read_b_before]

    [read_parent_mode, read_parent_feature, read_a_before, read_b_before].each do |ev|
      reporter.emit("READ", "#{ev[:resource]} => value=#{ev[:value].inspect} " \
                            "value_oid=#{ev[:value_object_id]} source=#{ev[:source]} " \
                            "top_config_oid=#{ev[:top_config_object_id]} receiver_oid=#{ev[:receiver_object_id]}")
    end

    identical_display = BranchAlpha.config.to_h == BranchBeta.config.to_h
    reporter.emit("READ", "BranchAlpha.config.to_h=#{BranchAlpha.config.to_h.inspect}")
    reporter.emit("READ", "BranchBeta.config.to_h=#{BranchBeta.config.to_h.inspect}")
    reporter.emit("READ", "两个分支展示内容完全相同? #{identical_display}（共享默认声明的预期现象）")

    checks.expect("父类 mode 读为普通默认值 #{DEFAULT_MODE.inspect}",
                  read_parent_mode[:value] == DEFAULT_MODE)
    checks.expect("父类嵌套默认可读", read_parent_feature[:value] == DEFAULT_NESTED)
    checks.expect("BranchAlpha 读取到继承默认值", read_a_before[:value] == DEFAULT_NESTED)
    checks.expect("BranchBeta 读取到继承默认值", read_b_before[:value] == DEFAULT_NESTED)
    checks.expect("A/B/父类首次读取的默认值是同一个默认对象（共享声明）",
                  read_parent_feature[:value_object_id] == read_a_before[:value_object_id] &&
                  read_a_before[:value_object_id] == read_b_before[:value_object_id] &&
                  read_a_before[:value_object_id] == leaf_setting(RuleParent).default.object_id)
    checks.expect("首次读取来源是 Setting#to_value 默认解析（非缓存/非写入）",
                  read_a_before[:source] == "default_resolved_by_setting_to_value" &&
                  read_b_before[:source] == "default_resolved_by_setting_to_value")
    checks.expect("A 与 B 的嵌套 Config 接收者是不同对象",
                  read_a_before[:receiver_object_id] != read_b_before[:receiver_object_id])
    checks.expect("两个分支 to_h 展示完全一致", identical_display &&
                  BranchAlpha.config.to_h == { mode: DEFAULT_MODE, feature: { nested_opt: DEFAULT_NESTED } })

    # ------------------------------------------------------------------
    # 阶段 3：A 的「读取 -> 等待批准 -> 等待中撤权 -> 提交被拒」
    # ------------------------------------------------------------------
    reporter.banner("阶段3 BranchAlpha 变更：等待批准期间撤销该实例写资格，提交时复核")

    ticket_a = service.propose(DUTY_ROLE, ref_a, SAME_VALUE)
    order.mark(:a_ticket_created, ticket_a.id)
    reporter.emit("APPROVAL", "工单 #{ticket_a.id} 已创建 pending：resource=#{ref_a.key} " \
                              "value=#{SAME_VALUE.inspect}；此时历史授权仍在（policy_v#{policy.version}）")

    revoke_barrier = Queue.new

    revoker = Thread.new do
      sleep WAIT_SECONDS # 真实的批准等待窗口
      revoke_record = policy.revoke(DUTY_ROLE, ref_a, :write, by: REVOKER)
      order.mark(:a_revoke_write, revoke_record[:seq])
      reporter.emit("POLICY", "等待窗口内执行撤权：revoke #{DUTY_ROLE} write #{ref_a.key} " \
                              "existed=#{revoke_record[:existed]} seq=#{revoke_record[:seq]} t=#{revoke_record[:t]}s")
      revoke_barrier << :revoked
    end

    approver_a = Thread.new do
      revoke_barrier.pop # 严格保证撤权发生在「批准完成之前」的等待区间内
      broker.approve!(ticket_a, by: APPROVER_A)
      order.mark(:a_approve_ticket, ticket_a.id)
      reporter.emit("APPROVAL", "审批人 #{APPROVER_A} 批准 #{ticket_a.id}（工单绑定资源=#{ticket_a.resource.key}，" \
                                "值=#{ticket_a.value.inspect}）；批准链与授权链相互独立")
    end

    decision = broker.await_decision(ticket_a)
    reporter.emit("DRILL", "等待结束：#{ticket_a.id} decision=#{decision} decided_t=#{ticket_a.decided_t}s；" \
                           "现在以 #{DUTY_ROLE} 身份尝试提交（提交瞬间重新鉴权）")

    outcome_a = service.submit(ticket_a, role: DUTY_ROLE)
    order.mark(:a_submit, outcome_a[:ok] ? :allowed : outcome_a[:reason])
    report[:commits] << { stage: "A-revoked", outcome: outcome_a }

    if outcome_a[:ok]
      reporter.emit("COMMIT", "A 提交结果：ALLOWED（意外！撤权未生效）target_oid=#{outcome_a[:target_receiver_object_id]}")
    else
      reporter.emit("COMMIT", "A 提交结果：DENIED reason=#{outcome_a[:reason]} " \
                              "policy_version=#{outcome_a[:policy_version]} dry_write_invoked=#{outcome_a[:dry_write_invoked]}")
      reporter.emit("COMMIT", "拒绝依据是提交时刻策略 v#{outcome_a[:policy_version]} 的当前授权集合，" \
                              "不是申请时的 grant，也不是工单上的批准")
    end

    revoker.join
    approver_a.join

    # 拒绝后的存储级取证：直接检查目标嵌套 Config 的状态。
    a_receiver, a_leaf = ref_a.receiver_and_leaf
    a_post_read = service.read(DUTY_ROLE, ref_a) # 读授权未被撤，仍可读
    report[:reads_after] << { stage: "A-after-denied", evidence: a_post_read }
    a_configured = a_receiver.instance_variable_get(:@_configured).include?(a_leaf)
    a_stored_oid = a_receiver._values[a_leaf]&.object_id
    revoke_entry = policy.history.find { |h| h[:op] == :revoke && h[:resource] == ref_a.key && h[:action] == :write }

    reporter.emit("EVIDENCE", "A 目标接收者 nested_config_oid=#{a_receiver.object_id} " \
                              "leaf=#{a_leaf}")
    reporter.emit("EVIDENCE", "A 撤权后读值=#{a_post_read[:value].inspect} " \
                             "value_oid=#{a_post_read[:value_object_id]} source=#{a_post_read[:source]}")
    reporter.emit("EVIDENCE", "A 目标 @_configured 含叶子? #{a_configured}（false 说明 Config#[]= 写路径从未进入）；" \
                             "@_values[leaf] oid=#{a_stored_oid}（仍等于首次解析的默认对象 #{read_a_before[:value_object_id]}）")

    report[:timeline] = policy.history
    report[:order_log] = order.entries

    seq_created = order.seq_of(:a_ticket_created)
    seq_revoke = order.seq_of(:a_revoke_write)
    seq_approve = order.seq_of(:a_approve_ticket)
    seq_submit = order.seq_of(:a_submit)
    reporter.emit("TIMELINE", "逻辑顺序序号：创建=#{seq_created} 撤权=#{seq_revoke} 批准=#{seq_approve} 提交=#{seq_submit} " \
                              "（Queue 屏障保证：撤权在批准等待窗口内完成）")

    checks.expect("时间线顺序：工单创建 -> 等待中撤权 -> 批准 -> 提交（同步屏障证人）",
                  seq_created && seq_revoke && seq_approve && seq_submit &&
                  seq_created < seq_revoke && seq_revoke < seq_approve && seq_approve < seq_submit)
    checks.expect("时间戳佐证：撤权时刻不晚于批准决策时刻", revoke_entry[:t] <= ticket_a.decided_t)
    checks.expect("撤权动作确实删除了既有 write 授权", revoke_entry[:existed] == true)
    checks.expect("A 的提交被应用门禁拒绝", outcome_a[:ok] == false && outcome_a[:reason] == :write_grant_missing)
    checks.expect("拒绝时依据的策略版本就是撤权后的版本", outcome_a[:policy_version] == revoke_entry[:seq])
    checks.expect("被拒提交没有调用 dry 的写路径", outcome_a[:dry_write_invoked] == false)
    checks.expect("拒绝后 A 读值仍是继承默认值", a_post_read[:value] == DEFAULT_NESTED)
    checks.expect("拒绝后 A 叶子未被标记 configured（写路径未执行）", a_configured == false)
    checks.expect("拒绝后 A 存储值对象仍是首次解析的默认对象（无替换）",
                  a_stored_oid == read_a_before[:value_object_id])
    checks.expect("撤权只影响 write：duty 对 A 的 read 仍有效", a_post_read[:value] == DEFAULT_NESTED)

    # ------------------------------------------------------------------
    # 阶段 4：父类普通默认值仍可读取（撤权范围严格限定 A-write）
    # ------------------------------------------------------------------
    reporter.banner("阶段4 父类默认值复查：普通类默认规则仍可读取")

    parent_mode_after = service.read(DUTY_ROLE, ref_parent_mode)
    parent_feature_after = service.read(DUTY_ROLE, ref_parent_feature)
    report[:reads_after] << { stage: "parent-after-A", mode: parent_mode_after, feature: parent_feature_after }
    reporter.emit("READ", "RuleParent#mode = #{parent_mode_after[:value].inspect} " \
                          "(source=#{parent_mode_after[:source]})")
    reporter.emit("READ", "RuleParent#feature.nested_opt = #{parent_feature_after[:value].inspect} " \
                          "(source=#{parent_feature_after[:source]})")
    checks.expect("父类 mode 默认值在撤权演练后仍可读且不变", parent_mode_after[:value] == DEFAULT_MODE)
    checks.expect("父类嵌套默认值在撤权演练后仍可读且不变", parent_feature_after[:value] == DEFAULT_NESTED)

    # ------------------------------------------------------------------
    # 阶段 5：另一实例 B——相同值的独立批准链照常生效（含越权对照探针）
    # ------------------------------------------------------------------
    reporter.banner("阶段5 BranchBeta：相同值 #{SAME_VALUE.inspect} 在另一条授权/批准链上生效")

    reporter.emit("POLICY", "提交前当前授权矩阵（注意资源键互不相同，撤权不跨实例传播）：")
    policy.matrix.each do |key, actions|
      reporter.emit("MATRIX", "#{key} => #{actions.join(',')}")
    end
    report[:matrix] = policy.matrix

    # 5a 越权对照：duty 对 B 提相同值工单、获批，但 duty 对 B 从无 write -> 必须被拒。
    ticket_bx = service.propose(DUTY_ROLE, ref_b, SAME_VALUE)
    broker.approve!(ticket_bx, by: APPROVER_A)
    outcome_bx = service.submit(ticket_bx, role: DUTY_ROLE)
    report[:commits] << { stage: "B-cross-role-probe-duty", outcome: outcome_bx }
    reporter.emit("COMMIT", "越权探针 duty->B（同值、工单已批准）: " \
                            "#{outcome_bx[:ok] ? 'ALLOWED(意外)' : "DENIED reason=#{outcome_bx[:reason]}"}")
    b_after_probe = service.read(DUTY_ROLE, ref_b)
    checks.expect("duty 对 B 的相同值变更即使有批准工单也被拒（资源/角色不匹配）",
                  outcome_bx[:ok] == false && outcome_bx[:reason] == :write_grant_missing)
    checks.expect("越权探针未改变 B 的值", b_after_probe[:value] == DEFAULT_NESTED)

    # 5b 正对照：B 自己的维护角色 + B 资源的 write 授权 + 独立批准 -> 写入成功。
    ticket_b = service.propose(B_OWNER_ROLE, ref_b, SAME_VALUE)
    broker.approve!(ticket_b, by: APPROVER_B)
    outcome_b = service.submit(ticket_b, role: B_OWNER_ROLE)
    report[:commits] << { stage: "B-legit-owner", outcome: outcome_b }
    reporter.emit("COMMIT", "B 维护角色 #{B_OWNER_ROLE}->B（同值、独立批准 #{APPROVER_B}）: " \
                            "#{outcome_b[:ok] ? "ALLOWED target_receiver_oid=#{outcome_b[:target_receiver_object_id]} " \
                                              "new_value_oid=#{outcome_b[:after_value_object_id]}" :
                                              "DENIED #{outcome_b[:reason]}"}")

    b_final = service.read(B_OWNER_ROLE, ref_b)
    report[:reads_after] << { stage: "B-after-commit", evidence: b_final }
    b_receiver, b_leaf = ref_b.receiver_and_leaf
    b_configured = b_receiver.instance_variable_get(:@_configured).include?(b_leaf)

    reporter.emit("READ", "BranchBeta 写入后读值=#{b_final[:value].inspect} " \
                          "value_oid=#{b_final[:value_object_id]} source=#{b_final[:source]} configured=#{b_configured}")

    checks.expect("B 的独立授权+批准链提交成功", outcome_b[:ok] == true)
    checks.expect("B 写入后读值为相同值 #{SAME_VALUE.inspect}", b_final[:value] == SAME_VALUE)
    checks.expect("B 存储的就是本次写入的值对象", b_final[:value_object_id] == SAME_VALUE.object_id)
    checks.expect("B 叶子被 Config#[]= 标记 configured", b_configured == true)

    # ------------------------------------------------------------------
    # 阶段 6：写入后每个实例的读值总表（本任务要求的核心证据）
    # ------------------------------------------------------------------
    reporter.banner("阶段6 写入后每个实例的读值总表")

    a_final = service.read(DUTY_ROLE, ref_a)
    parent_mode_final = service.read(DUTY_ROLE, ref_parent_mode)
    parent_feature_final = service.read(DUTY_ROLE, ref_parent_feature)

    final_rows = [
      { instance: "RuleParent（父类/普通类） mode", value: parent_mode_final[:value],
        source: parent_mode_final[:source], receiver_oid: parent_mode_final[:receiver_object_id],
        write_result: "未发起写" },
      { instance: "RuleParent（父类） feature.nested_opt", value: parent_feature_final[:value],
        source: parent_feature_final[:source], receiver_oid: parent_feature_final[:receiver_object_id],
        write_result: "未发起写" },
      { instance: "BranchAlpha（分支A，撤权对象） feature.nested_opt", value: a_final[:value],
        source: a_final[:source], receiver_oid: a_final[:receiver_object_id],
        write_result: "提交被拒 DENIED(write_grant_missing)" },
      { instance: "BranchBeta（分支B，独立批准链） feature.nested_opt", value: b_final[:value],
        source: b_final[:source], receiver_oid: b_final[:receiver_object_id],
        write_result: "提交成功 ALLOWED" }
    ]
    report[:reads_after_final] = final_rows

    final_rows.each do |row|
      reporter.emit("TABLE", format("%-46s | value=%-26s | %-42s | receiver_oid=%d | %s",
                                    row[:instance], row[:value].inspect, row[:source],
                                    row[:receiver_oid], row[:write_result]))
    end

    checks.expect("最终：父类 mode 仍为 #{DEFAULT_MODE.inspect}", parent_mode_final[:value] == DEFAULT_MODE)
    checks.expect("最终：父类嵌套仍为默认 #{DEFAULT_NESTED.inspect}", parent_feature_final[:value] == DEFAULT_NESTED)
    checks.expect("最终：BranchAlpha 仍为默认 #{DEFAULT_NESTED.inspect}（被拒写入无效果）",
                  a_final[:value] == DEFAULT_NESTED)
    checks.expect("最终：BranchBeta 为本次相同值 #{SAME_VALUE.inspect}", b_final[:value] == SAME_VALUE)
    checks.expect("B 的成功写入没有波及 A（A 接收者对象与值对象均未变）",
                  a_final[:receiver_object_id] == read_a_before[:receiver_object_id] &&
                  a_final[:value_object_id] == read_a_before[:value_object_id])
    checks.expect("B 的成功写入没有波及父类默认容器",
                  parent_feature_final[:value_object_id] == read_parent_feature[:value_object_id])

    # ------------------------------------------------------------------
    # 阶段 7：include 风格实例级路径对照（父类/两子类各 new 一个实例）
    # ------------------------------------------------------------------
    reporter.banner("阶段7 实例级路径对照（include Dry::Configurable，每个对象独立 @__config__）")

    inst_parent = InstanceParent.new
    inst_alpha = InstanceAlpha.new
    inst_beta = InstanceBeta.new

    ref_ip = ResourceRef.new(key: "InstanceParent@#{inst_parent.object_id}#feature.nested_opt",
                             path: [:feature, :nested_opt], top_config: inst_parent.config,
                             display: "include 父类实例")
    ref_ia = ResourceRef.new(key: "InstanceAlpha@#{inst_alpha.object_id}#feature.nested_opt",
                             path: [:feature, :nested_opt], top_config: inst_alpha.config,
                             display: "include 子类A实例")
    ref_ib = ResourceRef.new(key: "InstanceBeta@#{inst_beta.object_id}#feature.nested_opt",
                             path: [:feature, :nested_opt], top_config: inst_beta.config,
                             display: "include 子类B实例")

    [ref_ip, ref_ia, ref_ib].each { |r| policy.grant(DUTY_ROLE, r, :read, by: "instance-onboarding") }
    policy.grant(DUTY_ROLE, ref_ia, :write, by: "instance-onboarding")

    ip_read = service.read(DUTY_ROLE, ref_ip)
    ia_read = service.read(DUTY_ROLE, ref_ia)
    ib_read = service.read(DUTY_ROLE, ref_ib)
    reporter.emit("INSTANCE", "三个 new 实例的 config object_id: 父=#{inst_parent.config.object_id} " \
                               "A=#{inst_alpha.config.object_id} B=#{inst_beta.config.object_id}（各自独立）")
    reporter.emit("INSTANCE", "默认读值: 父=#{ip_read[:value].inspect} A=#{ia_read[:value].inspect} B=#{ib_read[:value].inspect}")

    ticket_ia = service.propose(DUTY_ROLE, ref_ia, SAME_VALUE)
    broker.approve!(ticket_ia, by: APPROVER_A)
    out_ia = service.submit(ticket_ia, role: DUTY_ROLE)

    ticket_ib = service.propose(DUTY_ROLE, ref_ib, SAME_VALUE)
    broker.approve!(ticket_ib, by: APPROVER_A)
    out_ib = service.submit(ticket_ib, role: DUTY_ROLE)

    inst_rows = {
      parent: inst_parent.config.feature.nested_opt,
      alpha: inst_alpha.config.feature.nested_opt,
      beta: inst_beta.config.feature.nested_opt
    }
    report[:instance_style] = {
      config_object_ids: { parent: inst_parent.config.object_id, alpha: inst_alpha.config.object_id,
                           beta: inst_beta.config.object_id },
      nested_receiver_object_ids: { parent: ref_ip.receiver_and_leaf.first.object_id,
                                    alpha: ref_ia.receiver_and_leaf.first.object_id,
                                    beta: ref_ib.receiver_and_leaf.first.object_id },
      after_values: inst_rows,
      alpha_commit: out_ia, beta_denied_probe: out_ib
    }
    reporter.emit("INSTANCE", "A 实例授权写入: #{out_ia[:ok] ? 'ALLOWED' : "DENIED #{out_ia[:reason]}"}；" \
                               "B 实例无写授权探针: #{out_ib[:ok] ? 'ALLOWED(意外)' : "DENIED #{out_ib[:reason]}"}")
    reporter.emit("INSTANCE", "写入后实例读值: 父实例=#{inst_rows[:parent].inspect} " \
                               "A实例=#{inst_rows[:alpha].inspect} B实例=#{inst_rows[:beta].inspect}")

    checks.expect("实例级三个 config 容器互不相同",
                  [inst_parent.config.object_id, inst_alpha.config.object_id,
                   inst_beta.config.object_id].uniq.size == 3)
    checks.expect("实例级 A 的授权写入成功且只影响 A 对象",
                  out_ia[:ok] && inst_rows[:alpha] == SAME_VALUE &&
                  inst_rows[:parent] == DEFAULT_NESTED && inst_rows[:beta] == DEFAULT_NESTED)
    checks.expect("实例级 B 无写授权的提交被拒且值不变",
                  out_ib[:ok] == false && out_ib[:reason] == :write_grant_missing &&
                  inst_rows[:beta] == DEFAULT_NESTED)

    # ------------------------------------------------------------------
    # 结论与证据落盘
    # ------------------------------------------------------------------
    reporter.banner("判定结论（写入被拒绝的充分观察组合）")
    reporter.emit("CONCLUSION", "1) 提交门禁返回 DENIED 且 reason=write_grant_missing，" \
                                "策略版本号对应撤权之后的当前集合；")
    reporter.emit("CONCLUSION", "2) 目标实例撤权后读值不变（仍是继承默认，值对象仍是默认解析对象）；")
    reporter.emit("CONCLUSION", "3) 目标嵌套 Config 的 @_configured 不含该叶子、审计 dry_write_invoked=false，" \
                                "证明 Config#[]= 写路径未被进入。三者同时成立即可确认本次写入被拒绝且无副作用。")
    reporter.emit("CONCLUSION", "防混淆：共享 Setting 声明/相同显示值/另一实例的同值成功/申请时的旧授权，" \
                                "都不是本次写入的授权依据；授权只按 (当前角色, 精确资源身份, 当前策略版本) 在提交瞬间判定。")

    report[:matrix_final] = policy.matrix
    report[:assertions] = checks.summary
    report[:audit] = service.audit

    FileUtils.mkdir_p(File.dirname(evidence_path)) unless File.directory?(File.dirname(evidence_path))
    File.write(evidence_path, JSON.pretty_generate(report))
    reporter.emit("EVIDENCE", "机器可读证据已写入 #{evidence_path}")

    reporter.banner("自检结果：#{checks.summary[:passed]} passed, #{checks.summary[:failed]} failed")
    checks.summary[:failures].each do |failure|
      reporter.emit("FAIL", "#{failure[:name]} => #{failure[:detail].inspect}")
    end

    checks.success? ? 0 : 1
  rescue StandardError => e
    warn "DRILL FATAL: #{e.class}: #{e.message}"
    warn e.backtrace.first(12).join("\n")
    2
  end
end

if __FILE__ == $PROGRAM_NAME
  require "fileutils"
  exit(PermissionDrill.run(ARGV))
end
