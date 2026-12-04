# frozen_string_literal: true

# Minimal reproduction for the incident where one local flag-configuration change
# reached two independent audit streams through different subscription paths.
#
# It drives the REAL OpenFeature Ruby SDK routing code with a local provider
# (OpenFeature::SDK::Provider::InMemoryProvider + Provider::EventEmitter).
# No network access and no real publishing configuration are used.
#
# Usage (from the repository root, or anywhere; paths resolve from this file):
#   ruby incident-repro/reproduce_subscription_routing.rb
#       run every side/case and write the full evidence bundle to incident-repro/evidence
#   ruby incident-repro/reproduce_subscription_routing.rb --side=global
#       replay the canonical event through the global (API-level) subscription side only
#   ruby incident-repro/reproduce_subscription_routing.rb --side=client
#       replay the canonical event through the client (domain-scoped) subscription side only
#   ruby incident-repro/reproduce_subscription_routing.rb --out=/path/to/dir
#
# The process exits non-zero if any routing invariant check fails.

require "json"
require "fileutils"

REPO_ROOT = File.expand_path("..", __dir__)
$LOAD_PATH.unshift(File.join(REPO_ROOT, "lib"))

require "open_feature/sdk"
require "open_feature/sdk/isolated"

SDK = OpenFeature::SDK
EVENT = SDK::ProviderEvent::PROVIDER_CONFIGURATION_CHANGED

# The same synthetic flag-config change is replayed on both sides.
CANONICAL_CHANGE_ID = "CFG-CHANGE-20261205-0001"
CANONICAL_FLAGS = ["audit.flag.demo"].freeze
CANONICAL_PAYLOAD = {
  "change_id" => CANONICAL_CHANGE_ID,
  "change_kind" => "flag_configuration",
  "flags_changed" => CANONICAL_FLAGS
}.freeze

DOMAIN_ALPHA = "audit-stream-alpha"
DOMAIN_BETA = "audit-stream-beta"

def git_commit
  output = `git -C "#{REPO_ROOT}" rev-parse --short HEAD 2>/dev/null`.strip
  output.empty? ? "unknown" : output
end

# Logical audit callback identity. One instance represents one real listener that
# may be subscribed through several subscription records (e.g. shared sink).
class AuditListener
  attr_reader :id, :ref, :received

  def initialize(id, ref)
    @id = id
    @ref = ref
    @received = []
  end

  def call(details)
    @received << details
  end
end

# The exact callable object stored in an SDK handler bucket for one subscription.
# Each registration gets its own instance, so remove_handler(...) deletes exactly
# that subscription by object identity.
class RecordedHandler
  attr_reader :sub_id, :listener_id, :listener_ref, :handler_ref, :scope, :domain, :case_id

  def initialize(sub_id:, listener:, scope:, domain:, case_id:, evidence:, on_call: nil)
    @sub_id = sub_id
    @listener = listener
    @listener_id = listener.id
    @listener_ref = listener.ref
    @scope = scope
    @domain = domain
    @case_id = case_id
    @evidence = evidence
    @on_call = on_call
    @handler_ref = object_id
  end

  def call(details)
    emission_id = details["emission_id"]
    emission = @evidence.emissions.find { |item| item["emission_id"] == emission_id }
    receipt = @evidence.deliver(self, details, emission)
    @evidence.log(
      "      delivery ##{receipt["delivery_order"]} [#{@scope}" \
      "#{@domain ? ":#{@domain}" : ""}] #{@sub_id} listener=#{@listener_id} " \
      "emission=#{emission_id}"
    )
    @listener.call(details)
    @on_call&.call(details, receipt)
  end
end

# Collects subscription-time mapping, actual receipts, emissions, mutations and
# invariant checks, then writes JSON evidence plus the Markdown report.
class Evidence
  attr_reader :out_dir, :subscriptions, :receipts, :emissions, :mutations, :checks, :logs

  def initialize(out_dir)
    @out_dir = out_dir
    FileUtils.mkdir_p(out_dir)
    @subscriptions = []
    @receipts = []
    @emissions = []
    @mutations = []
    @checks = []
    @logs = []
    @receipt_seq = 0
    @registration_seq = 0
    @delivery_order = Hash.new(0)
  end

  def log(message)
    line = message
    @logs << line
    puts line
  end

  def register_subscription(attrs)
    @registration_seq += 1
    record = {
      "registration_seq" => @registration_seq,
      "sub_id" => attrs.fetch(:sub_id),
      "case_id" => attrs.fetch(:case_id),
      "scope" => attrs.fetch(:scope),
      "domain" => attrs.fetch(:domain),
      "event_type" => EVENT,
      "listener_id" => attrs.fetch(:listener_id),
      "listener_ref" => attrs.fetch(:listener_ref),
      "handler_ref" => attrs.fetch(:handler_ref),
      "order_in_bucket" => attrs.fetch(:order_in_bucket),
      "bucket_order_at_registration" => attrs.fetch(:bucket_order),
      "provider_ref" => attrs.fetch(:provider_ref),
      "provider_object_id" => attrs.fetch(:provider_object_id)
    }
    @subscriptions << record
    record
  end

  def deliver(handler, details, emission)
    key = [handler.case_id, details["emission_id"], handler.scope]
    order = @delivery_order[key] + 1
    @delivery_order[key] = order
    @receipt_seq += 1
    receipt = {
      "receipt_seq" => @receipt_seq,
      "case_id" => handler.case_id,
      "emission_id" => details["emission_id"],
      "emission_seq" => emission ? emission["seq"] : nil,
      "phase" => handler.scope,
      "delivery_order" => order,
      "sub_id" => handler.sub_id,
      "listener_id" => handler.listener_id,
      "listener_ref" => handler.listener_ref,
      "handler_ref" => handler.handler_ref,
      "scope" => handler.scope,
      "domain" => handler.domain,
      "event_type" => EVENT,
      "change_id" => details["change_id"],
      "flags_changed" => details["flags_changed"],
      "reentry" => details["reentry"],
      "thread" => Thread.current == Thread.main ? "main" : Thread.current.object_id.to_s
    }
    @receipts << receipt
    receipt
  end

  def record_emission(record)
    @emissions << record
  end

  def record_mutation(record)
    @mutations << record
  end

  def check!(name, expected, actual)
    passed = expected == actual
    @checks << { "name" => name, "expected" => expected, "actual" => actual, "passed" => passed }
    log("CHECK #{passed ? "PASS" : "FAIL"} #{name} | expected=#{expected.inspect} actual=#{actual.inspect}")
    passed
  end

  def all_passed?
    @checks.all? { |check| check["passed"] }
  end

  def write!
    File.write(File.join(@out_dir, "subscription-map.json"), JSON.pretty_generate(@subscriptions))
    File.write(File.join(@out_dir, "receipts.json"), JSON.pretty_generate(@receipts))
    File.write(File.join(@out_dir, "emissions.json"), JSON.pretty_generate(@emissions))
    File.write(File.join(@out_dir, "mutations.json"), JSON.pretty_generate(@mutations))
    File.write(File.join(@out_dir, "checks.json"), JSON.pretty_generate(@checks))
    bundle = {
      "generated_at" => Time.now.utc.iso8601,
      "ruby_version" => RUBY_VERSION,
      "sdk_version" => SDK::VERSION,
      "sdk_source" => File.join(REPO_ROOT, "lib"),
      "git_commit" => git_commit,
      "event_type" => EVENT,
      "canonical_payload" => CANONICAL_PAYLOAD,
      "subscriptions" => @subscriptions,
      "emissions" => @emissions,
      "mutations" => @mutations,
      "receipts" => @receipts,
      "checks" => @checks
    }
    File.write(File.join(@out_dir, "evidence-bundle.json"), JSON.pretty_generate(bundle))
    File.write(File.join(@out_dir, "run.log"), "#{@logs.join("\n")}\n")
    ReportWriter.new(self).write
  end
end

# Renders REPORT.md from the collected evidence (identities and order only).
class ReportWriter
  def initialize(evidence)
    @e = evidence
    @section_number = 3
  end

  def write
    File.write(File.join(@e.out_dir, "REPORT.md"), render)
  end

  def add_section(lines, title)
    @section_number += 1
    lines << "## #{@section_number}. #{title}"
    lines << ""
  end

  def add_subsection(lines, title)
    lines << "### #{@section_number}.#{@subsection_number} #{title}"
  end

  def render
    lines = []
    lines << "# 旗标配置变动 · 全局订阅 vs 客户端订阅接收者选择 — 复现证据报告"
    lines << ""
    lines << "- 生成时间（UTC）：#{Time.now.utc.iso8601}"
    lines << "- 运行环境：Ruby #{RUBY_VERSION}，openfeature-sdk #{SDK::VERSION}（源码 `lib/`，git `#{git_commit}`）"
    lines << "- 复现脚本：`incident-repro/reproduce_subscription_routing.rb`"
    lines << "- 事件类型：`#{EVENT}`；两侧复用同一合成变动 `#{CANONICAL_CHANGE_ID}`，变更旗标 `#{CANONICAL_FLAGS.join(", ")}`（本地夹具，非真实发布配置）"
    lines << "- Provider：`OpenFeature::SDK::Provider::InMemoryProvider`（本地、带 `EventEmitter`）；全程无网络、无真实发布配置改动"
    lines << ""
    lines << "## 1. 结论（故障分析可直接引用）"
    lines << ""
    lines << "1. **全局订阅（API 级）** 进入 `Configuration` 内唯一的全局 `EventDispatcher` 桶；一次事件对该事件类型的**全部**全局回调按注册顺序触发，与 provider 实例、domain 无关。分发前在锁内 `dup` 快照，锁外依次调用。"
    lines << "2. **客户端订阅（Client 级）** 按 `client.metadata.domain` 经 `Configuration#provider(domain:)` 解析当前绑定的 provider，仅当解析出的 provider 与发事件 provider 是**同一对象**（`equal?`）时，该客户端桶才进入本次分发列表；客户端桶按客户端首次注册顺序、桶内按订阅注册顺序拼接后调用。"
    lines << "3. **两个域共享同一个 provider 实例** 时，一次 `emit_event` 会同时命中两个域的客户端桶：两条独立审计流各收到同一次变动（预期的扇出/共用）。"
    lines << "4. **重复投递只来自订阅映射重叠**：同一逻辑监听器若同时挂在全局桶与匹配的客户端桶，或同一回调身份挂到共享 provider 的多个域，一次事件会被调用多次；每个桶内每条订阅每次事件至多一次，分发器本身不重复。"
    lines << "5. **只移除一个回调** 按处理器对象身份从对应桶 `delete`：仅该订阅在后续事件中消失，同桶其余订阅与另一域的订阅不受影响，剩余相对顺序不变。"
    lines << "6. **回调正在分发时移除**：当前轮遍历的是分发前快照（全局 `Array#dup`；客户端 `flat_map` 新建数组），被移除的回调在**当前事件仍会执行**，下一次事件才缺席；回调移除自身同理。"
    lines << "7. **分发中对同一 provider 嵌套发事件** 会进入线程内按 provider 排队的队列，当前一轮全部处理器结束后再按序投递（OpenFeature 5.3.5 顺序保证）；审计侧若看到“同一次变动”二次到达，需区分是外部第二次变更还是处理器触发的嵌套事件。"
    lines << ""
    lines << "## 2. 重跑方式"
    lines << ""
    lines << "```sh"
    lines << "# 完整证据包（两侧 + 三个条件，写入 incident-repro/evidence/）"
    lines << "ruby incident-repro/reproduce_subscription_routing.rb"
    lines << ""
    lines << "# 两侧各跑一次同样的事件（各自独立证据目录）"
    lines << "ruby incident-repro/reproduce_subscription_routing.rb --side=global"
    lines << "ruby incident-repro/reproduce_subscription_routing.rb --side=client"
    lines << ""
    lines << "# 或一键执行全部并保存控制台日志"
    lines << "bash incident-repro/run.sh"
    lines << "```"
    lines << ""
    lines << "机器可读证据：`subscription-map.json`（订阅时映射）、`receipts.json`（实际收件记录）、`emissions.json`（每次发射的桶顺序前后快照）、`mutations.json`（分发中移除等变更）、`checks.json`（不变量判定）、`evidence-bundle.json`（合并包）。"
    lines << ""
    lines << "## 3. SDK 路由代码位置"
    lines << ""
    lines << table(
      ["机制", "位置"],
      [
        ["全局桶注册 / 按对象移除", "`lib/open_feature/sdk/event_dispatcher.rb:18`、`lib/open_feature/sdk/event_dispatcher.rb:31`"],
        ["全局分发：锁内快照、锁外顺序调用", "`lib/open_feature/sdk/event_dispatcher.rb:47`"],
        ["全局处理器先跑（无域过滤）", "`lib/open_feature/sdk/configuration.rb:406`"],
        ["客户端处理器：按 domain 解析 provider 并 `equal?` 匹配", "`lib/open_feature/sdk/configuration.rb:411`"],
        ["domain → provider 解析（缺省回退 nil 域）", "`lib/open_feature/sdk/configuration.rb:45`"],
        ["同一非 domain-scoped provider 可绑定多个域", "`lib/open_feature/sdk/configuration.rb:155`、`lib/open_feature/sdk/configuration.rb:173`"],
        ["同 provider 分发中嵌套事件的线程内队列", "`lib/open_feature/sdk/configuration.rb:294`"],
        ["客户端注册/移除（按 client 分桶）", "`lib/open_feature/sdk/configuration.rb:64`、`lib/open_feature/sdk/configuration.rb:76`"]
      ]
    )
    lines << ""
    append_side_comparison(lines)
    append_case_sections(lines)
    append_duplication_analysis(lines)
    append_checks(lines)
    lines << ""
    lines << "---"
    lines << "本报告由 `incident-repro/reproduce_subscription_routing.rb` 依据当次运行的证据数据生成；表中只列订阅身份（`SUB-*` / 监听器身份）、范围、域与顺序。"
    lines << ""
    lines.join("\n")
  end

  private

  def table(headers, rows)
    result = ["| #{headers.join(" | ")} |"]
    result << "| #{headers.map { |header| "-" * [header.length, 3].max }.join(" | ")} |"
    rows.each do |row|
      result << "| #{row.map { |cell| cell.nil? ? "-" : cell.to_s.gsub("|", "\\|").gsub("\n", " ") }.join(" | ")} |"
    end
    result.join("\n")
  end

  def subs_for(case_id)
    @e.subscriptions.select { |sub| sub["case_id"] == case_id }
  end

  def receipts_for(emission_id)
    @e.receipts.select { |receipt| receipt["emission_id"] == emission_id }
  end

  def emissions_for(case_id)
    @e.emissions.select { |emission| emission["case_id"] == case_id }
  end

  def subscription_table(case_id)
    rows = subs_for(case_id).map do |sub|
      [
        sub["order_in_bucket"],
        sub["sub_id"],
        sub["listener_id"],
        sub["scope"],
        sub["domain"] || "nil（默认域）",
        sub["bucket_order_at_registration"].join(" → ")
      ]
    end
    table(["桶内序", "订阅身份", "监听器身份", "范围", "域", "订阅时刻桶顺序"], rows)
  end

  def receipt_table(emission_id)
    rows = receipts_for(emission_id).map do |receipt|
      [
        receipt["receipt_seq"],
        receipt["phase"],
        receipt["delivery_order"],
        receipt["sub_id"],
        receipt["listener_id"],
        receipt["domain"] || "-"
      ]
    end
    table(["收件序号", "阶段", "投递序", "订阅身份", "监听器身份", "域"], rows)
  end

  def bucket_line(snapshot)
    global_buckets = snapshot["global_bucket"]
    global_text = global_buckets.empty? ? "（无）" : "`#{global_buckets.join(" → ")}`"
    client_texts = snapshot["client_buckets"].map do |bucket|
      order = bucket["order"].empty? ? "（无）" : bucket["order"].join(" → ")
      "#{bucket["domain"]}:[#{order}]"
    end
    client_text = client_texts.empty? ? "（无客户端桶）" : "`#{client_texts.join("；")}`"
    "全局#{global_text}；客户端#{client_text}"
  end

  def emission_order_line(emission)
    [
      "发射 `#{emission["emission_id"]}`（第 #{emission["seq"]} 次，provider `#{emission["provider_ref"]}` object_id=#{emission["provider_object_id"]}）",
      "  - 发射前实时桶：#{bucket_line(emission["live_order_before"])}",
      "  - 发射后实时桶：#{bucket_line(emission["live_order_after"])}"
    ].join("\n")
  end

  def append_side_comparison(lines)
    global_case = @e.subscriptions.any? { |s| s["case_id"] == "side-global" }
    client_case = @e.subscriptions.any? { |s| s["case_id"] == "side-client" }
    return unless global_case || client_case

    add_section(lines, "两侧各跑一次同样的事件")
    @subsection_number = 0
    lines << "两侧使用完全相同的业务事件 `#{CANONICAL_PAYLOAD.to_json}`（`emission_id` 仅为证据关联字段）。"
    lines << ""

    if global_case
      @subsection_number += 1
      add_subsection(lines, "全局订阅侧（`side-global`，API 单例 + 默认域本地 provider）")
      lines << ""
      lines << subscription_table("side-global")
      lines << ""
      emission = emissions_for("side-global").first
      lines << emission_order_line(emission)
      lines << ""
      lines << "实际收件顺序："
      lines << ""
      lines << receipt_table("EM-G-01")
      lines << ""
      lines << "判定：全局桶不做 provider/域过滤，`EM-G-01` 的收件顺序与三条订阅的注册顺序完全一致（`SUB-G-01 → SUB-G-02 → SUB-G-03`），每个全局订阅恰好一次。"
      lines << ""
    end

    if client_case
      @subsection_number += 1
      add_subsection(lines, "客户端订阅侧（`side-client`，两个域共享同一本地 provider）")
      lines << ""
      lines << "拓扑：`#{DOMAIN_ALPHA}` 与 `#{DOMAIN_BETA}` 两个 client 的 domain 都解析到同一个 provider 实例（`P_SHARED_TWO_DOMAINS`）。"
      lines << ""
      lines << subscription_table("side-client")
      lines << ""
      emission = emissions_for("side-client").first
      lines << emission_order_line(emission)
      lines << ""
      lines << "实际收件顺序（全局阶段无处理器；客户端阶段按 alpha 桶 → beta 桶、桶内注册序）："
      lines << ""
      lines << receipt_table("EM-C-01")
      lines << ""
      lines << "判定：一次 `EM-C-01` 被两个域的客户端桶分别投递；`audit-shared-sink` 这一逻辑监听器通过 `SUB-CA-DUP` 与 `SUB-CB-DUP` 收到两次（同一监听器身份、两条订阅身份），属于两域共享 provider 下的**预期共用扇出**。"
      lines << ""
    end
  end

  def append_case_sections(lines)
    sections = [
      ["condition-remove-one", "条件二：只移除一个回调", "EM-RM-01", "EM-RM-02"],
      ["condition-during-dispatch-global", "条件三（全局桶）：回调正在分发时移除", "EM-DG-01", "EM-DG-02"],
      ["condition-during-dispatch-client", "条件三（客户端桶）：回调正在分发时移除", "EM-DC-01", "EM-DC-02"],
      ["condition-nested-reemit", "条件三（重入）：分发中对同一 provider 嵌套发事件", "EM-N-OUT-01", "EM-NESTED-01"]
    ]
    sections.each do |case_id, title, _first_emission, _second_emission|
      next unless subs_for(case_id).any?

      add_section(lines, title)
      lines << subscription_table(case_id)
      lines << ""
      related_mutations = @e.mutations.select { |mutation| mutation["case_id"] == case_id }
      if related_mutations.any?
        lines << "变更记录（移除动作）："
        lines << ""
        lines << table(
          ["#", "发射", "动作方订阅", "动作", "目标订阅", "说明"],
          related_mutations.map do |mutation|
            [mutation["mutation_seq"], mutation["emission_id"], mutation["actor_sub_id"],
             mutation["action"], mutation["target_sub_id"], mutation["detail"]]
          end
        )
        lines << ""
      end

      emissions_for(case_id).each do |emission|
        lines << emission_order_line(emission)
        lines << ""
        lines << "`#{emission["emission_id"]}` 实际收件："
        lines << ""
        lines << receipt_table(emission["emission_id"])
        lines << ""
      end

      case case_id
      when "condition-remove-one"
        lines << "**判定**：操作员仅对 `SUB-R-A02` 对应的处理器对象调用一次 `client.remove_handler`。`EM-RM-01` 中四个订阅均收到；移除后 alpha 桶实时顺序只剩 `SUB-R-A01`。`EM-RM-02` 的收件顺序为 `SUB-R-G01 → SUB-R-A01 → SUB-R-B01`：被移除的 `SUB-R-A02` 缺席，同域的 `SUB-R-A01`、另一域的 `SUB-R-B01` 与全局 `SUB-R-G01` 全部照常且相对顺序不变——两条审计流互不影响。"
      when "condition-during-dispatch-global"
        lines << "**判定**：`SUB-DG-01` 在自身投递中移除尚未执行的 `SUB-DG-02`，`SUB-DG-03` 在自身投递中移除自己。由于 `EventDispatcher#trigger_event` 使用锁内 `dup` 快照，`EM-DG-01` 仍按 `SUB-DG-01 → SUB-DG-02 → SUB-DG-03 → SUB-DG-04` 全部投递；发射后实时桶只剩 `SUB-DG-01 → SUB-DG-04`。`EM-DG-02` 仅 `SUB-DG-01 → SUB-DG-04` 收到。这解释了“移除动作当次事件里回调似乎仍执行”的现象。"
      when "condition-during-dispatch-client"
        lines << "**判定**：客户端分发列表是在锁内由各客户端桶 `flat_map` 生成的新数组快照。`SUB-DC-A01` 分发中移除 `SUB-DC-A02`、`SUB-DC-A03` 自移除，均不影响 `EM-DC-01` 快照遍历，alpha 桶三个订阅与 beta 桶 `SUB-DC-B01` 全部按序收到；`EM-DC-02` 只剩 `SUB-DC-A01 → SUB-DC-B01`，且另一域 beta 流不受 alpha 域移除影响。"
      when "condition-nested-reemit"
        lines << "**判定**：`SUB-N-01` 在 `EM-N-OUT-01` 投递中调用 `provider.emit_event` 重发同一变动；`Configuration` 的线程内队列把嵌套事件 `EM-NESTED-01` 排在当前 provider 队列之后，外层 `SUB-N-01 → SUB-N-02` 完成后才投递嵌套的 `SUB-N-01 → SUB-N-02`。完整收件序列为外层两条、嵌套两条，顺序确定。审计记录中若出现同 `change_id` 的第二轮投递，应先核对是否为处理器自身重入发射。"
      end
      lines << ""
    end
  end

  def append_duplication_analysis(lines)
    add_section(lines, "重复与预期共用判定")
    grouped = @e.receipts.group_by { |receipt| receipt["listener_id"] }
    rows = grouped.sort_by { |listener_id, _| listener_id }.map do |listener_id, receipts|
      cases = receipts.map { |receipt| "#{receipt["case_id"]}/#{receipt["emission_id"]}:#{receipt["sub_id"]}(#{receipt["scope"]}#{receipt["domain"] ? ":#{receipt["domain"]}" : ""})" }
      classification =
        if listener_id == "audit-shared-sink"
          "预期共用：同一逻辑监听器订阅在共享 provider 的两个域桶"
        elsif receipts.map { |r| r["scope"] }.uniq.size > 1
          "重复风险：同一监听器跨全局桶与客户端桶订阅"
        elsif receipts.map { |r| r["domain"] }.compact.uniq.size > 1
          "预期扇出：共享 provider 的多个域各有独立订阅"
        else
          "单桶订阅：每次事件至多一次"
        end
      [listener_id, receipts.size, cases.join("；"), classification]
    end
    lines << table(["监听器身份", "总收件次数", "投递位置（case/emission:订阅[范围:域]）", "判定"], rows)
    lines << ""
    lines << "- **预期共用**：`side-client` 中两个 domain 解析到同一 provider 对象，一次配置变动天然属于两个域的事件；`audit-alpha-*` 与 `audit-beta-*` 是两条独立流上的不同订阅，各收一次即为正确行为。"
    lines << "- **重复来源**：`audit-shared-sink` 用同一监听器身份登记了 `SUB-CA-DUP`（alpha）与 `SUB-CB-DUP`（beta）两条订阅，一次事件投递两次；若还在全局桶注册同一监听器，则会变为三次。SDK 不跨订阅去重，去重/归并应由审计消费端按 `change_id + listener` 或订阅映射完成。"
    lines << "- **无重复的情形**：`condition-remove-one` 中全局、alpha、beta 的监听器身份互不重叠，`EM-RM-01` 每个监听器恰好一次。"
    lines << ""
  end

  def append_checks(lines)
    add_section(lines, "不变量检查结果")
    rows = @e.checks.map { |check| [check["passed"] ? "PASS" : "FAIL", check["name"], check["expected"].inspect, check["actual"].inspect] }
    lines << table(["结果", "检查", "期望", "实际"], rows)
    lines << ""
    failed = @e.checks.count { |check| !check["passed"] }
    lines << "汇总：#{@e.checks.count - failed}/#{@e.checks.count} 通过。"
    lines << ""
  end
end

# Orchestrates the scenarios.
class Runner
  def initialize(out_dir:, side:)
    @evidence = Evidence.new(out_dir)
    @side = side
  end

  def run
    @evidence.log(
      "REPRO START ruby=#{RUBY_VERSION} sdk=#{SDK::VERSION} commit=#{git_commit} " \
      "side=#{@side || "all"} out=#{@evidence.out_dir}"
    )

    run_side_global if @side.nil? || @side == "global"
    run_side_client if @side.nil? || @side == "client"

    if @side.nil?
      run_case_remove_one
      run_case_during_dispatch_global
      run_case_during_dispatch_client
      run_case_nested_reemit
    end

    ok = @evidence.all_passed?
    @evidence.log("REPRO RESULT #{ok ? "ALL CHECKS PASSED" : "CHECKS FAILED"} " \
                   "(#{@evidence.checks.count} checks, #{@evidence.receipts.count} receipts, " \
                   "#{@evidence.subscriptions.count} subscriptions)")
    @evidence.write!
    ok ? 0 : 1
  end

  private

  attr_reader :evidence

  def new_api
    SDK::Isolated.create_api
  end

  def new_provider
    SDK::Provider::InMemoryProvider.new({ CANONICAL_FLAGS.first => false })
  end

  def subscribe_global(api, case_id:, sub_id:, listener:, provider_ref:, provider:, on_call: nil)
    handler = RecordedHandler.new(
      sub_id: sub_id, listener: listener, scope: "global", domain: nil,
      case_id: case_id, evidence: evidence, on_call: on_call
    )
    api.add_handler(EVENT, handler)
    bucket = global_bucket(api)
    record_subscription(handler, case_id, provider_ref, provider, bucket)
    handler
  end

  def subscribe_client(client, api, domain, case_id:, sub_id:, listener:, provider_ref:, provider:, on_call: nil)
    handler = RecordedHandler.new(
      sub_id: sub_id, listener: listener, scope: "client", domain: domain,
      case_id: case_id, evidence: evidence, on_call: on_call
    )
    client.add_handler(EVENT, handler)
    bucket = client_bucket(api, client)
    record_subscription(handler, case_id, provider_ref, provider, bucket)
    handler
  end

  def record_subscription(handler, case_id, provider_ref, provider, bucket)
    evidence.register_subscription(
      sub_id: handler.sub_id,
      case_id: case_id,
      scope: handler.scope,
      domain: handler.domain,
      listener_id: handler.listener_id,
      listener_ref: handler.listener_ref,
      handler_ref: handler.handler_ref,
      order_in_bucket: bucket.index(handler) + 1,
      bucket_order: bucket.map { |item| item.is_a?(RecordedHandler) ? item.sub_id : "handler:#{item.object_id}" },
      provider_ref: provider_ref,
      provider_object_id: provider.object_id
    )
  end

  def global_bucket(api)
    dispatcher = api.configuration.instance_variable_get(:@event_dispatcher)
    dispatcher.instance_variable_get(:@handlers)[EVENT]
  end

  def client_bucket(api, client)
    buckets = api.configuration.instance_variable_get(:@client_handlers)
    by_event = buckets[client]
    return [] if by_event.nil?

    by_event[EVENT] || []
  end

  def identity_of(handler)
    handler.is_a?(RecordedHandler) ? handler.sub_id : "handler:#{handler.object_id}"
  end

  def live_order_snapshot(api)
    client_buckets = api.configuration.instance_variable_get(:@client_handlers).map do |client, by_event|
      order = by_event.key?(EVENT) ? by_event[EVENT] : []
      { "domain" => client.metadata.domain, "order" => order.map { |handler| identity_of(handler) } }
    end
    {
      "global_bucket" => global_bucket(api).map { |handler| identity_of(handler) },
      "client_buckets" => client_buckets
    }
  end

  def emit!(api, provider, provider_ref, case_id, seq, emission_id, extra_payload: {})
    payload = CANONICAL_PAYLOAD.merge("emission_id" => emission_id).merge(extra_payload)
    before = live_order_snapshot(api)
    emission = {
      "emission_id" => emission_id,
      "case_id" => case_id,
      "seq" => seq,
      "event_type" => EVENT,
      "business_payload" => CANONICAL_PAYLOAD,
      "extra_payload" => extra_payload,
      "provider_ref" => provider_ref,
      "provider_object_id" => provider.object_id,
      "trigger" => "provider.emit_event(#{EVENT})",
      "live_order_before" => before
    }
    evidence.record_emission(emission)
    evidence.log("EMIT #{emission_id} case=#{case_id} change=#{CANONICAL_CHANGE_ID} flags=#{CANONICAL_FLAGS.join(",")}")
    provider.emit_event(EVENT, payload)
    emission["live_order_after"] = live_order_snapshot(api)
    emission
  end

  def receipts_for(emission_id)
    evidence.receipts.select { |receipt| receipt["emission_id"] == emission_id }
  end

  def sub_order(emission_id)
    receipts_for(emission_id).map { |receipt| receipt["sub_id"] }
  end

  def mutate!(case_id, emission_id, actor_sub_id, action, target_sub_id, detail)
    record = {
      "mutation_seq" => evidence.mutations.size + 1,
      "case_id" => case_id,
      "emission_id" => emission_id,
      "actor_sub_id" => actor_sub_id,
      "action" => action,
      "target_sub_id" => target_sub_id,
      "detail" => detail
    }
    evidence.record_mutation(record)
    evidence.log("MUTATION #{action} actor=#{actor_sub_id} target=#{target_sub_id} at=#{emission_id} | #{detail}")
  end

  def run_side_global
    case_id = "side-global"
    api = SDK::API.instance
    provider = new_provider
    provider_ref = "P_GLOBAL_SIDE"
    api.set_provider(provider)
    evidence.log("TOPOLOGY #{case_id}: global API entry (API singleton) + local provider #{provider_ref} " \
                 "object_id=#{provider.object_id} bound to domain=nil")

    listener_ingest = AuditListener.new("audit-global-ingest", "L-AUDIT-GLOBAL-INGEST")
    listener_archive = AuditListener.new("audit-global-archive", "L-AUDIT-GLOBAL-ARCHIVE")
    listener_watch = AuditListener.new("telemetry-config-watch", "L-TELEMETRY-CONFIG-WATCH")

    subscribe_global(api, case_id:, sub_id: "SUB-G-01", listener: listener_ingest,
                     provider_ref:, provider:)
    subscribe_global(api, case_id:, sub_id: "SUB-G-02", listener: listener_archive,
                     provider_ref:, provider:)
    subscribe_global(api, case_id:, sub_id: "SUB-G-03", listener: listener_watch,
                     provider_ref:, provider:)

    emit!(api, provider, provider_ref, case_id, 1, "EM-G-01")

    recs = receipts_for("EM-G-01")
    evidence.check!("G-1 global side: one receipt per subscription", 3, recs.size)
    evidence.check!("G-2 global delivery order equals registration order",
                    %w[SUB-G-01 SUB-G-02 SUB-G-03], recs.map { |r| r["sub_id"] })
    evidence.check!("G-3 global receipts carry phase=global and domain=nil",
                    Array.new(3) { ["global", nil] }, recs.map { |r| [r["phase"], r["domain"]] })
    evidence.check!("G-4 global side replays canonical change id",
                    CANONICAL_CHANGE_ID, recs.first["change_id"])
    evidence.check!("G-5 every global listener invoked exactly once",
                    [1, 1, 1], [listener_ingest, listener_archive, listener_watch].map { |l| l.received.size })

    api.shutdown
  end

  def run_side_client
    case_id = "side-client"
    api = new_api
    provider = new_provider
    provider_ref = "P_SHARED_TWO_DOMAINS"
    api.set_provider(provider, domain: DOMAIN_ALPHA)
    api.set_provider(provider, domain: DOMAIN_BETA)
    evidence.log("TOPOLOGY #{case_id}: one local provider #{provider_ref} object_id=#{provider.object_id} " \
                 "bound to #{DOMAIN_ALPHA} and #{DOMAIN_BETA}")

    client_alpha = api.build_client(domain: DOMAIN_ALPHA)
    client_beta = api.build_client(domain: DOMAIN_BETA)

    evidence.check!("C-0a both domains resolve to the same provider instance",
                    [provider.object_id, provider.object_id],
                    [api.provider(domain: DOMAIN_ALPHA)&.object_id,
                     api.provider(domain: DOMAIN_BETA)&.object_id])
    evidence.check!("C-0b no nil-domain provider is bound in this topology",
                    nil, api.provider(domain: nil))

    alpha_ingest = AuditListener.new("audit-alpha-ingest", "L-AUDIT-ALPHA-INGEST")
    alpha_archive = AuditListener.new("audit-alpha-archive", "L-AUDIT-ALPHA-ARCHIVE")
    beta_ingest = AuditListener.new("audit-beta-ingest", "L-AUDIT-BETA-INGEST")
    beta_archive = AuditListener.new("audit-beta-archive", "L-AUDIT-BETA-ARCHIVE")
    shared_sink = AuditListener.new("audit-shared-sink", "L-AUDIT-SHARED-SINK")

    subscribe_client(client_alpha, api, DOMAIN_ALPHA, case_id:, sub_id: "SUB-CA-01",
                     listener: alpha_ingest, provider_ref:, provider:)
    subscribe_client(client_alpha, api, DOMAIN_ALPHA, case_id:, sub_id: "SUB-CA-02",
                     listener: alpha_archive, provider_ref:, provider:)
    subscribe_client(client_beta, api, DOMAIN_BETA, case_id:, sub_id: "SUB-CB-01",
                     listener: beta_ingest, provider_ref:, provider:)
    subscribe_client(client_beta, api, DOMAIN_BETA, case_id:, sub_id: "SUB-CB-02",
                     listener: beta_archive, provider_ref:, provider:)
    # Same logical sink identity, two subscription records on the two shared domains.
    subscribe_client(client_alpha, api, DOMAIN_ALPHA, case_id:, sub_id: "SUB-CA-DUP",
                     listener: shared_sink, provider_ref:, provider:)
    subscribe_client(client_beta, api, DOMAIN_BETA, case_id:, sub_id: "SUB-CB-DUP",
                     listener: shared_sink, provider_ref:, provider:)

    emit!(api, provider, provider_ref, case_id, 1, "EM-C-01")

    expected_order = %w[SUB-CA-01 SUB-CA-02 SUB-CA-DUP SUB-CB-01 SUB-CB-02 SUB-CB-DUP]
    recs = receipts_for("EM-C-01")
    evidence.check!("C-1 client side: six subscription deliveries", 6, recs.size)
    evidence.check!("C-2 client delivery order is alpha bucket then beta bucket, registration order inside",
                    expected_order, recs.map { |r| r["sub_id"] })
    evidence.check!("C-3 alpha domain receives only alpha subscriptions",
                    %w[SUB-CA-01 SUB-CA-02 SUB-CA-DUP],
                    recs.select { |r| r["domain"] == DOMAIN_ALPHA }.map { |r| r["sub_id"] })
    evidence.check!("C-4 beta domain receives only beta subscriptions",
                    %w[SUB-CB-01 SUB-CB-02 SUB-CB-DUP],
                    recs.select { |r| r["domain"] == DOMAIN_BETA }.map { |r| r["sub_id"] })
    evidence.check!("C-5 shared logical sink invoked once per domain (expected sharing)",
                    2, shared_sink.received.size)
    evidence.check!("C-6 stream listeners each invoked exactly once",
                    [1, 1, 1, 1],
                    [alpha_ingest, alpha_archive, beta_ingest, beta_archive].map { |l| l.received.size })
  end

  def run_case_remove_one
    case_id = "condition-remove-one"
    api = new_api
    provider = new_provider
    provider_ref = "P_REMOVE_ONE_CALLBACK"
    api.set_provider(provider, domain: DOMAIN_ALPHA)
    api.set_provider(provider, domain: DOMAIN_BETA)
    client_alpha = api.build_client(domain: DOMAIN_ALPHA)
    client_beta = api.build_client(domain: DOMAIN_BETA)
    evidence.log("TOPOLOGY #{case_id}: shared provider; global + alpha + beta subscriptions; remove exactly one")

    global_watch = AuditListener.new("global-watch", "L-RM-GLOBAL")
    alpha_primary = AuditListener.new("stream-alpha-primary", "L-RM-A1")
    alpha_secondary = AuditListener.new("stream-alpha-secondary", "L-RM-A2-REMOVED")
    beta_primary = AuditListener.new("stream-beta-primary", "L-RM-B1")

    subscribe_global(api, case_id:, sub_id: "SUB-R-G01", listener: global_watch,
                     provider_ref:, provider:)
    subscribe_client(client_alpha, api, DOMAIN_ALPHA, case_id:, sub_id: "SUB-R-A01",
                     listener: alpha_primary, provider_ref:, provider:)
    handler_alpha_secondary = subscribe_client(client_alpha, api, DOMAIN_ALPHA, case_id:,
                                              sub_id: "SUB-R-A02", listener: alpha_secondary,
                                              provider_ref:, provider:)
    subscribe_client(client_beta, api, DOMAIN_BETA, case_id:, sub_id: "SUB-R-B01",
                     listener: beta_primary, provider_ref:, provider:)

    emit!(api, provider, provider_ref, case_id, 1, "EM-RM-01")
    evidence.check!("R-1 baseline order spans global then alpha then beta",
                    %w[SUB-R-G01 SUB-R-A01 SUB-R-A02 SUB-R-B01], sub_order("EM-RM-01"))

    mutate!(case_id, "EM-RM-01", "operator:main", "remove_handler", "SUB-R-A02",
            "unsubscribe exactly one alpha callback object")
    client_alpha.remove_handler(EVENT, handler_alpha_secondary)

    snapshot = live_order_snapshot(api)
    alpha_bucket = snapshot["client_buckets"].find { |bucket| bucket["domain"] == DOMAIN_ALPHA }["order"]
    beta_bucket = snapshot["client_buckets"].find { |bucket| bucket["domain"] == DOMAIN_BETA }["order"]
    evidence.check!("R-2 after removal alpha bucket keeps only the surviving subscription",
                    %w[SUB-R-A01], alpha_bucket)
    evidence.check!("R-3 other domain bucket untouched", %w[SUB-R-B01], beta_bucket)
    evidence.check!("R-4 global bucket untouched", %w[SUB-R-G01], snapshot["global_bucket"])

    emit!(api, provider, provider_ref, case_id, 2, "EM-RM-02")
    evidence.check!("R-5 removed subscription absent from the next event",
                    false, sub_order("EM-RM-02").include?("SUB-R-A02"))
    evidence.check!("R-6 surviving recipients keep routing order",
                    %w[SUB-R-G01 SUB-R-A01 SUB-R-B01], sub_order("EM-RM-02"))
    evidence.check!("R-7 removed listener received only the pre-removal event",
                    1, alpha_secondary.received.size)
    evidence.check!("R-8 alpha survivor receives both events", 2, alpha_primary.received.size)
    evidence.check!("R-9 independent beta stream receives both events", 2, beta_primary.received.size)
    evidence.check!("R-10 global subscription receives both events", 2, global_watch.received.size)
  end

  def run_case_during_dispatch_global
    case_id = "condition-during-dispatch-global"
    api = new_api
    provider = new_provider
    provider_ref = "P_DISPATCH_GLOBAL"
    api.set_provider(provider)
    evidence.log("TOPOLOGY #{case_id}: four ordered global handlers; first removes middle one, last removes itself")

    listener_d1 = AuditListener.new("dispatch-remover-first", "L-DG-D1")
    listener_d2 = AuditListener.new("dispatch-victim-mid", "L-DG-D2")
    listener_d3 = AuditListener.new("dispatch-self-remover", "L-DG-D3")
    listener_d4 = AuditListener.new("dispatch-tail-survivor", "L-DG-D4")

    target_d2 = {}
    target_d3 = {}
    d1_removal_done = false

    subscribe_global(api, case_id:, sub_id: "SUB-DG-01", listener: listener_d1,
                     provider_ref:, provider:,
                     on_call: lambda { |_details, receipt|
                       return if d1_removal_done

                       d1_removal_done = true
                       mutate!(case_id, receipt["emission_id"], "SUB-DG-01",
                               "remove_handler_during_dispatch", "SUB-DG-02",
                               "first handler removes a later handler from the live bucket")
                       api.remove_handler(EVENT, target_d2[:handler])
                     })
    handler_d2 = subscribe_global(api, case_id:, sub_id: "SUB-DG-02", listener: listener_d2,
                                  provider_ref:, provider:)
    handler_d3 = subscribe_global(api, case_id:, sub_id: "SUB-DG-03", listener: listener_d3,
                                  provider_ref:, provider:,
                                  on_call: lambda { |_details, receipt|
                                    mutate!(case_id, receipt["emission_id"], "SUB-DG-03",
                                            "remove_self_during_dispatch", "SUB-DG-03",
                                            "running handler unsubscribes itself")
                                    api.remove_handler(EVENT, target_d3[:handler])
                                  })
    subscribe_global(api, case_id:, sub_id: "SUB-DG-04", listener: listener_d4,
                     provider_ref:, provider:)

    target_d2[:handler] = handler_d2
    target_d3[:handler] = handler_d3

    emit!(api, provider, provider_ref, case_id, 1, "EM-DG-01")
    evidence.check!("DG-1 current dispatch still calls every snapshotted handler",
                    %w[SUB-DG-01 SUB-DG-02 SUB-DG-03 SUB-DG-04], sub_order("EM-DG-01"))
    evidence.check!("DG-2 two mid-dispatch removals were recorded",
                    2, evidence.mutations.count { |m| m["case_id"] == case_id })
    after_first = emissions_for_emission("EM-DG-01")["live_order_after"]["global_bucket"]
    evidence.check!("DG-3 live bucket after the emission contains only survivors",
                    %w[SUB-DG-01 SUB-DG-04], after_first)
    evidence.check!("DG-4 removed listeners were invoked for the current event only",
                    [1, 1], [listener_d2.received.size, listener_d3.received.size])

    emit!(api, provider, provider_ref, case_id, 2, "EM-DG-02")
    evidence.check!("DG-5 next event uses the reduced bucket in order",
                    %w[SUB-DG-01 SUB-DG-04], sub_order("EM-DG-02"))
    evidence.check!("DG-6 trigger and tail survivor each got both events",
                    [2, 2], [listener_d1.received.size, listener_d4.received.size])
  end

  def run_case_during_dispatch_client
    case_id = "condition-during-dispatch-client"
    api = new_api
    provider = new_provider
    provider_ref = "P_DISPATCH_CLIENT"
    api.set_provider(provider, domain: DOMAIN_ALPHA)
    api.set_provider(provider, domain: DOMAIN_BETA)
    client_alpha = api.build_client(domain: DOMAIN_ALPHA)
    client_beta = api.build_client(domain: DOMAIN_BETA)
    evidence.log("TOPOLOGY #{case_id}: alpha bucket of three (trigger removes victim, middle? self-remover) + beta survivor")

    listener_a1 = AuditListener.new("client-dispatch-trigger", "L-DC-A1")
    listener_a2 = AuditListener.new("client-dispatch-victim", "L-DC-A2")
    listener_a3 = AuditListener.new("client-dispatch-self", "L-DC-A3")
    listener_b1 = AuditListener.new("client-beta-survivor", "L-DC-B1")

    target_a2 = {}
    target_a3 = {}
    a1_removal_done = false

    subscribe_client(client_alpha, api, DOMAIN_ALPHA, case_id:, sub_id: "SUB-DC-A01",
                     listener: listener_a1, provider_ref:, provider:,
                     on_call: lambda { |_details, receipt|
                       return if a1_removal_done

                       a1_removal_done = true
                       mutate!(case_id, receipt["emission_id"], "SUB-DC-A01",
                               "remove_client_handler_during_dispatch", "SUB-DC-A02",
                               "alpha first handler removes later alpha callback")
                       client_alpha.remove_handler(EVENT, target_a2[:handler])
                     })
    handler_a2 = subscribe_client(client_alpha, api, DOMAIN_ALPHA, case_id:, sub_id: "SUB-DC-A02",
                                   listener: listener_a2, provider_ref:, provider:)
    handler_a3 = subscribe_client(client_alpha, api, DOMAIN_ALPHA, case_id:, sub_id: "SUB-DC-A03",
                                   listener: listener_a3, provider_ref:, provider:,
                                   on_call: lambda { |_details, receipt|
                                     mutate!(case_id, receipt["emission_id"], "SUB-DC-A03",
                                             "remove_client_self_during_dispatch", "SUB-DC-A03",
                                             "alpha running handler unsubscribes itself")
                                     client_alpha.remove_handler(EVENT, target_a3[:handler])
                                   })
    subscribe_client(client_beta, api, DOMAIN_BETA, case_id:, sub_id: "SUB-DC-B01",
                     listener: listener_b1, provider_ref:, provider:)

    target_a2[:handler] = handler_a2
    target_a3[:handler] = handler_a3

    emit!(api, provider, provider_ref, case_id, 1, "EM-DC-01")
    evidence.check!("DC-1 client snapshot delivers alpha three then beta one",
                    %w[SUB-DC-A01 SUB-DC-A02 SUB-DC-A03 SUB-DC-B01], sub_order("EM-DC-01"))
    alpha_after = emissions_for_emission("EM-DC-01")["live_order_after"]["client_buckets"]
    alpha_bucket_after = alpha_after.find { |b| b["domain"] == DOMAIN_ALPHA }["order"]
    beta_bucket_after = alpha_after.find { |b| b["domain"] == DOMAIN_BETA }["order"]
    evidence.check!("DC-2 alpha live bucket reduced to trigger", %w[SUB-DC-A01], alpha_bucket_after)
    evidence.check!("DC-3 beta live bucket unchanged", %w[SUB-DC-B01], beta_bucket_after)
    evidence.check!("DC-4 removed alpha listeners still ran on the current event",
                    [1, 1], [listener_a2.received.size, listener_a3.received.size])

    emit!(api, provider, provider_ref, case_id, 2, "EM-DC-02")
    evidence.check!("DC-5 second client dispatch order",
                    %w[SUB-DC-A01 SUB-DC-B01], sub_order("EM-DC-02"))
    evidence.check!("DC-6 beta survivor unaffected by alpha mid-dispatch removals",
                    2, listener_b1.received.size)
  end

  def run_case_nested_reemit
    case_id = "condition-nested-reemit"
    api = new_api
    provider = new_provider
    provider_ref = "P_NESTED_REEMIT"
    api.set_provider(provider)
    evidence.log("TOPOLOGY #{case_id}: first global handler re-emits the same change from inside dispatch")

    listener_n1 = AuditListener.new("nest-trigger", "L-N-N1")
    listener_n2 = AuditListener.new("nest-sibling", "L-N-N2")
    nested_sent = false

    subscribe_global(api, case_id:, sub_id: "SUB-N-01", listener: listener_n1,
                     provider_ref:, provider:,
                     on_call: lambda { |_details, receipt|
                       return if nested_sent

                       nested_sent = true
                       mutate!(case_id, receipt["emission_id"], "SUB-N-01",
                               "emit_nested_same_provider", "EM-NESTED-01",
                               "re-entrant emit inside a handler; SDK queues it on this thread")
                       emit!(api, provider, provider_ref, case_id, 2, "EM-NESTED-01",
                             extra_payload: { "reentry" => "nested" })
                     })
    subscribe_global(api, case_id:, sub_id: "SUB-N-02", listener: listener_n2,
                     provider_ref:, provider:)

    emit!(api, provider, provider_ref, case_id, 1, "EM-N-OUT-01",
          extra_payload: { "reentry" => "outer" })

    sequence = receipts_for("EM-N-OUT-01").map { |r| ["EM-N-OUT-01", r["sub_id"]] } +
               receipts_for("EM-NESTED-01").map { |r| ["EM-NESTED-01", r["sub_id"]] }
    evidence.check!("N-1 outer event order",
                    %w[SUB-N-01 SUB-N-02], sub_order("EM-N-OUT-01"))
    evidence.check!("N-2 nested event delivered after outer drain, same subscription order",
                    %w[SUB-N-01 SUB-N-02], sub_order("EM-NESTED-01"))
    evidence.check!("N-3 full receipt sequence is outer pair then nested pair",
                    [["EM-N-OUT-01", "SUB-N-01"], ["EM-N-OUT-01", "SUB-N-02"],
                     ["EM-NESTED-01", "SUB-N-01"], ["EM-NESTED-01", "SUB-N-02"]],
                    sequence)
    evidence.check!("N-4 trigger listener invoked once per emission (no loop)",
                    2, listener_n1.received.size)
  end

  def emissions_for_emission(emission_id)
    evidence.emissions.find { |emission| emission["emission_id"] == emission_id }
  end
end

def parse_args(argv)
  out_dir = nil
  side = nil
  argv.each do |arg|
    case arg
    when "--side=global"
      side = "global"
    when "--side=client"
      side = "client"
    when "--side=all", "all"
      side = nil
    when /\A--out=(.+)\z/
      out_dir = File.expand_path(Regexp.last_match(1), Dir.pwd)
    when "-h", "--help"
      puts <<~HELP
        Usage: ruby incident-repro/reproduce_subscription_routing.rb [--side=global|client] [--out=DIR]
      HELP
      exit 0
    else
      warn "Unknown argument: #{arg}"
      exit 2
    end
  end
  out_dir ||= File.join(REPO_ROOT, "incident-repro", "evidence", side ? "side-#{side}" : "")
  [out_dir, side]
end

if __FILE__ == $PROGRAM_NAME
  output_dir, selected_side = parse_args(ARGV)
  runner = Runner.new(out_dir: output_dir, side: selected_side)
  exit runner.run
end
