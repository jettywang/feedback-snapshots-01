# frozen_string_literal: true

require "json"
require "securerandom"
require "fileutils"
require "time"

require_relative "../sdk"
require_relative "isolated"

module OpenFeature
  module SDK
    # Maintainer verification kit for deployments that run the new security
    # controls on an isolated OpenFeature API instance alongside the
    # pre-existing global instance.
    #
    # Names are not identity. The global and isolated instances may register
    # providers with the same metadata name and the wiring may label both
    # configurations with the same name. Every check here keys off the objects
    # the evaluation path actually uses (API, Configuration, Provider, Hook)
    # plus a run-local UUID that is persisted to the evidence ledger. The
    # ledger is append-only JSONL, so the history of a shut-down isolated
    # instance stays readable from disk.
    module InstanceAudit
      SCHEMA_VERSION = "1.0"
      KIT_VERSION = "1.0.0"

      SAME_PROVIDER_NAME = "security-controls-provider"
      SAME_CONFIG_NAME = "security-control-config"
      SAME_HOOK_LABEL = "security-release-hook"

      PROBE_FLAG = "audit_identity_probe"
      ENFORCEMENT_FLAG = "security_enforcement"
      SCOPE_FLAG = "security_scope"
      RELEASE_NOTES_FLAG = "release_notes"
      ROLLOUT_FLAG = "security_rollout"
      HEARTBEAT_FLAG = "global_heartbeat"

      DEFAULT_EVIDENCE_DIR = File.join("tmp", "isolated-instance-audit")

      def self.new_uuid
        "inst-#{SecureRandom.uuid}"
      end

      def self.token(prefix, object)
        "#{prefix}-#{object.object_id.to_s(16)}"
      end

      def self.iso_time
        Time.now.utc.iso8601(3)
      end

      # The Client stores its Configuration privately; the public reader added
      # to Client is preferred, the ivar lookup keeps the kit working on older
      # SDK builds that do not expose it.
      def self.client_configuration(client)
        if client.respond_to?(:configuration)
          client.configuration
        else
          client.instance_variable_get(:@configuration)
        end
      end
    end

    # Stable fingerprint of one wired SDK instance. The name fields exist only
    # to demonstrate the collision; the token fields are the real identity.
    class InstanceIdentity
      attr_reader :role, :config_name, :instance_uuid, :api, :provider, :scope_prefix, :created_at

      def initialize(role:, config_name:, api:, provider:, scope_prefix:, instance_uuid: nil)
        @role = role
        @config_name = config_name
        @scope_prefix = scope_prefix
        @instance_uuid = instance_uuid || InstanceAudit.new_uuid
        @api = api
        @provider = provider
        @created_at = InstanceAudit.iso_time
      end

      def api_token
        InstanceAudit.token("api", @api)
      end

      def configuration_token
        InstanceAudit.token("cfg", @api.configuration)
      end

      def provider_token
        InstanceAudit.token("prov", @provider)
      end

      def hook_token(hook)
        InstanceAudit.token("hook", hook)
      end

      def provider_name
        @provider.respond_to?(:metadata) ? @provider.metadata&.name : @provider.class.name
      end

      def fingerprint
        {
          role: @role,
          config_name: @config_name,
          scope_prefix: @scope_prefix,
          instance_uuid: @instance_uuid,
          api_token: api_token,
          configuration_token: configuration_token,
          provider_token: provider_token,
          provider_name: provider_name,
          api_class: @api.class.name,
          configuration_class: @api.configuration.class.name,
          provider_class: @provider.class.name,
          created_at: @created_at
        }
      end
    end

    # Append-only JSONL evidence ledger plus JSON snapshots. Every record is
    # flushed immediately, so shutting an instance down can never erase the
    # history already written.
    class EvidenceLedger
      EVENT_FILE = "ledger.jsonl"

      attr_reader :dir, :path, :run_id

      def initialize(dir, reset: false)
        @dir = File.expand_path(dir)
        FileUtils.mkdir_p(@dir)
        @path = File.join(@dir, EVENT_FILE)
        @run_id = "run-#{Time.now.utc.strftime("%Y%m%dT%H%M%S")}-#{SecureRandom.hex(3)}"
        @mutex = Mutex.new
        @seq = 0
        File.write(@path, "") if reset
      end

      def record(phase:, kind:, **payload)
        event = nil
        @mutex.synchronize do
          @seq += 1
          event = {
            seq: @seq,
            at: InstanceAudit.iso_time,
            run_id: @run_id,
            phase: phase,
            kind: kind
          }.merge(payload)
          File.open(@path, "a") do |file|
            file.flock(File::LOCK_EX)
            file.puts(JSON.generate(event))
            file.flush
          end
        end
        event
      end

      def write_json(name, data)
        File.write(File.join(@dir, name), JSON.pretty_generate(data))
        File.join(@dir, name)
      end

      def events
        self.class.read_events(@dir)
      end

      def self.read_events(dir)
        path = File.join(File.expand_path(dir), EVENT_FILE)
        return [] unless File.file?(path)

        File.readlines(path, chomp: true).filter_map do |line|
          next if line.strip.empty?

          JSON.parse(line)
        rescue JSON::ParserError
          nil
        end
      end
    end

    # Read-only view over persisted evidence. It needs no live SDK instance,
    # so it works from a separate process after the audited instance is gone.
    class EvidenceReader
      attr_reader :dir

      def initialize(dir)
        @dir = File.expand_path(dir)
      end

      def events
        EvidenceLedger.read_events(@dir)
      end

      def read_json(name)
        path = File.join(@dir, name)
        return nil unless File.file?(path)

        JSON.parse(File.read(path))
      rescue JSON::ParserError
        nil
      end

      def handover_report
        read_json("handover.json")
      end

      def config_evidence
        read_json("config-evidence.json")
      end

      def hook_evidence
        read_json("hook-evidence.json")
      end

      def files
        return [] unless Dir.exist?(@dir)

        Dir.children(@dir).sort.map { |name| File.join(@dir, name) }
      end

      def summary
        events = self.events
        {
          dir: @dir,
          event_count: events.size,
          phases: events.map { |event| event["phase"] }.compact.uniq,
          kinds: events.group_by { |event| event["kind"] }.transform_values(&:size),
          has_handover: File.file?(File.join(@dir, "handover.json")),
          readable: !events.empty?
        }
      end
    end

    # Evaluation hook that records every stage tagged with the identity of the
    # instance it was registered on. Two instances may share the hook label;
    # the hook object token and instance UUID keep the runs apart.
    class RecordingHook
      include OpenFeature::SDK::Hooks::Hook

      attr_reader :label, :identity, :entries
      attr_accessor :phase, :ledger

      def initialize(label:, identity:, ledger: nil, phase: "evaluation")
        @label = label
        @identity = identity
        @ledger = ledger
        @phase = phase
        @entries = []
        @mutex = Mutex.new
      end

      def token
        InstanceAudit.token("hook", self)
      end

      def stage_counts
        @entries.group_by { |entry| entry[:stage] }.transform_values(&:size)
      end

      def before(hook_context:, hints:)
        record_stage("before", hook_context)
        nil
      end

      def after(hook_context:, evaluation_details:, hints:)
        record_stage("after", hook_context,
          value: evaluation_details&.value,
          reason: evaluation_details&.reason,
          error_code: evaluation_details&.error_code)
        nil
      end

      def error(hook_context:, exception:, hints:)
        record_stage("error", hook_context,
          error_class: exception.class.name,
          error_message: exception.message.to_s[0, 300])
        nil
      end

      def finally(hook_context:, evaluation_details:, hints:)
        record_stage("finally", hook_context,
          value: evaluation_details&.value,
          reason: evaluation_details&.reason)
        nil
      end

      private

      def record_stage(stage, hook_context, extra = {})
        context = hook_context.evaluation_context
        entry = {
          at: InstanceAudit.iso_time,
          stage: stage,
          hook_label: @label,
          hook_token: token,
          instance_uuid: @identity.instance_uuid,
          role: @identity.role,
          api_token: @identity.api_token,
          configuration_token: @identity.configuration_token,
          provider_token: @identity.provider_token,
          flag_key: hook_context.flag_key,
          flag_type: hook_context.flag_value_type,
          targeting_key: context&.targeting_key,
          context_fields: context&.fields&.slice("tenant", "region", "source", "layer")
        }.merge(extra)

        @mutex.synchronize { @entries << entry }
        @ledger&.record(phase: @phase, kind: "hook_stage", entry: entry)
        entry
      end
    end

    # Event handler for provider lifecycle and configuration-publication
    # events. Records which instance's provider published which changed flags.
    class PublishRecorder
      attr_reader :identity, :event_type, :entries
      attr_accessor :phase

      def initialize(identity:, event_type:, ledger: nil, phase: "publish")
        @identity = identity
        @event_type = event_type
        @ledger = ledger
        @phase = phase
        @entries = []
        @mutex = Mutex.new
      end

      def call(event_details)
        details = event_details || {}
        entry = {
          at: InstanceAudit.iso_time,
          event_type: @event_type,
          role: @identity.role,
          instance_uuid: @identity.instance_uuid,
          api_token: @identity.api_token,
          configuration_token: @identity.configuration_token,
          provider_token: @identity.provider_token,
          provider_name: details[:provider_name],
          flags_changed: Array(details[:flags_changed]).map(&:to_s),
          error_code: details[:error_code],
          message: details[:message]
        }.compact

        @mutex.synchronize { @entries << entry }
        @ledger&.record(phase: @phase, kind: "provider_event", entry: entry)
        entry
      end
    end

    # Local same-named provider for the drill. The metadata name is identical
    # across the global and isolated sets; the flag values differ so a
    # misrouted client is visible in the actual switch state. Init and shutdown
    # calls are tracked as lifecycle evidence, and publish! emits a real
    # PROVIDER_CONFIGURATION_CHANGED event through the SDK bus.
    class AuditProvider < OpenFeature::SDK::Provider::InMemoryProvider
      attr_reader :audit_name, :scope_prefix, :init_count, :shutdown_count, :init_contexts

      def initialize(flags:, provider_name:, scope_prefix:)
        super(flags)
        @audit_name = provider_name
        @scope_prefix = scope_prefix
        @metadata = OpenFeature::SDK::Provider::ProviderMetadata.new(name: provider_name).freeze
        @init_count = 0
        @shutdown_count = 0
        @init_contexts = []
      end

      def init(evaluation_context = nil, domain: nil)
        @init_count += 1
        @init_contexts << {
          at: InstanceAudit.iso_time,
          targeting_key: evaluation_context&.targeting_key,
          domain: domain
        }
      end

      def shutdown
        @shutdown_count += 1
      end

      def publish!(flag_key:, value:)
        add_flag(flag_key: flag_key, value: value)
      end

      def config_snapshot
        {
          provider_name: @audit_name,
          provider_token: InstanceAudit.token("prov", self),
          scope_prefix: @scope_prefix,
          init_count: @init_count,
          shutdown_count: @shutdown_count,
          init_contexts: @init_contexts,
          flags: @flags.transform_values { |value| describe_value(value) }
        }
      end

      private

      def describe_value(value)
        case value
        when Proc
          {
            kind: "callable",
            arity: value.arity,
            source_location: value.source_location&.map(&:to_s)
          }
        when OpenFeature::SDK::Provider::InMemoryProvider::Flag
          {
            kind: "variant_flag",
            default_variant: value.default_variant,
            variants: value.variants,
            disabled: value.disabled,
            has_context_evaluator: !value.context_evaluator.nil?,
            context_evaluator_source: value.context_evaluator&.source_location&.map(&:to_s)
          }
        else
          { kind: value.class.name, value: value }
        end
      end
    end

    # The small maintainer verification entry point. Given the client the
    # deployment actually hands to the security controls and the Identity the
    # wiring is supposed to use, it verifies (1) the exact provider object and
    # Configuration the client resolves, (2) context propagation end to end and
    # (3) which hook stages actually ran on the expected hook object. Returns
    # a JSON-friendly verdict; never raises for a mismatched wiring.
    module Checker
      def self.verify(client:, expected:, probes: [], hook: nil, label: "wiring-check")
        checks = []
        client_config = InstanceAudit.client_configuration(client)
        actual_provider = client.send(:resolve_provider)

        add_check(checks, "configuration_binding",
          client_config.equal?(expected.api.configuration),
          expected: expected.configuration_token,
          actual: InstanceAudit.token("cfg", client_config),
          detail: "Client's Configuration is the expected API instance's Configuration")

        add_check(checks, "provider_object_identity",
          actual_provider.equal?(expected.provider),
          expected: expected.provider_token,
          actual: InstanceAudit.token("prov", actual_provider),
          detail: "Evaluation resolves the exact provider object registered on the expected instance")

        actual_name = actual_provider.respond_to?(:metadata) ? actual_provider.metadata&.name : actual_provider.class.name
        add_check(checks, "provider_name_matches",
          actual_name == expected.provider_name,
          expected: expected.provider_name,
          actual: actual_name,
          detail: "Equal names are expected across instances and prove nothing about identity")

        state = client.provider_status
        add_check(checks, "provider_state_ready",
          state == ProviderState::READY,
          expected: ProviderState::READY,
          actual: state,
          detail: "Client reports the resolved provider state")

        hook_start = hook&.entries&.size || 0
        probe_results = run_probes(client, probes, checks)

        context_probe = probe_results.find { |probe| probe[:flag] == InstanceAudit::PROBE_FLAG && probe[:context_key] == "invocation" }
        invocation_matches = probe_results.select { |probe| probe[:context_key] == "invocation" && probe[:ok] }
        context_ok = context_probe ? context_probe[:ok] : !invocation_matches.empty?
        add_check(checks, "context_propagation", context_ok,
          expected: "a context-dependent probe echoes the supplied invocation targeting key",
          actual: context_probe ? context_probe[:observed] : invocation_matches.map { |probe| [probe[:flag], probe[:observed]] },
          detail: "Merged evaluation context reaches the provider and the hook context")

        hook_trace = verify_hook(checks, hook, expected, hook_start)

        ok = checks.all? { |check| check[:ok] }
        {
          label: label,
          ok: ok,
          verdict: ok ? "pass" : "fail",
          expected: expected.fingerprint,
          actual_binding: {
            configuration_token: InstanceAudit.token("cfg", client_config),
            provider_token: InstanceAudit.token("prov", actual_provider),
            provider_name: actual_name,
            provider_class: actual_provider.class.name,
            client_domain: client.metadata&.domain,
            provider_status: state
          },
          checks: checks,
          probes: probe_results,
          hook_trace: hook_trace
        }
      end

      def self.run_probes(client, probes, checks)
        probes.map do |probe|
          details = client.public_send(
            :"fetch_#{probe[:type]}_details",
            flag_key: probe[:flag],
            default_value: probe[:default],
            evaluation_context: probe[:context]
          )
          observed = details.value
          matched = observed == probe[:expect]
          add_check(checks, "probe:#{probe[:flag]}", matched,
            expected: probe[:expect],
            actual: observed,
            reason: details.reason,
            error_code: details.error_code)
          {
            flag: probe[:flag],
            type: probe[:type],
            context_key: probe[:context_key] || "invocation",
            observed: observed,
            expected: probe[:expect],
            reason: details.reason,
            error_code: details.error_code,
            ok: matched
          }
        end
      end

      def self.verify_hook(checks, hook, expected, hook_start)
        return { skipped: true } if hook.nil?

        new_entries = hook.entries.drop(hook_start)
        stages = new_entries.map { |entry| entry[:stage] }
        expected_stages = %w[before after finally]
        stages_complete = expected_stages.all? { |stage| stages.include?(stage) }
        tokens_match = new_entries.all? do |entry|
          entry[:hook_token] == hook.token && entry[:instance_uuid] == expected.instance_uuid
        end
        add_check(checks, "hook_execution",
          !new_entries.empty? && stages_complete && tokens_match,
          expected: "before/after/finally on #{hook.token} (#{expected.role})",
          actual: {
            hook_token: hook.token,
            hook_label: hook.label,
            new_entry_count: new_entries.size,
            stage_counts: stages.group_by { |stage| stage }.transform_values(&:size)
          },
          detail: "The expected hook object must have recorded this check's evaluations")
        {
          hook_token: hook.token,
          hook_label: hook.label,
          new_entry_count: new_entries.size,
          stage_counts: stages.group_by { |stage| stage }.transform_values(&:size),
          entries: new_entries
        }
      end

      def self.add_check(checks, name, ok, expected:, actual:, detail: nil, **extra)
        check = { name: name, ok: !ok.nil? && ok != false, expected: expected, actual: actual, detail: detail }
        check.merge!(extra)
        checks << check
      end
    end

    # Renders the handover report (symbol-keyed in-process or string-keyed
    # from handover.json) as Chinese Markdown for maintainers.
    module Handover
      module_function

      def render(report)
        data = stringify(report)
        lines = []
        lines << "# 隔离 SDK 实例安全控制 · 移交核对报告"
        lines << ""
        lines << "- 套件版本：`#{data["kit_version"] || InstanceAudit::KIT_VERSION}`　报告格式：v#{data["schema_version"]}"
        lines << "- 生成时间（UTC）：#{data["generated_at"]}"
        lines << "- 演练探针 targeting key：`#{data["probe_targeting_key"]}`"
        lines << "- 核对结论：**#{data["success"] ? "PASS：全部断言通过，部署接到指定实例" : "FAIL：存在未通过断言，见下表"}**"
        names = data["names"] || {}
        lines << "- 同名约定（不能作为身份依据）：provider 名 `#{names["provider"]}`、配置名 `#{names["config"]}`、钩子标签 `#{names["hook"]}`"
        lines << ""

        render_assertions(lines, data)
        render_identities(lines, data)
        render_flag_comparison(lines, data)
        render_miswire(lines, data)
        render_hooks(lines, data)
        render_publish(lines, data)
        render_shutdown_view(lines, data)
        render_rebuild(lines, data)
        render_evidence_guide(lines, data)

        lines.join("\n") + "\n"
      end

      def stringify(value)
        case value
        when Hash
          value.each_with_object({}) { |(key, val), acc| acc[key.to_s] = stringify(val) }
        when Array
          value.map { |item| stringify(item) }
        else
          value
        end
      end

      def table(lines, headers, rows)
        lines << "| #{headers.join(" | ")} |"
        lines << "| #{headers.map { "---" }.join(" | ")} |"
        rows.each do |row|
          lines << "| #{row.map { |cell| format_cell(cell) }.join(" | ")} |"
        end
        lines << ""
      end

      def format_cell(value)
        text = case value
               when nil then "—"
               when Hash, Array then JSON.generate(value)
               else value.to_s
               end
        text.gsub("|", "\\|").gsub("\n", " ")
      end

      def render_assertions(lines, data)
        lines << "## 1. 断言清单（交接验收项）"
        lines << ""
        rows = (data["assertions"] || []).map { |assertion| [assertion["ok"] ? "✅" : "❌", assertion["name"], assertion["detail"]] }
        table(lines, ["结果", "断言", "细节"], rows)
      end

      def render_identities(lines, data)
        lines << "## 2. 真正使用的实例：身份指纹对照"
        lines << ""
        lines << "名称全部相同，但对象令牌（object identity）与运行 UUID 各不相同；核对以令牌为准。"
        lines << ""
        rows = (data["identities"] || {}).map do |key, identity|
          [key, identity["role"], identity["instance_uuid"], identity["api_token"],
           identity["configuration_token"], identity["provider_token"], identity["provider_name"], identity["config_name"]]
        end
        table(lines, ["代际", "角色", "instance_uuid", "API 令牌", "Configuration 令牌", "Provider 令牌", "provider 名", "config 名"], rows)
      end

      def render_flag_comparison(lines, data)
        lines << "## 3. 实际开关与配置证据比较"
        lines << ""
        rows = (data.dig("comparison", "flag_comparison") || []).map do |row|
          [row["phase"], row["client"], row["routed_instance"], row["enforcement"],
           row["scope"], row["release_notes"], row["verdict"]]
        end
        table(lines, ["阶段", "客户端", "实际路由实例", "security_enforcement", "security_scope", "release_notes", "判定"], rows)
      end

      def render_miswire(lines, data)
        miswire = data.dig("phases", "03-deliberate-wrong-client", "miswire_evidence")
        return unless miswire

        lines << "## 4. 故意误连检测（同名对象接错实例）"
        lines << ""
        lines << "- 演练动作：#{miswire["scenario"]}"
        lines << "- 期望实例：`#{miswire.dig("expected_identity", "instance_uuid")}`（#{miswire.dig("expected_identity", "role")}）"
        lines << "- 客户端实际 Configuration：`#{miswire["observed_binding"]&.dig("configuration_token")}`"
        lines << "- 客户端实际 Provider：`#{miswire["observed_binding"]&.dig("provider_token")}`，provider 名仍为 `#{miswire["observed_binding"]&.dig("provider_name")}`"
        lines << "- 误连时实测 `security_enforcement = #{miswire["wrong_observed_values"]&.dig("security_enforcement")}`（隔离实例期望值为 `#{miswire["correct_expected_values"]&.dig("security_enforcement")}`）——同名 provider 输出看似合理，但安全开关实际取自全局实例。"
        lines << "- 该客户端在其真正属主（`#{miswire["diagnosed_owner"]}`）上自检结果：`#{miswire["diagnosed_owner_ok"] ? "PASS（客户端本身健康，只是接错实例）" : "FAIL"}`"
        lines << ""
        mismatch_rows = (miswire["mismatch_checks"] || []).map { |check| [check["name"], format_cell(check["expected"]), format_cell(check["actual"])] }
        table(lines, ["失配检查", "期望", "实际"], mismatch_rows)
      end

      def render_hooks(lines, data)
        lines << "## 5. 实际跑过的钩子"
        lines << ""
        hooks = data["hook_evidence"]&.dig("hooks") || {}
        rows = hooks.map do |key, hook|
          counts = (hook["stage_counts"] || {}).map { |stage, count| "#{stage}=#{count}" }.join(", ")
          [key, hook["label"], hook["token"], hook.dig("identity", "role"), hook.dig("identity", "instance_uuid"), counts, hook["entries"]&.size]
        end
        table(lines, ["注册表键", "钩子标签（同名）", "钩子对象令牌", "所属角色", "instance_uuid", "阶段计数", "记录条数"], rows)

        sample = hooks.values.flat_map { |hook| hook["entries"] || [] }.select { |entry| entry["stage"] == "before" }.last(6)
        if sample.any?
          lines << "最近的 before 钩子记录（含上下文传播到钩子内的 targeting key）："
          lines << ""
          sample_rows = sample.map { |entry| [entry["role"], entry["hook_token"], entry["flag_key"], entry["targeting_key"]] }
          table(lines, ["实例角色", "钩子令牌", "flag", "钩子内 targeting_key"], sample_rows)
        end
      end

      def render_publish(lines, data)
        lines << "## 6. 发布钩子（provider 生命周期 / 配置发布事件）"
        lines << ""
        recorders = data["hook_evidence"]&.dig("publish_recorders") || {}
        entries = recorders.values.flat_map { |recorder| recorder["entries"] || [] }
        rows = entries.map { |entry| [entry["at"], entry["role"], entry["event_type"], entry["provider_name"], (entry["flags_changed"] || []).join(","), entry["instance_uuid"]] }
        table(lines, ["时间(UTC)", "实例角色", "事件", "provider 名", "变更 flags", "instance_uuid"], rows)
      end

      def render_shutdown_view(lines, data)
        phase = data.dig("phases", "04-shutdown-isolated-v1")
        return unless phase

        stale = phase["stale_view"] || {}
        reread = phase["reread"] || {}
        global_after = phase["global_after"] || {}

        lines << "## 7. 关闭原隔离实例后的查看结果"
        lines << ""
        lines << "- 原隔离实例 `#{phase.dig("identity", "instance_uuid")}` 已执行 `API#shutdown`；provider `shutdown` 调用次数：#{stale["provider_shutdown_count"]}"
        lines << "- 旧安全客户端（关闭前构建的句柄）状态：`#{stale["provider_status"]}`；解析到兜底 provider：`#{stale["fallback_provider_name"]}`"
        lines << "- 旧客户端实测开关：`security_enforcement = #{stale.dig("enforcement", "value")}`（reason=`#{stale.dig("enforcement", "reason")}`，使用调用方默认值）；`security_scope = #{stale.dig("scope", "value")}`（reason=`#{stale.dig("scope", "reason")}`）"
        lines << "- 原钩子对象内存记录数保持 #{stale["iso_hook_entries_count"]}（关闭后不再有新钩子运行；配置中的钩子数组已清空：#{stale["api_hooks_count_after_shutdown"]} 个）"
        lines << ""
        lines << "磁盘证据复读（不依赖任何存活 SDK 实例）：事件 #{reread.dig("summary", "event_count")} 条；v1 身份事件在账本中：#{reread["v1_identity_in_ledger"] ? "是" : "否"}；v1 钩子阶段记录 #{reread["v1_hook_stages_in_ledger"]} 条；config-evidence 可读：#{reread["config_evidence_readable"] ? "是" : "否"}。"
        lines << ""
        lines << "- 其他实例继续工作：全局实例关闭隔离后自检 `#{global_after["check_ok"] ? "PASS" : "FAIL"}`，`security_enforcement = #{global_after["enforcement"]}`；关闭后的全局发布事件 `#{global_after.dig("publish_event", "event_type")}` 变更 `#{(global_after.dig("publish_event", "flags_changed") || []).join(",")}`；隔离 v1 录制器条目冻结在 #{global_after["iso_recorder_entries_after"]} 条（关闭前 #{global_after["iso_recorder_entries_before"]} 条，#{global_after["iso_recorder_entries_frozen"] ? "未增长" : "异常增长"}）。"
        lines << ""
      end

      def render_rebuild(lines, data)
        generation = data.dig("phases", "05-rebuild-isolated", "generation_comparison")
        return unless generation

        lines << "## 8. 关闭后重建对照（新实例不继承旧活状态）"
        lines << ""
        rows = [
          ["instance_uuid", generation.dig("v1", "instance_uuid"), generation.dig("v2", "instance_uuid")],
          ["API 令牌", generation.dig("v1", "api_token"), generation.dig("v2", "api_token")],
          ["Configuration 令牌", generation.dig("v1", "configuration_token"), generation.dig("v2", "configuration_token")],
          ["Provider 令牌", generation.dig("v1", "provider_token"), generation.dig("v2", "provider_token")],
          ["钩子令牌", generation.dig("v1", "hook_token"), generation.dig("v2", "hook_token")],
          ["provider/config 名称相同", generation["same_names"]&.dig("provider_name").to_s, generation["same_names"]&.dig("config_name").to_s]
        ]
        table(lines, ["身份轴", "原隔离实例 v1（已关闭，证据留存）", "重建实例 v2（当前运行）"], rows)
        lines << "- 全部令牌不同：**#{generation["all_tokens_differ"] ? "是" : "否"}**；v2 钩子条目 #{generation["v2_hook_entries"]} 条，其中继承自 v1 钩子对象的条目：#{generation["v2_inherited_entries"]}。"
        lines << "- 说明：#{generation["note"]}"
        lines << ""
      end

      def render_evidence_guide(lines, data)
        lines << "## 9. 证据文件与复现入口"
        lines << ""
        lines << "```sh"
        lines << "# 运行完整双实例同名演练并生成交接材料（默认写入 tmp/isolated-instance-audit/）"
        lines << "ruby examples/isolated_instance_audit.rb drill"
        lines << ""
        lines << "# 关闭演练进程后，在新进程里只读查看历史证据（核对入口的只读视图）"
        lines << "ruby examples/isolated_instance_audit.rb report"
        lines << ""
        lines << "# 维护者核对入口自检（正确接线的最小通过演示）"
        lines << "ruby examples/isolated_instance_audit.rb check"
        lines << "```"
        lines << ""
        files = data["evidence_files"] || []
        if files.any?
          lines << "本次产物："
          lines << ""
          files.each { |file| lines << "- `#{file}`" }
          lines << ""
        end
        lines << "维护者在部署代码中的核对方式：把实际下发给安全控制的 client 与接线时保存的 `InstanceIdentity` 交给 `OpenFeature::SDK::InstanceAudit::Checker.verify`，检查 `configuration_binding`、`provider_object_identity`、`context_propagation` 与 `hook_execution` 四项；任一失败即说明接到了错误实例，名称相同不能作为通过依据。"
        lines << ""
      end
    end

    # End-to-end scripted drill: two same-named local object sets, a deliberate
    # misrouted client, shutdown of the original isolated instance, evidence
    # reread, global-continuity check and a fresh rebuild. Produces the handover
    # report and an explicit success flag used by the CLI exit code.
    class Drill
      PHASE_SETUP = "01-setup"
      PHASE_CORRECT = "02-correct-wiring"
      PHASE_WRONG = "03-deliberate-wrong-client"
      PHASE_SHUTDOWN = "04-shutdown-isolated-v1"
      PHASE_REBUILD = "05-rebuild-isolated"

      attr_reader :dir, :probe_key, :ledger, :report, :identities, :hooks, :recorders, :clients, :checks

      def initialize(dir: InstanceAudit::DEFAULT_EVIDENCE_DIR, probe_key: "maint-drill-001")
        @dir = File.expand_path(dir)
        @probe_key = probe_key
        @ledger = EvidenceLedger.new(@dir, reset: true)
        @identities = {}
        @hooks = {}
        @recorders = {}
        @clients = {}
        @checks = {}
        @assertions = []
        @report = {
          schema_version: InstanceAudit::SCHEMA_VERSION,
          kit_version: InstanceAudit::KIT_VERSION,
          generated_at: InstanceAudit.iso_time,
          probe_targeting_key: @probe_key,
          success: false,
          names: {
            provider: InstanceAudit::SAME_PROVIDER_NAME,
            config: InstanceAudit::SAME_CONFIG_NAME,
            hook: InstanceAudit::SAME_HOOK_LABEL
          },
          assertions: [],
          identities: {},
          phases: {},
          evidence_files: []
        }
      end

      def run
        run_setup
        run_correct_wiring
        run_deliberate_miswire
        run_shutdown_and_reread
        run_rebuild
        finalize_report
        @report
      end

      # Shuts every live API the drill created. The CLI process exits right
      # after run; in-process spec callers use this to reset the singletons.
      def cleanup!
        @identities.each_value do |identity|
          identity.api.shutdown
        rescue *RECOVERABLE_ERRORS
          nil
        end
      end

      private

      def run_setup
        @ledger.record(phase: PHASE_SETUP, kind: "drill_start",
          probe_targeting_key: @probe_key,
          names: {
            provider: InstanceAudit::SAME_PROVIDER_NAME,
            config: InstanceAudit::SAME_CONFIG_NAME,
            hook: InstanceAudit::SAME_HOOK_LABEL
          },
          ruby: RUBY_VERSION,
          sdk_version: OpenFeature::SDK::VERSION)

        global_api = OpenFeature::SDK::API.instance
        global_api.shutdown
        global_api.set_transaction_context_propagator(ThreadLocalTransactionContextPropagator.new)
        global_api.configure do |config|
          config.evaluation_context = EvaluationContext.new(tenant: "backend-platform", layer: "global-api")
        end

        isolated_api = Isolated.create_api
        isolated_api.set_transaction_context_propagator(ThreadLocalTransactionContextPropagator.new)
        isolated_api.configure do |config|
          config.evaluation_context = EvaluationContext.new(tenant: "security-platform", layer: "isolated-api")
        end

        global_provider = AuditProvider.new(
          flags: global_flags(prefix: "global"),
          provider_name: InstanceAudit::SAME_PROVIDER_NAME,
          scope_prefix: "global"
        )
        isolated_v1_provider = AuditProvider.new(
          flags: isolated_v1_flags(prefix: "isolated-v1"),
          provider_name: InstanceAudit::SAME_PROVIDER_NAME,
          scope_prefix: "isolated-v1"
        )

        @identities[:global] = InstanceIdentity.new(
          role: "global-backend",
          config_name: InstanceAudit::SAME_CONFIG_NAME,
          api: global_api,
          provider: global_provider,
          scope_prefix: "global"
        )
        @identities[:isolated_v1] = InstanceIdentity.new(
          role: "security-isolated-v1",
          config_name: InstanceAudit::SAME_CONFIG_NAME,
          api: isolated_api,
          provider: isolated_v1_provider,
          scope_prefix: "isolated-v1"
        )

        @hooks[:global] = RecordingHook.new(
          label: InstanceAudit::SAME_HOOK_LABEL, identity: @identities[:global],
          ledger: @ledger, phase: PHASE_CORRECT)
        @hooks[:isolated_v1] = RecordingHook.new(
          label: InstanceAudit::SAME_HOOK_LABEL, identity: @identities[:isolated_v1],
          ledger: @ledger, phase: PHASE_CORRECT)
        global_api.add_hooks(@hooks[:global])
        isolated_api.add_hooks(@hooks[:isolated_v1])

        attach_recorders(:global, global_api, @identities[:global], PHASE_SETUP)
        attach_recorders(:isolated_v1, isolated_api, @identities[:isolated_v1], PHASE_SETUP)

        global_api.set_provider_and_wait(global_provider)
        isolated_api.set_provider_and_wait(isolated_v1_provider)

        global_api.set_transaction_context(EvaluationContext.new(targeting_key: "tx-global-backend"))
        isolated_api.set_transaction_context(EvaluationContext.new(targeting_key: "tx-security-isolated-v1"))

        global_provider.publish!(flag_key: InstanceAudit::ROLLOUT_FLAG, value: "global-rollout-2026-11")
        isolated_v1_provider.publish!(flag_key: InstanceAudit::ROLLOUT_FLAG, value: "security-rollout-v1-2026-12")

        config_evidence = {
          generated_at: InstanceAudit.iso_time,
          same_names: @report[:names] || {
            provider: InstanceAudit::SAME_PROVIDER_NAME,
            config: InstanceAudit::SAME_CONFIG_NAME,
            hook: InstanceAudit::SAME_HOOK_LABEL
          },
          instances: @identities.to_h do |key, identity|
            [key.to_s, { identity: identity.fingerprint, provider_config: identity.provider.config_snapshot }]
          end
        }
        @ledger.write_json("config-evidence.json", config_evidence)

        @report[:identities][:global] = @identities[:global].fingerprint
        @report[:identities][:isolated_v1] = @identities[:isolated_v1].fingerprint
        @report[:phases][PHASE_SETUP] = {
          summary: "Two same-named local object sets: the pre-existing global instance and the isolated security instance.",
          global: {
            identity: @identities[:global].fingerprint,
            provider_init: global_provider.init_contexts,
            provider_shutdown_count: global_provider.shutdown_count
          },
          isolated_v1: {
            identity: @identities[:isolated_v1].fingerprint,
            provider_init: isolated_v1_provider.init_contexts,
            provider_shutdown_count: isolated_v1_provider.shutdown_count
          }
        }

        assert("同名两套对象的身份令牌全部不同", identity_collision?)
      end

      def run_correct_wiring
        @hooks[:global].phase = PHASE_CORRECT
        @hooks[:isolated_v1].phase = PHASE_CORRECT

        @clients[:global] = @identities[:global].api.build_client(domain: "backend-default")
        @clients[:security_v1] = @identities[:isolated_v1].api.build_client(domain: "security-controls")

        @checks[:global_correct] = Checker.verify(
          client: @clients[:global],
          expected: @identities[:global],
          probes: probes_for(prefix: "global", enforcement: false,
            release_notes: "global-legacy-config", transaction_key: "tx-global-backend"),
          hook: @hooks[:global],
          label: "backend client -> global instance")

        @checks[:security_v1_correct] = Checker.verify(
          client: @clients[:security_v1],
          expected: @identities[:isolated_v1],
          probes: probes_for(prefix: "isolated-v1", enforcement: true,
            release_notes: "security-control-live-v1", transaction_key: "tx-security-isolated-v1"),
          hook: @hooks[:isolated_v1],
          label: "security client -> isolated-v1 instance")

        @ledger.record(phase: PHASE_CORRECT, kind: "check_result", check: @checks[:global_correct])
        @ledger.record(phase: PHASE_CORRECT, kind: "check_result", check: @checks[:security_v1_correct])
        @ledger.write_json("phase-02-correct-wiring.json",
          { global: @checks[:global_correct], security_v1: @checks[:security_v1_correct] })

        @report[:phases][PHASE_CORRECT] = {
          global_check: @checks[:global_correct],
          security_check: @checks[:security_v1_correct]
        }

        assert("正确接线：安全客户端核对到 isolated-v1 的 provider/上下文/钩子", @checks[:security_v1_correct][:ok])
        assert("正确接线：后台全局客户端核对到 global 实例", @checks[:global_correct][:ok])
      end

      def run_deliberate_miswire
        @hooks[:global].phase = PHASE_WRONG
        @hooks[:isolated_v1].phase = PHASE_WRONG

        # The deliberate mistake: the client branded as the security controls
        # client is built from the global singleton, exactly what a careless
        # `OpenFeature::SDK.build_client` call would wire.
        @clients[:misbound_security] = OpenFeature::SDK.build_client(domain: "security-controls")

        @checks[:misbound_expected_iso] = Checker.verify(
          client: @clients[:misbound_security],
          expected: @identities[:isolated_v1],
          probes: probes_for(prefix: "isolated-v1", enforcement: true,
            release_notes: "security-control-live-v1", transaction_key: "tx-security-isolated-v1"),
          hook: @hooks[:isolated_v1],
          label: "MISWIRED security client built from the global singleton, expected isolated-v1")

        @checks[:misbound_diagnosed_global] = Checker.verify(
          client: @clients[:misbound_security],
          expected: @identities[:global],
          probes: probes_for(prefix: "global", enforcement: false,
            release_notes: "global-legacy-config", transaction_key: "tx-global-backend"),
          hook: @hooks[:global],
          label: "misbound client diagnosed against its actual owner (global)")

        wrong = @checks[:misbound_expected_iso]
        diagnosed = @checks[:misbound_diagnosed_global]
        mismatch_checks = wrong[:checks].reject { |check| check[:ok] }.map do |check|
          { name: check[:name], expected: check[:expected], actual: check[:actual], detail: check[:detail] }
        end

        miswire_evidence = {
          deliberate: true,
          scenario: "The security-controls client was constructed with OpenFeature::SDK.build_client " \
                    "(the global API singleton) instead of the handle from Isolated.create_api.",
          expected_identity: @identities[:isolated_v1].fingerprint,
          observed_binding: wrong[:actual_binding],
          mismatch_checks: mismatch_checks,
          wrong_observed_values: values_for(wrong),
          correct_expected_values: {
            InstanceAudit::ENFORCEMENT_FLAG => true,
            InstanceAudit::SCOPE_FLAG => "isolated-v1:#{@probe_key}",
            InstanceAudit::RELEASE_NOTES_FLAG => "security-control-live-v1"
          },
          diagnosed_owner: diagnosed[:expected][:role],
          diagnosed_owner_ok: diagnosed[:ok],
          isolated_v1_hook_new_entries_during_miswire: wrong[:hook_trace][:new_entry_count],
          global_hook_total_entries: @hooks[:global].entries.size,
          global_hook_last_stage_flags: @hooks[:global].entries.last(10).map { |entry| [entry[:flag_key], entry[:stage], entry[:instance_uuid]] }
        }

        @ledger.record(phase: PHASE_WRONG, kind: "deliberate_miswire", evidence: miswire_evidence)
        @ledger.write_json("phase-03-deliberate-wrong-client.json", {
          miswire: miswire_evidence,
          check_against_expected: wrong,
          check_against_actual_owner: diagnosed
        })
        @report[:phases][PHASE_WRONG] = { miswire_evidence: miswire_evidence }

        binding_failed = mismatch_checks.any? { |check| check[:name] == "configuration_binding" }
        provider_failed = mismatch_checks.any? { |check| check[:name] == "provider_object_identity" }
        enforcement_wrong = values_for(wrong)[InstanceAudit::ENFORCEMENT_FLAG] == false
        assert("误连被核对入口检出（Configuration 与 Provider 身份均不匹配）",
          !wrong[:ok] && binding_failed && provider_failed)
        assert("误连实测开关取到全局值 security_enforcement=false", enforcement_wrong)
        assert("误连客户端在其真正属主上健康（同名输出看似合理）", diagnosed[:ok])
        assert("期望的隔离钩子没有为误连客户端运行",
          wrong[:hook_trace][:new_entry_count] == 0)
      end

      def run_shutdown_and_reread
        phase_data = {}
        isolated = @identities[:isolated_v1]
        iso_api = isolated.api
        iso_provider = isolated.provider
        stale_client = @clients[:security_v1]

        iso_hook_entries_before = @hooks[:isolated_v1].entries.size
        iso_recorder_entries_before = @recorders["isolated_v1:#{ProviderEvent::PROVIDER_CONFIGURATION_CHANGED}"].entries.size

        @ledger.record(phase: PHASE_SHUTDOWN, kind: "instance_shutdown",
          identity: isolated.fingerprint,
          hook_entries_retained_in_memory: iso_hook_entries_before,
          recorder_entries_retained: iso_recorder_entries_before)

        iso_api.shutdown

        enforcement_details = stale_client.fetch_boolean_details(
          flag_key: InstanceAudit::ENFORCEMENT_FLAG, default_value: false)
        scope_details = stale_client.fetch_string_details(
          flag_key: InstanceAudit::SCOPE_FLAG, default_value: "UNRESOLVED",
          evaluation_context: EvaluationContext.new(targeting_key: @probe_key))
        stale_view = {
          client_label: "security client built before shutdown from isolated-v1",
          configuration_token: InstanceAudit.token("cfg", InstanceAudit.client_configuration(stale_client)),
          api_provider_binding_after_shutdown: iso_api.provider,
          api_hooks_count_after_shutdown: iso_api.hooks.size,
          api_evaluation_context_after_shutdown: iso_api.evaluation_context,
          provider_status: stale_client.provider_status,
          resolved_provider_after_shutdown: stale_client.send(:resolve_provider).class.name,
          fallback_provider_name: stale_client.send(:resolve_provider).metadata.name,
          enforcement: {
            value: enforcement_details.value,
            reason: enforcement_details.reason,
            error_code: enforcement_details.error_code
          },
          scope: { value: scope_details.value, reason: scope_details.reason },
          iso_hook_entries_count: @hooks[:isolated_v1].entries.size,
          iso_hook_entries_unchanged: @hooks[:isolated_v1].entries.size == iso_hook_entries_before,
          provider_shutdown_count: iso_provider.shutdown_count
        }

        reader = EvidenceReader.new(@dir)
        events = reader.events
        reread = {
          summary: reader.summary,
          v1_identity_in_ledger: events.any? do |event|
            event.dig("identity", "instance_uuid") == isolated.instance_uuid ||
              event.dig("evidence", "expected_identity", "instance_uuid") == isolated.instance_uuid
          end,
          v1_hook_stages_in_ledger: events.count do |event|
            event["kind"] == "hook_stage" && event.dig("entry", "instance_uuid") == isolated.instance_uuid
          end,
          v1_provider_events_in_ledger: events.count do |event|
            event["kind"] == "provider_event" && event.dig("entry", "instance_uuid") == isolated.instance_uuid
          end,
          config_evidence_readable: !reader.config_evidence.nil?,
          handover_not_yet_written: !File.file?(File.join(@dir, "handover.json")),
          files: reader.files.map { |file| File.basename(file) }
        }

        @recorders["global:#{ProviderEvent::PROVIDER_CONFIGURATION_CHANGED}"].phase = PHASE_SHUTDOWN
        @hooks[:global].phase = PHASE_SHUTDOWN
        @checks[:global_after_shutdown] = Checker.verify(
          client: @clients[:global],
          expected: @identities[:global],
          probes: probes_for(prefix: "global", enforcement: false,
            release_notes: "global-legacy-config", transaction_key: "tx-global-backend"),
          hook: @hooks[:global],
          label: "global client after isolated-v1 shutdown")

        @identities[:global].provider.publish!(
          flag_key: InstanceAudit::HEARTBEAT_FLAG, value: "still-alive-after-isolated-shutdown")
        global_publish = @recorders["global:#{ProviderEvent::PROVIDER_CONFIGURATION_CHANGED}"].entries.last
        iso_change_recorder = @recorders["isolated_v1:#{ProviderEvent::PROVIDER_CONFIGURATION_CHANGED}"]

        global_after = {
          check_ok: @checks[:global_after_shutdown][:ok],
          enforcement: values_for(@checks[:global_after_shutdown])[InstanceAudit::ENFORCEMENT_FLAG],
          scope: values_for(@checks[:global_after_shutdown])[InstanceAudit::SCOPE_FLAG],
          publish_event: global_publish,
          global_hook_entries_total: @hooks[:global].entries.size,
          iso_recorder_entries_after: iso_change_recorder.entries.size,
          iso_recorder_entries_before: iso_recorder_entries_before,
          iso_recorder_entries_frozen: iso_change_recorder.entries.size == iso_recorder_entries_before
        }

        phase_data = {
          identity: isolated.fingerprint,
          stale_view: stale_view,
          reread: reread,
          global_after: global_after
        }
        @ledger.record(phase: PHASE_SHUTDOWN, kind: "shutdown_phase_result", phase_data: phase_data)
        @ledger.write_json("phase-04-shutdown.json", phase_data)
        @report[:phases][PHASE_SHUTDOWN] = phase_data

        assert("关闭后旧隔离客户端回落到 NoOp 默认值且状态 NOT_READY",
          stale_view[:provider_status] == ProviderState::NOT_READY &&
            stale_view[:enforcement][:value] == false &&
            stale_view[:enforcement][:reason] == Provider::Reason::DEFAULT &&
            stale_view[:provider_shutdown_count] == 1)
        assert("关闭隔离实例后磁盘历史证据仍可读且包含 v1 身份与钩子记录",
          reread[:summary][:readable] && reread[:v1_identity_in_ledger] &&
            reread[:v1_hook_stages_in_ledger] > 0 && reread[:config_evidence_readable])
        assert("其他实例（全局）在隔离关闭后继续工作并收到发布事件",
          global_after[:check_ok] &&
            global_after[:enforcement] == false &&
            global_after[:publish_event]&.dig(:flags_changed) == [InstanceAudit::HEARTBEAT_FLAG] &&
            global_after[:iso_recorder_entries_frozen])
      end

      def run_rebuild
        isolated_v2_api = Isolated.create_api
        isolated_v2_api.set_transaction_context_propagator(ThreadLocalTransactionContextPropagator.new)
        isolated_v2_api.configure do |config|
          config.evaluation_context = EvaluationContext.new(tenant: "security-platform", layer: "isolated-api-rebuilt")
        end

        isolated_v2_provider = AuditProvider.new(
          flags: isolated_v2_flags(prefix: "isolated-v2"),
          provider_name: InstanceAudit::SAME_PROVIDER_NAME,
          scope_prefix: "isolated-v2"
        )
        identity_v2 = InstanceIdentity.new(
          role: "security-isolated-v2",
          config_name: InstanceAudit::SAME_CONFIG_NAME,
          api: isolated_v2_api,
          provider: isolated_v2_provider,
          scope_prefix: "isolated-v2"
        )
        hook_v2 = RecordingHook.new(
          label: InstanceAudit::SAME_HOOK_LABEL, identity: identity_v2,
          ledger: @ledger, phase: PHASE_REBUILD)
        isolated_v2_api.add_hooks(hook_v2)
        attach_recorders(:isolated_v2, isolated_v2_api, identity_v2, PHASE_REBUILD)

        isolated_v2_api.set_provider_and_wait(isolated_v2_provider)
        isolated_v2_api.set_transaction_context(EvaluationContext.new(targeting_key: "tx-security-isolated-v2"))
        isolated_v2_provider.publish!(flag_key: InstanceAudit::ROLLOUT_FLAG, value: "security-rollout-v2-rebuilt")

        @clients[:security_v2] = isolated_v2_api.build_client(domain: "security-controls")
        @hooks[:isolated_v2] = hook_v2
        @identities[:isolated_v2] = identity_v2

        @checks[:security_v2_correct] = Checker.verify(
          client: @clients[:security_v2],
          expected: identity_v2,
          probes: probes_for(prefix: "isolated-v2", enforcement: true,
            release_notes: "security-control-live-v2-rebuilt", transaction_key: "tx-security-isolated-v2"),
          hook: hook_v2,
          label: "rebuilt security client -> isolated-v2 instance")

        generation = generation_comparison(
          identity_v1: @identities[:isolated_v1], identity_v2: identity_v2,
          hook_v1: @hooks[:isolated_v1], hook_v2: hook_v2)

        phase_data = {
          identity: identity_v2.fingerprint,
          check: @checks[:security_v2_correct],
          generation_comparison: generation
        }
        @ledger.record(phase: PHASE_REBUILD, kind: "check_result", check: @checks[:security_v2_correct])
        @ledger.record(phase: PHASE_REBUILD, kind: "rebuild_generation", generation: generation)
        @ledger.write_json("phase-05-rebuild.json", phase_data)
        @report[:identities][:isolated_v2] = identity_v2.fingerprint
        @report[:phases][PHASE_REBUILD] = phase_data

        assert("重建后的隔离实例核对通过", @checks[:security_v2_correct][:ok])
        assert("重建生成全新身份令牌，不继承旧实例活状态", generation[:all_tokens_differ])
        assert("重建钩子只记录自己的新运行（5 次评估 × before/after/finally）",
          hook_v2.stage_counts["before"] == 5 && hook_v2.stage_counts["after"] == 5 &&
            hook_v2.stage_counts["finally"] == 5 && generation[:v2_inherited_entries] == 0)
      end

      def finalize_report
        hook_evidence = {
          generated_at: InstanceAudit.iso_time,
          hooks: @hooks.to_h do |key, hook|
            [key.to_s, {
              label: hook.label,
              token: hook.token,
              identity: hook.identity.fingerprint,
              stage_counts: hook.stage_counts,
              entries: hook.entries
            }]
          end,
          publish_recorders: @recorders.to_h do |key, recorder|
            [key, {
              event_type: recorder.event_type,
              token: InstanceAudit.token("recorder", recorder),
              identity: recorder.identity.fingerprint,
              entries: recorder.entries
            }]
          end
        }

        @report[:hook_evidence] = hook_evidence
        @report[:comparison] = build_comparison
        @report[:assertions] = @assertions
        @report[:success] = @assertions.all? { |assertion| assertion[:ok] }
        @report[:evidence_files] = EvidenceReader.new(@dir).files.map { |file| File.basename(file) }

        @ledger.write_json("hook-evidence.json", hook_evidence)
        @ledger.write_json("comparison.json", @report[:comparison])
        @ledger.write_json("handover.json", @report)

        rendered = Handover.render(JSON.parse(JSON.generate(@report)))
        File.write(File.join(@dir, "handover.md"), rendered)

        @ledger.record(phase: "06-handover", kind: "handover_written",
          success: @report[:success],
          markdown: "handover.md",
          files: @report[:evidence_files])
      end

      def attach_recorders(key, api, identity, phase)
        [ProviderEvent::PROVIDER_READY, ProviderEvent::PROVIDER_CONFIGURATION_CHANGED].each do |event_type|
          recorder = PublishRecorder.new(
            identity: identity, event_type: event_type, ledger: @ledger, phase: phase)
          api.add_handler(event_type, recorder)
          @recorders["#{key}:#{event_type}"] = recorder
        end
      end

      def probes_for(prefix:, enforcement:, release_notes:, transaction_key:)
        invocation_context = EvaluationContext.new(
          targeting_key: @probe_key, region: "cn-north", source: "audit-drill")
        [
          {
            flag: InstanceAudit::ENFORCEMENT_FLAG, type: :boolean, default: false,
            context: invocation_context, context_key: "invocation", expect: enforcement
          },
          {
            flag: InstanceAudit::SCOPE_FLAG, type: :string, default: "UNRESOLVED",
            context: invocation_context, context_key: "invocation",
            expect: "#{prefix}:#{@probe_key}"
          },
          {
            flag: InstanceAudit::PROBE_FLAG, type: :string, default: "NO-KEY",
            context: invocation_context, context_key: "invocation", expect: @probe_key
          },
          {
            flag: InstanceAudit::RELEASE_NOTES_FLAG, type: :string, default: "unknown",
            context: nil, context_key: "static", expect: release_notes
          },
          {
            flag: InstanceAudit::PROBE_FLAG, type: :string, default: "NO-KEY",
            context: nil, context_key: "transaction", expect: transaction_key
          }
        ]
      end

      def global_flags(prefix:)
        {
          InstanceAudit::ENFORCEMENT_FLAG => false,
          InstanceAudit::RELEASE_NOTES_FLAG => "global-legacy-config",
          InstanceAudit::SCOPE_FLAG => ->(context) { "#{prefix}:#{context&.targeting_key || "no-key"}" },
          InstanceAudit::PROBE_FLAG => ->(context) { context&.targeting_key }
        }
      end

      def isolated_v1_flags(prefix:)
        {
          InstanceAudit::ENFORCEMENT_FLAG => true,
          InstanceAudit::RELEASE_NOTES_FLAG => "security-control-live-v1",
          InstanceAudit::SCOPE_FLAG => ->(context) { "#{prefix}:#{context&.targeting_key || "no-key"}" },
          InstanceAudit::PROBE_FLAG => ->(context) { context&.targeting_key }
        }
      end

      def isolated_v2_flags(prefix:)
        {
          InstanceAudit::ENFORCEMENT_FLAG => true,
          InstanceAudit::RELEASE_NOTES_FLAG => "security-control-live-v2-rebuilt",
          InstanceAudit::SCOPE_FLAG => ->(context) { "#{prefix}:#{context&.targeting_key || "no-key"}" },
          InstanceAudit::PROBE_FLAG => ->(context) { context&.targeting_key }
        }
      end

      def identity_collision?
        global = @identities[:global].fingerprint
        isolated = @identities[:isolated_v1].fingerprint
        hook_global = @hooks[:global].token
        hook_iso = @hooks[:isolated_v1].token
        name_collision = global[:provider_name] == isolated[:provider_name] &&
          global[:config_name] == isolated[:config_name] &&
          @hooks[:global].label == @hooks[:isolated_v1].label
        token_sets = [global[:api_token], global[:configuration_token], global[:provider_token], hook_global]
        other_tokens = [isolated[:api_token], isolated[:configuration_token], isolated[:provider_token], hook_iso]
        name_collision && token_sets.none? { |token| other_tokens.include?(token) }
      end

      def generation_comparison(identity_v1:, identity_v2:, hook_v1:, hook_v2:)
        axes = %i[instance_uuid api_token configuration_token provider_token]
        tokens_v1 = identity_v1.fingerprint.slice(*axes)
        tokens_v2 = identity_v2.fingerprint.slice(*axes)
        all_differ = tokens_v1.values.none? { |token| tokens_v2.values.include?(token) } &&
          hook_v1.token != hook_v2.token
        {
          same_names: {
            provider_name: identity_v1.provider_name == identity_v2.provider_name,
            config_name: identity_v1.config_name == identity_v2.config_name
          },
          v1: tokens_v1.merge(hook_token: hook_v1.token),
          v2: tokens_v2.merge(hook_token: hook_v2.token),
          all_tokens_differ: all_differ,
          v1_hook_entries: hook_v1.entries.size,
          v2_hook_entries: hook_v2.entries.size,
          v2_inherited_entries: hook_v2.entries.count { |entry| entry[:hook_token] == hook_v1.token },
          note: "Rebuild creates fresh API/Configuration/Provider/Hook objects with explicit local flags; " \
                "the ledger keeps v1 history readable, but the new instance inherits no live hook state or flag cache."
        }
      end

      def values_for(check)
        values = {}
        Array(check[:probes]).each do |probe|
          next if probe[:flag] == InstanceAudit::PROBE_FLAG && values.key?(InstanceAudit::PROBE_FLAG)

          values[probe[:flag]] = probe[:observed]
        end
        values
      end

      def build_comparison
        correct_global = @checks[:global_correct]
        correct_security = @checks[:security_v1_correct]
        wrong = @checks[:misbound_expected_iso]
        after_global = @checks[:global_after_shutdown]
        v2 = @checks[:security_v2_correct]
        stale = @report[:phases][PHASE_SHUTDOWN][:stale_view]

        [
          {
            phase: PHASE_CORRECT, client: "backend-global-client", routed_instance: "global-backend",
            **flag_values(correct_global), verdict: correct_global[:ok] ? "pass" : "fail"
          },
          {
            phase: PHASE_CORRECT, client: "security-controls-client", routed_instance: "security-isolated-v1",
            **flag_values(correct_security), verdict: correct_security[:ok] ? "pass" : "fail"
          },
          {
            phase: PHASE_WRONG, client: "security-controls-client (built via OpenFeature::SDK)",
            routed_instance: "#{wrong[:actual_binding][:provider_class]} / #{wrong[:actual_binding][:configuration_token]} (WRONG)",
            **flag_values(wrong), verdict: "identity-mismatch-detected"
          },
          {
            phase: PHASE_SHUTDOWN, client: "security-controls old handle",
            routed_instance: "none (NoOp fallback)",
            enforcement: stale[:enforcement][:value],
            scope: stale[:scope][:value],
            release_notes: "unknown",
            status: stale[:provider_status],
            verdict: "default-value-view"
          },
          {
            phase: PHASE_SHUTDOWN, client: "backend-global-client", routed_instance: "global-backend",
            **flag_values(after_global), verdict: after_global[:ok] ? "pass" : "fail"
          },
          {
            phase: PHASE_REBUILD, client: "security-controls-client rebuilt", routed_instance: "security-isolated-v2",
            **flag_values(v2), verdict: v2[:ok] ? "pass" : "fail"
          }
        ].then do |rows|
          {
            identity_collision: {
              provider_name: InstanceAudit::SAME_PROVIDER_NAME,
              config_name: InstanceAudit::SAME_CONFIG_NAME,
              hook_label: InstanceAudit::SAME_HOOK_LABEL,
              names_identical: true,
              identities: @identities.to_h { |key, identity| [key.to_s, identity.fingerprint] }
            },
            flag_comparison: rows,
            post_failure_view: @report[:phases][PHASE_SHUTDOWN],
            generation: @report[:phases][PHASE_REBUILD][:generation_comparison]
          }
        end
      end

      def flag_values(check)
        values = values_for(check)
        {
          enforcement: values[InstanceAudit::ENFORCEMENT_FLAG],
          scope: values[InstanceAudit::SCOPE_FLAG],
          release_notes: values[InstanceAudit::RELEASE_NOTES_FLAG]
        }
      end

      def assert(name, ok, detail = nil)
        assertion = { name: name, ok: !ok.nil? && ok != false, detail: detail }
        @assertions << assertion
        @ledger.record(phase: "assertions", kind: "assertion", assertion: assertion)
        assertion
      end
    end
  end
end
