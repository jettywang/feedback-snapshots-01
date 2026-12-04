# frozen_string_literal: true

require "open3"
require "tmpdir"
require "fileutils"

require_relative "../../../lib/open_feature/sdk/instance_audit"

RSpec.describe OpenFeature::SDK::InstanceAudit do
  SDK = OpenFeature::SDK
  Audit = SDK::InstanceAudit

  let(:evidence_dir) { File.join(Dir.mktmpdir("of-audit-spec-"), "evidence") }

  before do
    SDK::API.instance.shutdown
  end

  after do
    SDK::API.instance.shutdown
    FileUtils.remove_entry(File.dirname(evidence_dir)) rescue nil
  end

  def same_name_provider(flags, prefix:, name: Audit::SAME_PROVIDER_NAME)
    SDK::AuditProvider.new(flags: flags, provider_name: name, scope_prefix: prefix)
  end

  def context(key)
    SDK::EvaluationContext.new(targeting_key: key, region: "cn-north")
  end

  describe "identity fingerprints" do
    it "distinguishes two same-named APIs, configurations and providers" do
      global_api = SDK::API.instance
      isolated_api = SDK::Isolated.create_api
      global_provider = same_name_provider({ "f" => false }, prefix: "global")
      isolated_provider = same_name_provider({ "f" => true }, prefix: "isolated")

      global_id = SDK::InstanceIdentity.new(
        role: "global", config_name: Audit::SAME_CONFIG_NAME, api: global_api,
        provider: global_provider, scope_prefix: "global")
      isolated_id = SDK::InstanceIdentity.new(
        role: "isolated", config_name: Audit::SAME_CONFIG_NAME, api: isolated_api,
        provider: isolated_provider, scope_prefix: "isolated")

      expect(global_id.provider_name).to eq(isolated_id.provider_name)
      expect(global_id.config_name).to eq(isolated_id.config_name)
      expect(global_id.api_token).not_to eq(isolated_id.api_token)
      expect(global_id.configuration_token).not_to eq(isolated_id.configuration_token)
      expect(global_id.provider_token).not_to eq(isolated_id.provider_token)
      expect(global_id.instance_uuid).not_to eq(isolated_id.instance_uuid)
    ensure
      isolated_api&.shutdown
    end
  end

  describe SDK::Checker do
    let(:api) { SDK::Isolated.create_api }
    let(:provider) do
      same_name_provider({
        Audit::ENFORCEMENT_FLAG => true,
        Audit::PROBE_FLAG => ->(ctx) { ctx&.targeting_key }
      }, prefix: "security")
    end
    let(:identity) do
      SDK::InstanceIdentity.new(
        role: "security-isolated", config_name: Audit::SAME_CONFIG_NAME,
        api: api, provider: provider, scope_prefix: "security")
    end
    let(:hook) { SDK::RecordingHook.new(label: Audit::SAME_HOOK_LABEL, identity: identity) }

    after { api.shutdown }

    it "passes provider binding, context propagation and hook execution for the correct client" do
      api.add_hooks(hook)
      api.set_provider_and_wait(provider)
      client = api.build_client(domain: "security-controls")

      result = SDK::Checker.verify(
        client: client, expected: identity, hook: hook,
        probes: [
          { flag: Audit::ENFORCEMENT_FLAG, type: :boolean, default: false,
            context: context("probe-key"), context_key: "invocation", expect: true },
          { flag: Audit::PROBE_FLAG, type: :string, default: "NO-KEY",
            context: context("probe-key"), context_key: "invocation", expect: "probe-key" }
        ])

      expect(result[:ok]).to be(true)
      by_name = result[:checks].to_h { |check| [check[:name], check] }
      expect(by_name["configuration_binding"][:ok]).to be(true)
      expect(by_name["provider_object_identity"][:ok]).to be(true)
      expect(by_name["context_propagation"][:ok]).to be(true)
      expect(by_name["hook_execution"][:ok]).to be(true)
      expect(result[:hook_trace][:stage_counts]).to eq("before" => 2, "after" => 2, "finally" => 2)
      expect(hook.entries.map { |entry| entry[:targeting_key] }).to all(eq("probe-key"))
    end

    it "detects a client wired to the global twin even though names match" do
      global_api = SDK::API.instance
      global_provider = same_name_provider({
        Audit::ENFORCEMENT_FLAG => false,
        Audit::SCOPE_FLAG => ->(ctx) { "global:#{ctx&.targeting_key}" }
      }, prefix: "global")
      global_hook = SDK::RecordingHook.new(
        label: Audit::SAME_HOOK_LABEL,
        identity: SDK::InstanceIdentity.new(
          role: "global-backend", config_name: Audit::SAME_CONFIG_NAME,
          api: global_api, provider: global_provider, scope_prefix: "global"))
      global_api.add_hooks(global_hook)
      global_api.set_provider_and_wait(global_provider)

      api.add_hooks(hook)
      api.set_provider_and_wait(provider)

      misbound_client = SDK.build_client(domain: "security-controls")

      wrong = SDK::Checker.verify(
        client: misbound_client, expected: identity, hook: hook,
        probes: [
          { flag: Audit::ENFORCEMENT_FLAG, type: :boolean, default: false,
            context: context("drill-key"), context_key: "invocation", expect: true },
          { flag: Audit::SCOPE_FLAG, type: :string, default: "UNRESOLVED",
            context: context("drill-key"), context_key: "invocation", expect: "security:drill-key" }
        ])

      expect(wrong[:ok]).to be(false)
      failed = wrong[:checks].reject { |check| check[:ok] }.map { |check| check[:name] }
      expect(failed).to include("configuration_binding", "provider_object_identity")
      expect(wrong[:actual_binding][:configuration_token]).to eq(
        SDK::InstanceAudit.token("cfg", global_api.configuration))
      expect(wrong[:probes].find { |probe| probe[:flag] == Audit::ENFORCEMENT_FLAG }[:observed]).to be(false)
      expect(wrong[:hook_trace][:new_entry_count]).to eq(0)

      diagnosed = SDK::Checker.verify(
        client: misbound_client,
        expected: global_hook.identity, hook: global_hook,
        probes: [
          { flag: Audit::ENFORCEMENT_FLAG, type: :boolean, default: false,
            context: context("drill-key"), context_key: "invocation", expect: false },
          { flag: Audit::SCOPE_FLAG, type: :string, default: "UNRESOLVED",
            context: context("drill-key"), context_key: "invocation", expect: "global:drill-key" }
        ])
      expect(diagnosed[:ok]).to be(true)
    end
  end

  describe SDK::PublishRecorder do
    it "receives publication events only from its own API" do
      global_api = SDK::API.instance
      isolated_api = SDK::Isolated.create_api
      global_provider = same_name_provider({ "g" => 1 }, prefix: "global")
      isolated_provider = same_name_provider({ "i" => 1 }, prefix: "isolated")
      global_id = SDK::InstanceIdentity.new(
        role: "global", config_name: Audit::SAME_CONFIG_NAME, api: global_api,
        provider: global_provider, scope_prefix: "global")
      isolated_id = SDK::InstanceIdentity.new(
        role: "isolated", config_name: Audit::SAME_CONFIG_NAME, api: isolated_api,
        provider: isolated_provider, scope_prefix: "isolated")

      global_recorder = SDK::PublishRecorder.new(identity: global_id,
        event_type: SDK::ProviderEvent::PROVIDER_CONFIGURATION_CHANGED)
      isolated_recorder = SDK::PublishRecorder.new(identity: isolated_id,
        event_type: SDK::ProviderEvent::PROVIDER_CONFIGURATION_CHANGED)
      global_api.add_handler(SDK::ProviderEvent::PROVIDER_CONFIGURATION_CHANGED, global_recorder)
      isolated_api.add_handler(SDK::ProviderEvent::PROVIDER_CONFIGURATION_CHANGED, isolated_recorder)
      global_api.set_provider_and_wait(global_provider)
      isolated_api.set_provider_and_wait(isolated_provider)

      isolated_provider.publish!(flag_key: "new_security_flag", value: true)

      expect(isolated_recorder.entries.size).to eq(1)
      expect(isolated_recorder.entries.first[:flags_changed]).to eq(["new_security_flag"])
      expect(isolated_recorder.entries.first[:instance_uuid]).to eq(isolated_id.instance_uuid)
      expect(global_recorder.entries).to be_empty
    ensure
      isolated_api&.shutdown
    end
  end

  describe SDK::Drill do
    it "runs the full same-name miswire/shutdown/rebuild narrative with durable evidence" do
      drill = SDK::Drill.new(dir: evidence_dir, probe_key: "spec-drill-key")
      report = drill.run
      drill.cleanup!

      expect(report[:success]).to be(true)
      expect(report[:assertions].all? { |assertion| assertion[:ok] }).to be(true)

      %w[
        ledger.jsonl handover.json handover.md comparison.json
        config-evidence.json hook-evidence.json
        phase-02-correct-wiring.json phase-03-deliberate-wrong-client.json
        phase-04-shutdown.json phase-05-rebuild.json
      ].each do |file|
        expect(File.file?(File.join(evidence_dir, file))).to be(true), "missing #{file}"
      end

      reader = SDK::EvidenceReader.new(evidence_dir)
      summary = reader.summary
      expect(summary[:readable]).to be(true)
      expect(summary[:event_count]).to be > 50
      expect(summary[:phases]).to include(
        SDK::Drill::PHASE_CORRECT, SDK::Drill::PHASE_WRONG,
        SDK::Drill::PHASE_SHUTDOWN, SDK::Drill::PHASE_REBUILD)

      v1_uuid = report[:identities][:isolated_v1][:instance_uuid]
      expect(reader.events.any? { |event| event.dig("identity", "instance_uuid") == v1_uuid }).to be(true)
      v1_hook_stages = reader.events.count do |event|
        event["kind"] == "hook_stage" && event.dig("entry", "instance_uuid") == v1_uuid
      end
      expect(v1_hook_stages).to eq(15)

      rows = report[:comparison][:flag_comparison]
      wrong_row = rows.find { |row| row[:phase] == SDK::Drill::PHASE_WRONG }
      expect(wrong_row[:verdict]).to eq("identity-mismatch-detected")
      expect(wrong_row[:enforcement]).to be(false)

      shutdown_row = rows.find { |row| row[:phase] == SDK::Drill::PHASE_SHUTDOWN && row[:client].include?("old handle") }
      expect(shutdown_row[:routed_instance]).to include("NoOp fallback")
      expect(shutdown_row[:enforcement]).to be(false)

      generation = report[:phases][SDK::Drill::PHASE_REBUILD][:generation_comparison]
      expect(generation[:all_tokens_differ]).to be(true)
      expect(generation[:v2_inherited_entries]).to eq(0)

      markdown = File.read(File.join(evidence_dir, "handover.md"))
      expect(markdown).to include("PASS")
      expect(markdown).to include("故意误连检测")
      expect(markdown).to include("关闭原隔离实例后的查看结果")
    end
  end

  describe "CLI entry point" do
    it "drills and then reads evidence in a fresh process" do
      script = File.expand_path("../../../examples/isolated_instance_audit.rb", __dir__)
      cli_dir = File.join(Dir.mktmpdir("of-audit-cli-"), "evidence")

      drill_out, drill_status = Open3.capture2e(RbConfig.ruby, script, "drill", "--dir", cli_dir)
      expect(drill_status.success?).to be(true), drill_out
      expect(drill_out).to include("DRILL RESULT: PASS")

      report_out, report_status = Open3.capture2e(RbConfig.ruby, script, "report", "--dir", cli_dir)
      expect(report_status.success?).to be(true), report_out
      expect(report_out).to include("移交核对报告")
      expect(report_out).to include("identity-mismatch-detected")

      json_out, json_status = Open3.capture2e(RbConfig.ruby, script, "report", "--dir", cli_dir, "--json")
      expect(json_status.success?).to be(true)
      parsed = JSON.parse(json_out)
      expect(parsed["success"]).to be(true)
      expect(parsed["identities"].keys).to contain_exactly("global", "isolated_v1", "isolated_v2")
    end
  end
end
