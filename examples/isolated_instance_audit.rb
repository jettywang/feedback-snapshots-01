#!/usr/bin/env ruby
# frozen_string_literal: true

# Maintainer entry point for the isolated security-SDK instance audit.
#
#   ruby examples/isolated_instance_audit.rb drill [--dir DIR] [--probe-key KEY]
#   ruby examples/isolated_instance_audit.rb report [--dir DIR] [--json]
#   ruby examples/isolated_instance_audit.rb check
#
# No bundler or network access is required: the script loads the SDK from
# ../lib relative to this file.

require "optparse"
require "json"
require "tmpdir"

require_relative "../lib/open_feature/sdk/instance_audit"

module IsolatedInstanceAuditCLI
  module_function

  def main(argv)
    command = (argv.shift || "drill").to_s
    case command
    when "drill", "run"
      run_drill(argv)
    when "report", "view", "read"
      run_report(argv)
    when "check", "selfcheck", "smoke"
      run_check(argv)
    when "-h", "--help", "help"
      puts usage
      0
    else
      warn "Unknown command: #{command}"
      warn usage
      2
    end
  end

  def run_drill(argv)
    options = { dir: OpenFeature::SDK::InstanceAudit::DEFAULT_EVIDENCE_DIR, probe_key: "maint-drill-001" }
    parser = OptionParser.new do |opts|
      opts.banner = "Usage: isolated_instance_audit.rb drill [options]"
      opts.on("--dir DIR", "Evidence directory (default: #{options[:dir]})") { |value| options[:dir] = value }
      opts.on("--probe-key KEY", "Targeting key used by the context probe (default: #{options[:probe_key]})") do |value|
        options[:probe_key] = value
      end
      opts.on("-h", "--help") { puts opts; exit 0 }
    end
    parser.parse!(argv)

    puts "== OpenFeature isolated-instance audit drill =="
    puts "evidence dir: #{File.expand_path(options[:dir])}"
    drill = OpenFeature::SDK::Drill.new(dir: options[:dir], probe_key: options[:probe_key])
    report = drill.run
    drill.cleanup!

    report[:assertions].each do |assertion|
      puts format("[%<mark>s] %<name>s", mark: assertion[:ok] ? "PASS" : "FAIL", name: assertion[:name])
    end

    puts ""
    puts "Handover report: #{File.join(File.expand_path(options[:dir]), "handover.md")}"
    puts "Machine report:  #{File.join(File.expand_path(options[:dir]), "handover.json")}"
    puts "Evidence ledger: #{File.join(File.expand_path(options[:dir]), "ledger.jsonl")}"
    puts ""
    puts "DRILL RESULT: #{report[:success] ? "PASS" : "FAIL"}"
    report[:success] ? 0 : 1
  end

  def run_report(argv)
    options = { dir: OpenFeature::SDK::InstanceAudit::DEFAULT_EVIDENCE_DIR, json: false }
    parser = OptionParser.new do |opts|
      opts.banner = "Usage: isolated_instance_audit.rb report [options]"
      opts.on("--dir DIR", "Evidence directory (default: #{options[:dir]})") { |value| options[:dir] = value }
      opts.on("--json", "Print handover.json instead of the rendered Markdown report") { options[:json] = true }
      opts.on("-h", "--help") { puts opts; exit 0 }
    end
    parser.parse!(argv)

    reader = OpenFeature::SDK::EvidenceReader.new(options[:dir])
    report = reader.handover_report
    if report.nil?
      warn "No handover.json found under #{File.expand_path(options[:dir])}. Run `drill` first."
      return 1
    end

    if options[:json]
      puts JSON.pretty_generate(report)
    else
      puts OpenFeature::SDK::Handover.render(report)
      summary = reader.summary
      warn "[evidence] ledger events=#{summary[:event_count]} phases=#{summary[:phases].join(",")}"
    end
    0
  end

  # Minimal live self-check of the verification entry itself: one isolated
  # API, one same-named provider/hook pair, the three required dimensions.
  def run_check(argv)
    OptionParser.new do |opts|
      opts.banner = "Usage: isolated_instance_audit.rb check [options]"
      opts.on("-h", "--help") { puts opts; exit 0 }
    end.parse!(argv)

    api = OpenFeature::SDK::Isolated.create_api
    dir = File.join(Dir.tmpdir, "openfeature-audit-check-#{Process.pid}")
    ledger = OpenFeature::SDK::EvidenceLedger.new(dir, reset: true)
    provider = OpenFeature::SDK::AuditProvider.new(
      flags: {
        OpenFeature::SDK::InstanceAudit::ENFORCEMENT_FLAG => true,
        OpenFeature::SDK::InstanceAudit::PROBE_FLAG => ->(context) { context&.targeting_key }
      },
      provider_name: OpenFeature::SDK::InstanceAudit::SAME_PROVIDER_NAME,
      scope_prefix: "selfcheck"
    )
    identity = OpenFeature::SDK::InstanceIdentity.new(
      role: "selfcheck-isolated",
      config_name: OpenFeature::SDK::InstanceAudit::SAME_CONFIG_NAME,
      api: api,
      provider: provider,
      scope_prefix: "selfcheck"
    )
    hook = OpenFeature::SDK::RecordingHook.new(
      label: OpenFeature::SDK::InstanceAudit::SAME_HOOK_LABEL, identity: identity, ledger: ledger)
    api.add_hooks(hook)
    api.set_provider_and_wait(provider)

    context = OpenFeature::SDK::EvaluationContext.new(targeting_key: "selfcheck-key")
    result = OpenFeature::SDK::Checker.verify(
      client: api.build_client(domain: "security-controls"),
      expected: identity,
      hook: hook,
      probes: [
        {
          flag: OpenFeature::SDK::InstanceAudit::ENFORCEMENT_FLAG, type: :boolean,
          default: false, context: context, context_key: "invocation", expect: true
        },
        {
          flag: OpenFeature::SDK::InstanceAudit::PROBE_FLAG, type: :string,
          default: "NO-KEY", context: context, context_key: "invocation", expect: "selfcheck-key"
        }
      ],
      label: "maintainer-entry-selfcheck"
    )

    puts JSON.pretty_generate(
      ok: result[:ok],
      verdict: result[:verdict],
      identity: result[:expected],
      checks: result[:checks].map { |check| { name: check[:name], ok: check[:ok], actual: check[:actual] } }
    )
    api.shutdown
    result[:ok] ? 0 : 1
  end

  def usage
    <<~USAGE
      OpenFeature isolated-instance audit entry point

      Commands:
        drill   Run the two same-named local-instance drill and write handover evidence
        report  Read persisted evidence (works in a new process after shutdown)
        check   Run a minimal live self-check of the verification entry

      Options for drill/report: --dir DIR (default: tmp/isolated-instance-audit)
      Run `ruby examples/isolated_instance_audit.rb <command> --help` for details.
    USAGE
  end
end

exit IsolatedInstanceAuditCLI.main(ARGV)
