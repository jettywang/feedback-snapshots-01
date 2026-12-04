# frozen_string_literal: true

require "json"
require "time"

$LOAD_PATH.unshift(File.expand_path("../lib", __dir__))

require "open_feature/sdk"
require "open_feature/sdk/isolated"

# Domain-level emergency kill-switch migration walkthrough.
#
# Run from the repository root with the offline feedback bundle:
#
#   .feedback/bundle-env exec ruby -Ilib examples/domain_emergency_migration.rb
#
# or with any Ruby 3.4+ that can load the gem from lib/:
#
#   ruby -Ilib examples/domain_emergency_migration.rb
#
# The script is an executable acceptance probe: every clause of the migration
# request is checked with a real SDK evaluation path (Configuration binding
# resolution -> Client -> provider). It prints the auditable source/approval
# record for each decision and exits non-zero if any assertion fails.

TIMELINE = {
  migration_start: Time.utc(2026, 12, 1, 9, 0, 0),
  checkout_decision: Time.utc(2026, 12, 3, 10, 30, 0),
  payments_decision: Time.utc(2026, 12, 4, 8, 0, 0),
  inventory_decision: Time.utc(2026, 12, 4, 9, 15, 0)
}.freeze

EMERGENCY_FLAG = "emergency_kill_switch"
ORDINARY_EXPERIMENT_FLAG = "homepage_new_checkout"

class AcceptanceReporter
  attr_reader :total, :failed

  def initialize
    @total = 0
    @failed = 0
  end

  def check(label, condition, evidence = nil)
    @total += 1
    if condition
      puts "  PASS  #{label}"
    else
      @failed += 1
      puts "  FAIL  #{label}#{evidence ? " | evidence: #{evidence}" : ""}"
    end
  end

  def failed?
    @failed.positive?
  end
end

REPORTER = AcceptanceReporter.new

def check(label, condition, evidence = nil)
  REPORTER.check(label, condition, evidence)
end

def line(title)
  puts
  puts "== #{title} =="
end

def print_decision(label, decision)
  hash = decision.to_h
  trace = hash[:trace]
  puts format(
    "  %<label>-28s value=%<value>-5s engaged=%<engaged>-5s tier=%<tier>-16s source=%<source>-16s approval=%<approval>-14s v=%<version>d",
    label: label,
    value: hash[:value].inspect,
    engaged: hash[:engaged].inspect,
    tier: trace[:binding_source],
    source: trace[:source],
    approval: hash[:approval],
    version: trace[:config_version]
  )
  puts "      provider=#{trace[:provider_name]} policy_by=#{trace[:policy]&.dig(:decided_by).inspect} " \
       "policy_at=#{trace[:policy_decided_at]} bound_at=#{trace[:bound_at]}"
end

# Counts boolean fetches on the global provider so the missing-binding safety path
# can prove the unapproved global source is never consulted.
class CountingBooleanProvider
  def initialize(inner)
    @inner = inner
    @boolean_calls = 0
  end

  attr_reader :boolean_calls

  def metadata
    @inner.metadata
  end

  def fetch_boolean_value(flag_key:, default_value:, evaluation_context: nil)
    @boolean_calls += 1
    @inner.fetch_boolean_value(flag_key: flag_key, default_value: default_value, evaluation_context: evaluation_context)
  end

  def respond_to_missing?(method_name, include_private = false)
    @inner.respond_to?(method_name, include_private)
  end

  def method_missing(method_name, ...)
    @inner.public_send(method_name, ...)
  end
end

api = OpenFeature::SDK::Isolated.create_api
config = api.configuration

# The global/default binding owns the global emergency switch and the ordinary
# product experiment that legacy applications and un-migrated domains keep reading.
global_provider = CountingBooleanProvider.new(
  OpenFeature::SDK::Provider::InMemoryProvider.new(
    EMERGENCY_FLAG => false,
    ORDINARY_EXPERIMENT_FLAG => true,
    "global_banner_experiment" => false
  )
)
config.set_provider(global_provider)

# ---------------------------------------------------------------------------
# Stage 1 — before migration: commerce-core has no domain binding and its owner
# records that the global emergency switch may keep deciding.
# ---------------------------------------------------------------------------
line("Stage 1/3 - migration before: commerce-core follows the global switch")

config.register_domain_emergency_policy(
  domain: "commerce-core",
  allow_global_fallback: true,
  safe_default: true,
  decided_by: "platform-migration-team",
  decided_at: TIMELINE[:migration_start]
)
core_client = api.build_client(domain: "commerce-core")
core_switch = OpenFeature::SDK::EmergencySwitch.new(core_client)
core_decision = core_switch.evaluate
print_decision("commerce-core (before)", core_decision)

check("before: global value false is used", core_decision.value == false, core_decision.value.inspect)
check("before: not engaged while global switch is open", core_decision.engaged? == false)
check("before: tier is DEFAULT_BINDING", core_decision.binding_source == OpenFeature::SDK::EvaluationTrace::SOURCE_DEFAULT_BINDING)
check("before: fallback approval is explicit APPROVED", core_decision.approval == OpenFeature::SDK::EvaluationTrace::APPROVED)
check("before: trace records owner and decision time",
  core_decision.trace.policy.decided_by == "platform-migration-team" &&
  core_decision.trace.policy_decided_at == TIMELINE[:migration_start])

# ---------------------------------------------------------------------------
# Stage 2 — partial migration: checkout owns a domain provider and explicitly
# forbids global emergency fallback. Its own switch decides.
# ---------------------------------------------------------------------------
line("Stage 2/3 - partial migration: checkout binding + explicit no-fallback decision")

checkout_provider = OpenFeature::SDK::Provider::InMemoryProvider.new(
  EMERGENCY_FLAG => false,
  "checkout_new_flow" => true
)
config.register_domain_emergency_policy(
  domain: "checkout",
  allow_global_fallback: false,
  safe_default: true,
  decided_by: "checkout-domain-owner",
  decided_at: TIMELINE[:checkout_decision]
)
config.set_provider(checkout_provider, domain: "checkout")

checkout_client = api.build_client(domain: "checkout")
checkout_decision = OpenFeature::SDK::EmergencySwitch.new(checkout_client).evaluate
print_decision("checkout (partial)", checkout_decision)

check("partial: domain provider value is used", checkout_decision.value == false)
check("partial: tier is DOMAIN_BINDING", checkout_decision.binding_source == OpenFeature::SDK::EvaluationTrace::SOURCE_DOMAIN_BINDING)
check("partial: fallback not required (NOT_REQUIRED)", checkout_decision.approval == OpenFeature::SDK::EvaluationTrace::APPROVAL_NOT_REQUIRED)
check("partial: trace binds the exact checkout provider instance",
  checkout_decision.trace.provider.equal?(checkout_provider))
check("partial: policy denies global fallback and keeps safe default true",
  checkout_decision.trace.policy.denies_global_fallback? && checkout_decision.trace.policy.safe_default == true)
check("partial: domain binding timestamp is recorded",
  checkout_decision.trace.bound_at.is_a?(Time) && checkout_decision.trace.binding_updated_at.is_a?(Time))

# ---------------------------------------------------------------------------
# Stage 3 — completed migration: payments owns its binding, forbids fallback, and
# has independently engaged its domain emergency switch while the global one is open.
# ---------------------------------------------------------------------------
line("Stage 3/3 - completed migration: payments owns its emergency switch")

payments_provider = OpenFeature::SDK::Provider::InMemoryProvider.new(
  EMERGENCY_FLAG => true,
  "payments_retry_experiment" => true
)
config.register_domain_emergency_policy(
  domain: "payments",
  allow_global_fallback: false,
  safe_default: true,
  decided_by: "payments-domain-owner",
  decided_at: TIMELINE[:payments_decision]
)
config.set_provider(payments_provider, domain: "payments")

payments_client = api.build_client(domain: "payments")
payments_decision = OpenFeature::SDK::EmergencySwitch.new(payments_client).evaluate
print_decision("payments (completed)", payments_decision)

check("completed: payments emergency is engaged from its own provider", payments_decision.engaged? == true)
check("completed: source is DOMAIN_BINDING", payments_decision.source == OpenFeature::SDK::EvaluationTrace::SOURCE_DOMAIN_BINDING)
check("completed: global switch stays false and does not control payments",
  global_provider.fetch_boolean_value(flag_key: EMERGENCY_FLAG, default_value: true).value == false)
check("completed: policy decision time precedes evaluation trace time",
  payments_decision.trace.policy_decided_at <= payments_decision.trace.evaluated_at)

# ---------------------------------------------------------------------------
# Missing domain binding: approval state and safe default.
# ---------------------------------------------------------------------------
line("Missing domain binding - DENIED policy fails closed to the safe default")

inventory_calls_before = global_provider.boolean_calls
config.register_domain_emergency_policy(
  domain: "inventory",
  allow_global_fallback: false,
  safe_default: true,
  decided_by: "inventory-domain-owner",
  decided_at: TIMELINE[:inventory_decision]
)
inventory_client = api.build_client(domain: "inventory")
inventory_switch = OpenFeature::SDK::EmergencySwitch.new(inventory_client)
inventory_status = inventory_switch.runtime_status
inventory_decision = inventory_switch.evaluate
print_decision("inventory (unbound, denied)", inventory_decision)

check("missing binding + DENIED: approval status is DENIED",
  inventory_decision.approval == OpenFeature::SDK::EvaluationTrace::DENIED)
check("missing binding + DENIED: effective source is SAFE_DEFAULT",
  inventory_decision.source == OpenFeature::SDK::EvaluationTrace::SOURCE_SAFE_DEFAULT)
check("missing binding + DENIED: safe default true engages the emergency",
  inventory_decision.value == true && inventory_decision.safe_default_applied?)
check("missing binding + DENIED: the unapproved global provider is not consulted",
  global_provider.boolean_calls == inventory_calls_before,
  "global boolean calls before=#{inventory_calls_before} after=#{global_provider.boolean_calls}")
check("runtime status is queryable without evaluating a flag",
  inventory_status[:fallback_approval] == "DENIED" && inventory_status[:source] == "SAFE_DEFAULT")

line("Missing domain binding - explicit APPROVED and never-managed LEGACY contrasts")

config.register_domain_emergency_policy(
  domain: "catalog",
  allow_global_fallback: true,
  safe_default: true,
  decided_by: "catalog-domain-owner",
  decided_at: TIMELINE[:checkout_decision]
)
catalog_decision = OpenFeature::SDK::EmergencySwitch.new(api.build_client(domain: "catalog")).evaluate
print_decision("catalog (unbound, approved)", catalog_decision)
check("approved unbound domain uses the global value",
  catalog_decision.approval == OpenFeature::SDK::EvaluationTrace::APPROVED && catalog_decision.value == false)

legacy_decision = OpenFeature::SDK::EmergencySwitch.new(api.build_client(domain: "legacy-traffic")).evaluate
print_decision("legacy-traffic (no policy)", legacy_decision)
check("domain without any policy keeps legacy global behavior",
  legacy_decision.approval == OpenFeature::SDK::EvaluationTrace::APPROVAL_LEGACY &&
  legacy_decision.source == OpenFeature::SDK::EvaluationTrace::SOURCE_DEFAULT_BINDING &&
  legacy_decision.value == false)

# ---------------------------------------------------------------------------
# Explicitly bound client tier has the highest precedence.
# ---------------------------------------------------------------------------
line("Precedence - explicitly bound client > domain binding > default binding")

explicit_provider = OpenFeature::SDK::Provider::InMemoryProvider.new(
  EMERGENCY_FLAG => true,
  "ad_experiment" => true
)
config.register_domain_emergency_policy(domain: "experiment-clients", allow_global_fallback: false, safe_default: true)
config.set_provider(
  OpenFeature::SDK::Provider::InMemoryProvider.new(EMERGENCY_FLAG => false),
  domain: "experiment-clients"
)
explicit_client = OpenFeature::SDK::Client.new(
  provider: explicit_provider,
  domain: "experiment-clients",
  configuration: config
)
explicit_decision = OpenFeature::SDK::EmergencySwitch.new(explicit_client).evaluate
print_decision("explicit client", explicit_decision)

check("explicit client provider wins over domain + default bindings",
  explicit_decision.binding_source == OpenFeature::SDK::EvaluationTrace::SOURCE_EXPLICIT_CLIENT &&
  explicit_decision.trace.provider.equal?(explicit_provider) &&
  explicit_decision.value == true)
check("explicit binding needs no fallback approval",
  explicit_decision.approval == OpenFeature::SDK::EvaluationTrace::APPROVAL_NOT_REQUIRED)
check("resolver sees domain tier when no explicit provider is supplied",
  config.resolve_evaluation_trace(domain: "experiment-clients").binding_source ==
    OpenFeature::SDK::EvaluationTrace::SOURCE_DOMAIN_BINDING)
check("resolver sees default tier for an unbound domain",
  config.resolve_evaluation_trace(domain: "unknown-domain").binding_source ==
    OpenFeature::SDK::EvaluationTrace::SOURCE_DEFAULT_BINDING)

# ---------------------------------------------------------------------------
# Ordinary product experiments keep the original call and ignore emergency policy.
# ---------------------------------------------------------------------------
line("Ordinary product experiments - unchanged fetch_* calls keep reading global/domain flags")

global_client = api.build_client
check("ordinary: global client reads global experiment via original call",
  global_client.fetch_boolean_value(flag_key: ORDINARY_EXPERIMENT_FLAG, default_value: false) == true)
check("ordinary: unbound core domain still reads global settings via original call",
  core_client.fetch_boolean_value(flag_key: ORDINARY_EXPERIMENT_FLAG, default_value: false) == true)
check("ordinary: DENIED inventory domain still reads the global experiment (policy gates only emergency)",
  inventory_client.fetch_boolean_value(flag_key: ORDINARY_EXPERIMENT_FLAG, default_value: false) == true)
check("ordinary: checkout domain reads its own product experiment via original call",
  checkout_client.fetch_boolean_value(flag_key: "checkout_new_flow", default_value: false) == true)
check("ordinary: payments domain reads its own product experiment via original call",
  payments_client.fetch_boolean_value(flag_key: "payments_retry_experiment", default_value: false) == true)
check("ordinary: explicit client reads its own experiment via original call",
  explicit_client.fetch_boolean_value(flag_key: "ad_experiment", default_value: false) == true)
check("ordinary: missing flag keeps the caller default through the original call",
  global_client.fetch_boolean_value(flag_key: "missing_experiment", default_value: false) == false)

# ---------------------------------------------------------------------------
# Auditability - switch log plus per-evaluation source/version history.
# ---------------------------------------------------------------------------
line("Audit trail - configuration switch log")

config.configuration_changes.each do |change|
  puts format("  v=%<version>-2d %<kind>-28s domain=%<domain>-18s at=%<at>s",
    version: change.version, kind: change.kind, domain: change.domain.inspect, at: change.at.iso8601)
end
check("change log is version ordered and records bindings plus policy decisions",
  config.configuration_changes.map(&:version) == config.configuration_changes.map(&:version).sort &&
  config.configuration_changes.any? { |change| change.kind == :provider_bound } &&
  config.configuration_changes.any? { |change| change.kind == :emergency_policy_registered })

line("Audit trail - one evaluation keeps the source/version of its own moment")

audit_v1 = OpenFeature::SDK::Provider::InMemoryProvider.new(EMERGENCY_FLAG => false)
config.set_provider(audit_v1, domain: "audit-demo")
audit_client = api.build_client(domain: "audit-demo")
decision_v1 = OpenFeature::SDK::EmergencySwitch.new(audit_client).evaluate
trace_v1 = decision_v1.trace

audit_v2 = OpenFeature::SDK::Provider::InMemoryProvider.new(EMERGENCY_FLAG => true)
config.set_provider(audit_v2, domain: "audit-demo")
decision_v2 = OpenFeature::SDK::EmergencySwitch.new(audit_client).evaluate
trace_v2 = decision_v2.trace

check("before rebind: trace v1 bound the first provider at version #{trace_v1.config_version}",
  trace_v1.provider.equal?(audit_v1) && decision_v1.value == false)
check("after rebind: trace v2 bound the new provider at a later version #{trace_v2.config_version}",
  trace_v2.provider.equal?(audit_v2) && decision_v2.value == true && trace_v2.config_version > trace_v1.config_version)
check("earlier decision record stays frozen and keeps its own value",
  trace_v1.frozen? && decision_v1.value == false && trace_v1.binding_updated_at <= trace_v2.binding_updated_at)
rebind_record = config.configuration_changes.find { |change| change.kind == :provider_rebound && change.domain == "audit-demo" }
check("rebind switch time is recorded in the change log at the trace version",
  !rebind_record.nil? && rebind_record.at.is_a?(Time) && rebind_record.version == trace_v2.config_version)

line("Summary - three migration stages recorded by in-memory domains")

summary = [
  { stage: "before", domain: "commerce-core", decision: core_decision.to_h },
  { stage: "partial", domain: "checkout", decision: checkout_decision.to_h },
  { stage: "completed", domain: "payments", decision: payments_decision.to_h },
  { stage: "missing-binding safety", domain: "inventory", decision: inventory_decision.to_h }
]
puts JSON.pretty_generate(summary.map do |entry|
  {
    stage: entry[:stage],
    domain: entry[:domain],
    value: entry[:decision][:value],
    engaged: entry[:decision][:engaged],
    binding_source: entry[:decision][:binding_source],
    source: entry[:decision][:source],
    approval: entry[:decision][:approval],
    config_version: entry[:decision][:trace][:config_version]
  }
end)

puts
puts "#{REPORTER.total} acceptance checks, #{REPORTER.failed} failures"
if REPORTER.failed?
  puts "DOMAIN EMERGENCY MIGRATION DEMO FAILED"
  exit 1
end

puts "All domain emergency migration checks passed."
