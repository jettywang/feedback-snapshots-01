# frozen_string_literal: true

require "dry/container"

# Demonstrates source-bound sharing between two businesses that each register a
# same-leaf "client", plus a reports consumer that may read exactly one
# explicitly approved source through an approved alias.
#
# The "legacy default" in section 4 is the old business's normal resolve (with
# its fallback block). It must never satisfy a share request that has no
# matching approval.
#
# Run from the repository root:
#
#   .feedback/bundle-env exec ruby -Ilib examples/shared_client_report.rb
#
module SharedClientReport
  # Construction ledger. Every domain object records its creation so we can
  # prove which factory actually ran for each resolution.
  module ConstructionLog
    @events = []
    @mutex = Mutex.new

    def self.record(kind, object)
      @mutex.synchronize { @events << [kind, object.__id__] }
      object
    end

    def self.snapshot
      @mutex.synchronize { @events.dup }
    end

    def self.tally
      @mutex.synchronize { @events.each_with_object(Hash.new(0)) { |(kind, _), h| h[kind] += 1 } }
    end

    def self.reset!
      @mutex.synchronize { @events.clear }
    end
  end

  class BillingClient
    def initialize
      ConstructionLog.record(:billing_client, self)
    end

    def name
      "billing"
    end
  end

  class OpsClient
    def initialize
      ConstructionLog.record(:ops_client, self)
    end

    def name
      "ops"
    end
  end

  class ReportsClient
    def initialize
      ConstructionLog.record(:reports_client, self)
    end

    def name
      "reports"
    end
  end

  class LegacyFallbackClient
    def initialize
      ConstructionLog.record(:legacy_fallback_client, self)
    end

    def name
      "legacy-fallback"
    end
  end

  module_function

  def ref(object)
    format("0x%<id>x", id: object.__id__)
  end

  def describe(label, object)
    "#{label} -> #{object.name} #{ref(object)}"
  end

  def described_name(object)
    object.name
  end

  # Build one container holding three business namespaces, each with its own
  # memoized "client". All "client" keys are memoized so the first real
  # resolution constructs exactly one object.
  def build_container
    Dry::Container.new.tap do |container|
      container.namespace("billing") do
        register("client", -> { BillingClient.new }, memoize: true)
      end

      container.namespace("ops") do
        register("client", -> { OpsClient.new }, memoize: true)
      end

      container.namespace("reports") do
        register("client", -> { ReportsClient.new }, memoize: true)
      end
    end
  end

  def run
    ConstructionLog.reset!
    container = build_container

    puts "=" * 78
    puts "SOURCE-BOUND SHARED CLIENT RESOLUTION"
    puts "=" * 78
    puts "registered keys: #{container.keys.sort.join(", ")}"
    puts "constructions before any resolution: #{ConstructionLog.snapshot.inspect}"

    puts "\n1. TWO SAME-NAMED SOURCES: NORMAL LOCAL RESOLUTION"
    billing = container.resolve("billing.client")
    ops = container.resolve("ops.client")
    reports = container.resolve("reports.client")
    puts "   #{describe("billing.client", billing)}"
    puts "   #{describe("ops.client", ops)}"
    puts "   #{describe("reports.client", reports)}"
    puts "   billing == ops?    #{billing.equal?(ops)}"
    puts "   reports == billing? #{reports.equal?(billing)}"
    puts "   constructions:     #{ConstructionLog.snapshot.inspect}"

    puts "\n2. ONE APPROVED ALIAS FOR REPORTS"
    container.namespace("billing") do
      share("client", to: "reports", as: "shared_client")
    end
    puts "   alias visible to normal resolve? #{container.key?("reports.shared_client")}"
    puts "   normal resolve of alias: #{begin
      container.resolve("reports.shared_client")
    rescue KeyError => e
      "KeyError (#{e.key.inspect})"
    end}"

    grant = container.sharing.grant("reports", "shared_client")
    puts "   grant:            #{grant.inspect}"

    decision = container.resolve_shared("reports", "shared_client")
    puts "   decision source:  #{decision.source.inspect}"
    puts "   decision alias:   #{decision.alias_path.inspect}"
    puts "   #{describe("report object", decision.object)}"
    puts "   same as billing?  #{decision.object.equal?(billing)}"
    puts "   same as ops?      #{decision.object.equal?(ops)}"
    puts "   same as local?    #{decision.object.equal?(reports)}"
    puts "   constructions:    #{ConstructionLog.snapshot.inspect}"

    puts "\n3. A DIFFERENT SOURCE THAT LACKS ITS OWN APPROVAL"
    begin
      container.resolve_shared("reports", "ops.client")
    rescue Dry::Container::Sharing::NotApproved => e
      puts "   reports/ops.client -> NotApproved: #{e.message}"
    end
    puts "   constructions after refusal: #{ConstructionLog.snapshot.inspect}"

    puts "\n4. SAME NAME, PLUS THE LEGACY BUSINESS'S DEFAULT RESOLVE"
    legacy = build_container
    # The old business also has a top-level default "client" entry. It is what
    # an un-namespaced legacy caller resolves through its normal fallback path.
    legacy.register("client", -> { LegacyFallbackClient.new }, memoize: true)

    legacy_default = legacy.resolve("client") { LegacyFallbackClient.new }
    legacy_local = legacy.resolve("reports.client")
    puts "   legacy default client   -> #{described_name(legacy_default)} #{ref(legacy_default)}"
    puts "   legacy local reports    -> #{legacy_local.name} #{ref(legacy_local)}"

    # Billing, the owner, approves the alias for reports.
    legacy.namespace("billing") do
      share("client", to: "reports", as: "shared_client")
    end
    approved = legacy.resolve_shared("reports", "shared_client")
    billing = legacy.resolve("billing.client")
    puts "   reports approved shared -> #{approved.object.name} #{ref(approved.object)}"
    puts "   approved is billing?     #{approved.object.equal?(billing)}"
    puts "   approved is legacy default? #{approved.object.equal?(legacy_default)}"
    puts "   approved is reports local?  #{approved.object.equal?(legacy_local)}"

    # With no approval for this key, the same-named local registration and the
    # legacy default must not stand in for the share.
    begin
      legacy.resolve_shared("reports", "client")
    rescue Dry::Container::Sharing::NotApproved => e
      puts "   reports/client without approval -> NotApproved: #{e.message}"
    end
    puts "   legacy local reports.client still -> #{legacy.resolve("reports.client").name}"
    puts "   legacy default client still       -> #{legacy.resolve("client").name}"

    puts "\n5. APPROVED SOURCE THAT IS MISSING AT RESOLUTION TIME"
    missing = build_container
    missing.register("reports.only_client", -> { ReportsClient.new }, memoize: true)
    begin
      missing.approve_share(consumer: "audit", key: "client", source: "legacy.client")
    rescue Dry::Container::Sharing::UnknownSource => e
      puts "   audit/client -> UnknownSource: #{e.message}"
    end
    puts "   constructions after unknown source: #{ConstructionLog.tally.inspect}"

    puts "\n6. ALIAS REDIRECTED AFTER APPROVAL"
    redirected = build_container
    redirected.share_alias("reports.shared_client", "billing.client")
    redirected.approve_share(
      consumer: "reports",
      key: "shared_client",
      source: "reports.shared_client"
    )
    redirected.share_alias("reports.shared_client", "ops.client")
    begin
      redirected.resolve_shared("reports", "shared_client")
    rescue Dry::Container::Sharing::SourceChanged => e
      puts "   reports/shared_client -> SourceChanged: #{e.message}"
    end

    puts "\n7. FINAL CONSTRUCTION TALLY (shared container only)"
    ConstructionLog.tally.sort.each { |kind, count| puts "   #{kind}: #{count}" }
    puts "=" * 78
  end
end

SharedClientReport.run if $PROGRAM_NAME == __FILE__
