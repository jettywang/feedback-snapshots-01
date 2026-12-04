# frozen_string_literal: true

require "dry/container"

# Retirement rehearsal for the decommissioning of the shared "audit.service"
# route that used to live in one common container.
#
# The two split modules now resolve their audit service from their own
# namespaces ("billing.audit.service" / "shipping.audit.service"). Before the
# old registration is deleted we rehearse:
#
#   * which callers still resolve the legacy key,
#   * which already take the namespaced values,
#   * what happens to dependencies that were already delivered (memoized),
#   * the effect of removing only the routes we no longer commit to, inside an
#     isolated candidate container,
#   * how to recover if a removed route is still needed.
#
# Every mutation is driven through Dry::Container's public registration and
# resolution entry points (#register / #resolve / #namespace / #dup / #key?).
# The only structural operation is a single Concurrent::Hash#delete on the
# candidate's internal map, which constructs nothing.
module AuditRetirement
  # Construction probe. Every domain object records itself here the moment its
  # initializer runs, so a snapshot diff can prove whether a step built any new
  # object. Reading a snapshot never resolves a container entry.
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

  # Legacy shared audit service, once reachable through the common key
  # "audit.service". This is the object the legacy factory depends on.
  class SharedAuditService
    attr_reader :origin

    def initialize
      @origin = "shared/common-container"
      ConstructionLog.record(:shared_audit_service, self)
    end

    def describe
      "shared audit service from #{origin}"
    end
  end

  # Independent audit service owned by the billing module.
  class BillingAuditService
    attr_reader :origin

    def initialize
      @origin = "billing namespace"
      ConstructionLog.record(:billing_audit_service, self)
    end

    def describe
      "billing audit service from #{origin}"
    end
  end

  # Independent audit service owned by the shipping module. This is the
  # "fully independent same-name registration": same leaf key ("service"),
  # different namespace, distinct class and instance.
  class ShippingAuditService
    attr_reader :origin

    def initialize
      @origin = "shipping namespace"
      ConstructionLog.record(:shipping_audit_service, self)
    end

    def describe
      "shipping audit service from #{origin}"
    end
  end

  # Upper-layer object that depends on the legacy key. It is registered as a
  # memoized factory: its block resolves "audit.service" once, on first use,
  # and the delivered dependency is then cached inside the object.
  class AuditConsumer
    attr_reader :audit_service

    def initialize(audit_service)
      @audit_service = audit_service
      ConstructionLog.record(:audit_consumer, self)
    end

    def describe
      "consumer wired to #{audit_service.describe}"
    end
  end

  # A second legacy call site that is NOT warmed up during the baseline. It
  # only touches the legacy key when first resolved, so it exposes the callers
  # that break on a cold start after the route is gone.
  class LegacyAuditReporter
    attr_reader :audit_service

    def initialize(audit_service)
      @audit_service = audit_service
      ConstructionLog.record(:legacy_audit_reporter, self)
    end

    def describe
      "reporter wired to #{audit_service.describe}"
    end
  end

  # Routes the team still promises versus the one route being retired.
  POLICY = {
    "audit.service" => :retire,            # shared legacy route (no longer promised)
    "audit.legacy_bridge" => :keep_alias,  # approved alias, still forwards
    "billing.audit.service" => :keep,      # split module namespace value
    "shipping.audit.service" => :keep,     # fully independent same-name registration
    "audit.consumer" => :depends_on_legacy,
    "audit.reporter" => :depends_on_legacy
  }.freeze

  module_function

  # Build one self-consistent container. The block closures resolve against the
  # container they are registered in, so building a second container via this
  # same entry point yields a genuinely isolated candidate.
  def build_container
    Dry::Container.new.tap do |container|
      # The shared legacy route. Memoized: the first resolution constructs one
      # SharedAuditService and every later resolution returns that same object.
      container.register("audit.service", -> { SharedAuditService.new }, memoize: true)

      # The approved legacy alias. Still promised: it forwards to the namespaced
      # billing value rather than to the retired shared route.
      container.register("audit.legacy_bridge", -> { container.resolve("billing.audit.service") })

      # The two split modules, each in its own namespace, each with a same leaf
      # key ("service") registered against a fully independent implementation.
      container.namespace("billing") do
        namespace("audit") do
          register("service", -> { BillingAuditService.new }, memoize: true)
        end
      end

      container.namespace("shipping") do
        namespace("audit") do
          register("service", -> { ShippingAuditService.new }, memoize: true)
        end
      end

      # Upper-layer factory that depends on the legacy key. Memoized so the
      # delivered consumer (and its injected dependency) is cached.
      container.register("audit.consumer",
                         -> { AuditConsumer.new(container.resolve("audit.service")) },
                         memoize: true)

      # Cold legacy call site, also keyed off the legacy route.
      container.register("audit.reporter",
                         -> { LegacyAuditReporter.new(container.resolve("audit.service")) },
                         memoize: true)
    end
  end

  # Read-only classification of every registered route. It only reads keys and
  # the stored Item wrappers; it never calls #resolve, so it cannot construct.
  def preview(container)
    container.keys.sort.map do |key|
      item = container._container.fetch(key)
      {
        key: key,
        policy: POLICY.fetch(key, :unknown),
        item_class: item.class,
        memoized: item.is_a?(Dry::Container::Item::Memoizable),
        callable: item.callable?,
        currently_cached: item.is_a?(Dry::Container::Item::Memoizable) &&
          !item.instance_variable_get(:@memoized_item).nil?
      }
    end
  end

  # Remove a single route from an isolated candidate. Returns the detached Item
  # wrapper as recovery evidence. Constructs nothing: the wrapper is simply
  # unhooked from the candidate's internal map, leaving the live container and
  # every already-delivered object untouched.
  def revoke_route(candidate, key)
    candidate._container.delete(key)
  end

  # Resolve a key, returning [status, value_or_error]. Never raises.
  def probe(container, key)
    [:ok, container.resolve(key)]
  rescue Dry::Container::KeyError => e
    [:missing, e.message]
  end

  # Short, stable object reference for identity comparisons in the report.
  def ref(object)
    "0x%014x" % object.object_id
  end
end

# Orchestrates the full rehearsal and renders a maintainer-facing report.
class Rehearsal
  include AuditRetirement

  RETIRING_KEY = "audit.service"
  WARM_KEYS = %w[audit.service billing.audit.service shipping.audit.service
                 audit.legacy_bridge audit.consumer].freeze

  def run
    AuditRetirement::ConstructionLog.reset!

    live = AuditRetirement.build_container
    pre_delivery_preview = capture_preview(live, "before any object is delivered")

    deliver_baseline(live)
    consumer = live.resolve("audit.consumer")
    post_delivery_preview = capture_preview(live, "after the upper layer cached the legacy dependency")

    candidate = AuditRetirement.build_container
    warm_candidate(candidate)
    candidate_consumer = candidate.resolve("audit.consumer")

    isolation = prove_isolation(live, candidate)
    detached = AuditRetirement.revoke_route(candidate, RETIRING_KEY)
    after = AuditRetirement.preview(candidate)
    probes = probe_routes(live, candidate)
    cold_break = demonstrate_cold_failure(candidate)
    recovery = demonstrate_recovery(live)

    result = {
      pre_delivery_preview: pre_delivery_preview,
      post_delivery_preview: post_delivery_preview,
      delivered: delivered_summary(live, consumer),
      isolation: isolation,
      detached_key: RETIRING_KEY,
      detached_item: detached.class,
      candidate_preview_after: after,
      probes: probes,
      cached_consumer: { object: candidate_consumer, ref: AuditRetirement.ref(candidate_consumer),
                         still_serves: candidate_consumer.describe,
                         service_ref: AuditRetirement.ref(candidate_consumer.audit_service) },
      cold_break: cold_break,
      recovery: recovery,
      construction_tally: AuditRetirement::ConstructionLog.tally
    }
    print_report(result)
    result
  end

  private

  def capture_preview(container, label)
    before = AuditRetirement::ConstructionLog.snapshot
    rows = AuditRetirement.preview(container)
    after = AuditRetirement::ConstructionLog.snapshot
    { label: label, rows: rows, constructed: after.size - before.size }
  end

  def deliver_baseline(container)
    WARM_KEYS.each { |key| container.resolve(key) }
  end

  def warm_candidate(candidate)
    WARM_KEYS.each { |key| candidate.resolve(key) }
  end

  def prove_isolation(live, candidate)
    live_ref = AuditRetirement.ref(live.resolve("billing.audit.service"))
    candidate_ref = AuditRetirement.ref(candidate.resolve("billing.audit.service"))
    { separate_containers: !live.equal?(candidate),
      live_billing_ref: live_ref,
      candidate_billing_ref: candidate_ref,
      distinct_instances: live_ref != candidate_ref }
  end

  def probe_routes(live, candidate)
    AuditRetirement::POLICY.keys.sort.map do |key|
      live_status, live_value = AuditRetirement.probe(live, key)
      candidate_status, candidate_value = AuditRetirement.probe(candidate, key)
      {
        key: key,
        policy: AuditRetirement::POLICY.fetch(key),
        live: status_line(live_status, live_value),
        candidate: status_line(candidate_status, candidate_value)
      }
    end
  end

  def status_line(status, value)
    status == :ok ? "ok -> #{value.describe} [#{AuditRetirement.ref(value)}]" : "MISSING (#{value})"
  end

  def demonstrate_cold_failure(candidate)
    fresh = AuditRetirement.build_container
    fresh.resolve("audit.consumer")
    AuditRetirement.revoke_route(fresh, RETIRING_KEY)
    status, message = AuditRetirement.probe(fresh, "audit.reporter")
    { route: "audit.reporter", status: status, detail: message,
      note: "reporter was never warmed, so its first build re-resolves the removed key" }
  end

  def demonstrate_recovery(_live)
    # Use a dedicated scratch container so the live baseline (and every object
    # already delivered from it) stays untouched by the recovery experiment.
    scratch = AuditRetirement.build_container
    warmed_consumer = scratch.resolve("audit.consumer")
    cached_service_ref = AuditRetirement.ref(warmed_consumer.audit_service)

    detached = AuditRetirement.revoke_route(scratch, RETIRING_KEY)
    while_absent = AuditRetirement.probe(scratch, RETIRING_KEY).first

    scratch.register(RETIRING_KEY, -> { AuditRetirement::SharedAuditService.new }, memoize: true)
    restored_status, restored_value = AuditRetirement.probe(scratch, RETIRING_KEY)

    { detached_wrapper: detached.class,
      while_absent: while_absent,
      restored: restored_status,
      restored_ref: AuditRetirement.ref(restored_value),
      warmed_consumer_ref: AuditRetirement.ref(warmed_consumer),
      cached_service_ref: cached_service_ref,
      cached_service_preserved: warmed_consumer.audit_service.equal?(
        AuditRetirement.probe(scratch, "audit.consumer").last.audit_service
      ),
      note: "re-register the original block to restore; a warmed consumer keeps its cached object" }
  end

  def delivered_summary(container, consumer)
    shared = container.resolve("audit.service")
    {
      consumer_ref: AuditRetirement.ref(consumer),
      consumer_service_ref: AuditRetirement.ref(consumer.audit_service),
      shared_service_ref: AuditRetirement.ref(shared),
      same_object: consumer.audit_service.equal?(shared)
    }
  end

  def print_report(result)
    puts "=" * 78
    puts "DRY-CONTAINER AUDIT ROUTE RETIREMENT REHEARSAL"
    puts "=" * 78

    print_preview("1. PREVIEW (no resolution, no construction)", result[:pre_delivery_preview])
    print_preview("2. PREVIEW AFTER BASELINE DELIVERY", result[:post_delivery_preview])

    puts "\n3. DELIVERED / CACHED OBJECTS (live container)"
    d = result[:delivered]
    puts "   audit.consumer        #{d[:consumer_ref]}"
    puts "   consumer -> service   #{d[:consumer_service_ref]}"
    puts "   audit.service         #{d[:shared_service_ref]}"
    puts "   identical dependency? #{d[:same_object]} (memoized injection is cached inside the consumer)"

    puts "\n4. ISOLATION OF THE CANDIDATE CONTAINER"
    i = result[:isolation]
    puts "   separate container objects? #{i[:separate_containers]}"
    puts "   live billing service      #{i[:live_billing_ref]}"
    puts "   candidate billing service #{i[:candidate_billing_ref]}"
    puts "   distinct instances?       #{i[:distinct_instances]}"

    puts "\n5. CANDIDATE AFTER REVOKING ONLY #{result[:detached_key].inspect} " \
         "(removed wrapper: #{result[:detached_item]})"
    print_rows(result[:candidate_preview_after])

    puts "\n6. RESOLUTION BEFORE (live) VS AFTER (candidate)"
    result[:probes].each do |row|
      puts "   [#{row[:policy]}] #{row[:key]}"
      puts "       live:      #{row[:live]}"
      puts "       candidate: #{row[:candidate]}"
    end

    c = result[:cached_consumer]
    puts "\n7. ALREADY-DELIVERED OBJECT STILL IN SERVICE"
    puts "   audit.consumer #{c[:ref]} -> #{c[:still_serves]}"
    puts "   cached service #{c[:service_ref]} (the route is gone, but the delivered object survives)"

    cb = result[:cold_break]
    puts "\n8. COLD CALL SITE THAT STILL NEEDS MIGRATION"
    puts "   #{cb[:route]} => #{cb[:status].upcase}: #{cb[:detail]}"
    puts "   #{cb[:note]}"

    r = result[:recovery]
    puts "\n9. RECOVERY EVIDENCE (on a dedicated scratch container; live baseline untouched)"
    puts "   detached wrapper        #{r[:detached_wrapper]}"
    puts "   while absent            #{r[:while_absent].upcase}"
    puts "   after re-register       #{r[:restored].upcase} new instance #{r[:restored_ref]}"
    puts "   warmed consumer         #{r[:warmed_consumer_ref]} keeps cached service #{r[:cached_service_ref]}"
    puts "   cached service intact?  #{r[:cached_service_preserved]}"
    puts "   #{r[:note]}"

    puts "\n10. CONSTRUCTION TALLY (whole rehearsal)"
    result[:construction_tally].sort.each { |kind, count| puts "   #{kind}: #{count}" }
    puts "=" * 78
  end

  def print_preview(title, preview)
    puts "\n#{title}"
    puts "   objects constructed by this preview: #{preview[:constructed]}"
    print_rows(preview[:rows])
  end

  def print_rows(rows)
    rows.each do |row|
      cached = row[:currently_cached] ? "cached" : "not-yet-built"
      puts format("   %-24s %-18s %-12s %s", row[:key], row[:policy], row[:item_class], cached)
    end
  end
end

if $PROGRAM_NAME == __FILE__
  Rehearsal.new.run
end
