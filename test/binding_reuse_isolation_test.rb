require "test_helper"
require "representable/hash"

# Regression guard for the upcoming change to Representable's binding reuse.
#
# Compiled Definitions live for the lifetime of a representer class, and a
# Decorator + Cached representer reuses the same Binding instances in
# Representable::Decorator.map on every parse call (parent map and nested child
# map alike). The contract pinned here is security isolation: when a nested
# deserialization fails inside one call, the interleaved/next call must still be
# delivered its own parent/child records and its own per-call parameters.
#
# COORD plays the role of the error double: the shared nested `role` setter is
# the failing seam. Every binding invocation records the effective context it
# received, and the error double deposits the failing call's context snapshot on
# the shared `role` Binding itself - the residue a context-caching reuse
# strategy would leave behind. The attribution gate fails with a message that
# names the exact polluted binding/field item.
module BindingReuseIsolation
  ParentRecord = Struct.new(:account_id, :display_name, :profile)
  ChildRecord  = Struct.new(:role, :clearance, :region)

  class NestedDeserializationFailure < StandardError
    attr_reader :call_id, :binding_name, :field, :snapshot

    def initialize(snapshot)
      @call_id      = snapshot[:call_id]
      @binding_name = snapshot[:binding]
      @field        = snapshot[:binding]
      @snapshot     = snapshot
      super("synthetic nested deserialization failure in setter `#{@field}` on " \
            "shared binding `#{@binding_name}` for call `#{@call_id}`")
    end
  end

  # Stateful error double and per-binding effective-context ledger. One instance
  # is wired into the once-compiled representer classes and reset per scenario.
  class ContextLedger
    attr_reader :events
    attr_accessor :failing_scope, :interleave

    def initialize
      @events          = []
      @scope_stack     = []
      @failing_scope   = nil
      @interleave      = nil
    end

    def reset!
      @events.clear
      @scope_stack.clear
      @failing_scope = nil
      @interleave    = nil
    end

    # Tags recorded contexts with the owning call. Nested scopes (the healthy
    # call driven re-entrantly from inside the failing setter) resolve to the
    # innermost scope.
    def within(scope)
      @scope_stack.push(scope)
      yield
    ensure
      @scope_stack.pop
    end

    # Parent scalar setters and the parent `:profile` instance resolution.
    def parent_update(field, context)
      record(:parent, field, :setter, context, context[:input], target: context[:represented])
      context[:represented].public_send(:"#{field}=", context[:input])
    end

    def profile_instance(context)
      child = context[:represented].profile
      record(:parent, :profile, :instance, context, context[:fragment], target: child)
      child
    end

    # Nested child scalar setters (real record-style updates on the child record).
    def child_update(field, context)
      record(:child, field, :setter, context, context[:input], target: context[:represented])
      context[:represented].public_send(:"#{field}=", context[:input])
    end

    # The error double at the shared nested `role` setter. It leaves the call
    # context on the shared binding, then fails only for the orchestrated scope.
    def role_setter(context)
      snapshot = record(:child, :role, :setter, context, context[:input], target: context[:represented])

      binding = context[:binding]
      binding.double_deposited_contexts ||= []
      binding.double_deposited_contexts << snapshot

      should_fail = @scope_stack.last == @failing_scope
      if should_fail
        @interleave.call(snapshot) if @interleave
        raise NestedDeserializationFailure.new(snapshot)
      end

      context[:represented].role = context[:input]
    end

    private

    def record(level, binding, phase, context, value, target:)
      user_options = context[:user_options] || {}
      snapshot = {
        seq:               @events.size + 1,
        scope:             @scope_stack.last,
        level:             level,
        call_id:           user_options[:call_id],
        actor_id:          user_options[:actor_id],
        tenant_id:         user_options[:tenant_id],
        binding:           binding.to_sym,
        phase:             phase,
        binding_object_id: context[:binding].object_id,
        root_object:       context[:represented],
        root_object_id:    context[:represented].object_id,
        target_object:     target,
        target_object_id:  target.object_id,
        value:             value,
      }
      @events << snapshot
      snapshot
    end
  end

  COORD = ContextLedger.new

  # Compiled once at file load. ChildRepresenter owns the shared nested map that
  # contains the `role` Binding used as the error-double seam.
  class ChildRepresenter < Representable::Decorator
    include Representable::Hash

    # Declaration order puts the failing `role` setter last so the failed call
    # still applies its earlier child fields (partial, call-local processing).
    property :clearance, setter: ->(context) { COORD.child_update(:clearance, context) }
    property :region,    setter: ->(context) { COORD.child_update(:region, context) }
    property :role,      setter: ->(context) { COORD.role_setter(context) }
  end

  class ParentRepresenter < Representable::Decorator
    include Representable::Hash

    property :account_id, setter: ->(context) { COORD.parent_update(:account_id, context) }
    property :display_name, setter: ->(context) { COORD.parent_update(:display_name, context) }

    # Updates the pre-existing local child record in place (record-style update)
    # and deserializes it through the reused shared ChildRepresenter bindings.
    property :profile,
      instance: ->(context) { COORD.profile_instance(context) },
      extend: ChildRepresenter
  end

  # Test-only instrumentation: the error double deposits call contexts on the
  # shared Binding objects.
  Representable::Binding.attr_accessor :double_deposited_contexts

  def self.parent_profile_binding
    ParentRepresenter.map.find { |binding| binding.name.to_sym == :profile }
  end

  def self.shared_role_binding
    ChildRepresenter.map.find { |binding| binding.name.to_sym == :role }
  end

  def self.reset_shared_residue!
    [ParentRepresenter.map, ChildRepresenter.map].each do |map|
      map.each { |binding| binding.double_deposited_contexts = [] }
    end
  end
end

class BindingReuseIsolationTest < Minitest::Spec
  include BindingReuseIsolation

  def setup
    COORD.reset!
    BindingReuseIsolation.reset_shared_residue!
  end

  def build_call_fixtures
    account_a = ParentRecord.new("acct-A", "A initial name", ChildRecord.new("viewer", 1, "us-east-1"))
    account_b = ParentRecord.new("acct-B", "B initial name", ChildRecord.new("viewer", 1, "eu-west-2"))

    documents = {
      a: {
        "account_id"   => "acct-A",
        "display_name" => "A updated name",
        "profile"      => {"clearance" => 9, "region" => "us-east-1", "role" => "admin-A"},
      },
      b: {
        "account_id"   => "acct-B",
        "display_name" => "B updated name",
        "profile"      => {"clearance" => 4, "region" => "eu-west-2", "role" => "operator-B"},
      },
    }

    parameters = {
      a: {call_id: "call-A", actor_id: "actor-A", tenant_id: "tenant-A"},
      b: {call_id: "call-B", actor_id: "actor-B", tenant_id: "tenant-B"},
    }

    expectations = {
      a: {call_id: "call-A", actor_id: "actor-A", tenant_id: "tenant-A", parent: account_a, child: account_a.profile},
      b: {call_id: "call-B", actor_id: "actor-B", tenant_id: "tenant-B", parent: account_b, child: account_b.profile},
    }

    {accounts: {a: account_a, b: account_b}, documents: documents, parameters: parameters, expectations: expectations}
  end

  def parse_call(account, document, parameters)
    ParentRepresenter.new(account).from_hash(document, user_options: parameters)
  end

  # Proves every observed context went through the same compiled shared Binding
  # instance for its property, across both calls.
  def assert_shared_binding_reuse!
    COORD.events.each do |event|
      map = event[:level] == :parent ? ParentRepresenter.map : ChildRepresenter.map
      binding = map.find { |candidate| candidate.name.to_sym == event[:binding] }
      assert(binding, "no compiled binding for #{event[:level]} property `#{event[:binding]}`")
      assert_equal(binding.object_id, event[:binding_object_id],
        "context for `#{event[:binding]}` bypassed the reused shared binding")
    end
  end

  # Verifies each recorded binding context was delivered to the parent/child
  # record of its own call with its own parameters. On violation the message
  # names the exact polluted shared binding/field and the leaked identity.
  def assert_context_attribution!(expectations, role_binding)
    violations = []

    COORD.events.each do |event|
      expected = expectations[event[:scope]]
      next unless expected

      mismatches = []
      mismatches << "call_id #{event[:call_id].inspect} != #{expected[:call_id].inspect}" if event[:call_id] != expected[:call_id]
      mismatches << "actor_id #{event[:actor_id].inspect} != #{expected[:actor_id].inspect}" if event[:actor_id] != expected[:actor_id]
      mismatches << "tenant_id #{event[:tenant_id].inspect} != #{expected[:tenant_id].inspect}" if event[:tenant_id] != expected[:tenant_id]

      expected_root = event[:level] == :parent ? expected[:parent] : expected[:child]
      unless event[:root_object].equal?(expected_root)
        mismatches << "#{event[:level]} effective target #{event[:root_object].inspect} " \
                      "(object_id=#{event[:root_object_id]}) != own record #{expected_root.inspect} " \
                      "(object_id=#{expected_root.object_id})"
      end

      if event[:binding] == :profile && !event[:target_object].equal?(expected[:child])
        mismatches << "resolved child #{event[:target_object].inspect} != own child #{expected[:child].inspect}"
      end

      violations << {event: event, mismatches: mismatches} unless mismatches.empty?
    end

    return if violations.empty?

    # Lead the report with the shared binding that hosts the error double and
    # its deposited residue (the actual pollution seam), falling back to the
    # first misattributed context.
    offending_entry = violations.find { |v| v[:event][:binding] == :role } || violations.first
    offending = offending_entry[:event]
    residue   = role_binding.double_deposited_contexts || []
    leftover  = residue.find { |snapshot| snapshot[:call_id] == "call-A" } || residue.last
    expected  = expectations[offending[:scope]]

    message = +"\n[POLLUTED ITEM] shared #{offending[:level]} binding `#{offending[:binding]}` " \
              "(#{offending[:phase]}, scope=#{offending[:scope]}) received another call's effective context.\n"
    message << "  expected for scope #{offending[:scope].inspect}: " \
               "call=#{expected[:call_id]} actor=#{expected[:actor_id]} tenant=#{expected[:tenant_id]} " \
               "parent=#{expected[:parent].inspect} child=#{expected[:child].inspect}\n"
    message << "  actually delivered: #{offending_entry[:mismatches].join('; ')}\n"
    if leftover
      message << "  context left on the shared `role` binding by the failing error double: " \
                 "call=#{leftover[:call_id]} actor=#{leftover[:actor_id]} tenant=#{leftover[:tenant_id]} " \
                 "child=#{leftover[:root_object].inspect}\n"
    end
    message << "  misattributed binding items: " \
               "#{violations.map { |v| "#{v[:event][:level]}:`#{v[:event][:binding]}`/#{v[:event][:phase]}(scope=#{v[:event][:scope]})" }.uniq.join(', ')}\n"
    flunk(message)
  end

  describe "binding reuse isolation" do
    it "interleaves the failing nested setter call with a healthy call and keeps each parent and child" do
      fixtures        = build_call_fixtures
      account_a       = fixtures[:accounts][:a]
      account_b       = fixtures[:accounts][:b]
      documents       = fixtures[:documents]
      parameters      = fixtures[:parameters]
      expectations    = fixtures[:expectations]
      role_binding    = BindingReuseIsolation.shared_role_binding
      profile_binding = BindingReuseIsolation.parent_profile_binding

      COORD.failing_scope = :a

      # The healthy call B is driven re-entrantly from inside call A's failing
      # nested `role` setter, after the double deposited A's context on the
      # shared `role` binding and before A's failure unwinds.
      b_result = nil
      COORD.interleave = ->(_snapshot) do
        COORD.within(:b) do
          b_result = parse_call(account_b, documents[:b], parameters[:b])
        end
      end

      failure = assert_raises(BindingReuseIsolation::NestedDeserializationFailure) do
        COORD.within(:a) do
          parse_call(account_a, documents[:a], parameters[:a])
        end
      end

      assert_equal "call-A", failure.call_id
      assert_equal :role, failure.binding_name
      assert_same account_b, b_result, "the interleaved call must return its own parent record"

      assert_context_attribution!(expectations, role_binding)
      assert_shared_binding_reuse!
      assert_same profile_binding, BindingReuseIsolation.parent_profile_binding
      assert_same role_binding, BindingReuseIsolation.shared_role_binding

      # Healthy interleaved call: every record-style update lands on B's objects.
      assert_equal "acct-B", account_b.account_id
      assert_equal "B updated name", account_b.display_name,
        "[POLLUTED ITEM] parent field `display_name`: call-B update did not land on account_b"
      assert_equal 4, account_b.profile.clearance
      assert_equal "eu-west-2", account_b.profile.region
      assert_equal "operator-B", account_b.profile.role,
        "[POLLUTED ITEM] nested field `role` on shared ChildRepresenter `role` binding: " \
        "call-B value was written to the wrong child record"

      # Failed call A: its earlier parent/child fields were applied locally, the
      # failing `role` write did not happen, and B never reached A's objects.
      assert_equal "A updated name", account_a.display_name
      assert_equal 9, account_a.profile.clearance
      assert_equal "us-east-1", account_a.profile.region
      assert_equal "viewer", account_a.profile.role,
        "[POLLUTED ITEM] nested field `role`: failed call-A child was mutated by the interleaved call"
      refute_equal "operator-B", account_a.profile.role

      # The error double deposited A's context on the shared `role` binding first;
      # B's observation is a separate entry and A's residue stays identifiable.
      residue_calls = (role_binding.double_deposited_contexts || []).map { |snapshot| snapshot[:call_id] }
      assert_equal ["call-A", "call-B"], residue_calls
      leftover_a = role_binding.double_deposited_contexts.first
      assert_equal account_a.profile, leftover_a[:root_object]
      assert_equal "actor-A", leftover_a[:actor_id]
      assert_equal "tenant-A", leftover_a[:tenant_id]
    end

    it "normally reuses the compiled shared bindings after a failure and isolates the next call" do
      fixtures     = build_call_fixtures
      account_a    = fixtures[:accounts][:a]
      account_b    = fixtures[:accounts][:b]
      documents    = fixtures[:documents]
      parameters   = fixtures[:parameters]
      expectations = fixtures[:expectations]
      role_binding = BindingReuseIsolation.shared_role_binding

      COORD.failing_scope = :a

      failure = assert_raises(BindingReuseIsolation::NestedDeserializationFailure) do
        COORD.within(:a) do
          parse_call(account_a, documents[:a], parameters[:a])
        end
      end

      assert_equal "call-A", failure.call_id
      assert_equal :role, failure.binding_name

      # Right after the failure the shared `role` binding carries only the failed
      # call's deposited context - the residue a new reuse strategy must not let
      # the next call adopt.
      residue_after_failure = role_binding.double_deposited_contexts || []
      assert_equal 1, residue_after_failure.size
      assert_equal "call-A", residue_after_failure.first[:call_id]
      assert_equal account_a.profile, residue_after_failure.first[:root_object]

      # Normal reuse: the same compiled Parent/Child representers and the same
      # shared Binding instances serve a second healthy call with new objects
      # and new parameters.
      b_result = COORD.within(:b) do
        parse_call(account_b, documents[:b], parameters[:b])
      end

      assert_same account_b, b_result

      assert_context_attribution!(expectations, role_binding)
      assert_shared_binding_reuse!

      assert_equal "B updated name", account_b.display_name,
        "[POLLUTED ITEM] parent field `display_name`: reused binding delivered call-B to the wrong parent record"
      assert_equal 4, account_b.profile.clearance
      assert_equal "eu-west-2", account_b.profile.region
      assert_equal "operator-B", account_b.profile.role,
        "[POLLUTED ITEM] nested field `role` on shared `role` binding: " \
        "call-B object/parameters were contaminated by call-A residue"

      # The failed call's records keep only their own pre-failure state.
      assert_equal "A updated name", account_a.display_name
      assert_equal 9, account_a.profile.clearance
      assert_equal "us-east-1", account_a.profile.region
      assert_equal "viewer", account_a.profile.role
      refute_equal "operator-B", account_a.profile.role

      residue_calls = (role_binding.double_deposited_contexts || []).map { |snapshot| snapshot[:call_id] }
      assert_equal ["call-A", "call-B"], residue_calls
      leftover_a = role_binding.double_deposited_contexts.first
      assert_equal account_a.profile, leftover_a[:root_object]
      assert_equal "tenant-A", leftover_a[:tenant_id]
      assert_same role_binding, BindingReuseIsolation.shared_role_binding
    end
  end
end
