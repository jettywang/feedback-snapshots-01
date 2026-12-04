# frozen_string_literal: true

RSpec.describe "nested stub rollback (integration regression)" do
  # Raised inside the inner double to simulate a dependency that fails while it
  # is being initialized for the first time.
  DependencyInitializationError = Class.new(StandardError)

  # Ordered audit trail. Every interaction goes through the public
  # register/resolve/stub/unstub entry points, so the sequence recorded here is
  # exactly what a real application would observe.
  class EventLog
    attr_reader :events

    def initialize
      @events = []
    end

    def record(type, **payload)
      @events << payload.merge(type: type, seq: @events.size)
    end

    def of_type(type)
      @events.select { |event| event[:type] == type }
    end

    def registrations_for(container_name)
      of_type(:register).select { |event| event[:container] == container_name }
    end

    def sequence_of(*types)
      @events.map { |event| event[:type] }.select { |type| types.include?(type) }
    end
  end

  # Real application object built by the memoized factories under test.
  class Service
    attr_reader :name

    def initialize(name)
      @name = name
    end
  end

  # Adapter over the stub handling shipped with dry-container. Doubles live in
  # a separate `_stubs` hash and never touch the registered Item objects, so the
  # memoization cache of a Memoizable item is left exactly as it was.
  class ShippedStubAdapter
    def stub(container, key, value)
      container.stub(key, value)
    end

    def unstub(container, *keys)
      container.unstub(*keys)
    end
  end

  # Control double: a value-only stub implementation that restores the
  # registered item on rollback but discards its cache state. It captures the
  # two failure modes this regression must be able to tell apart:
  #
  #   * eager capture resolves a never-resolved factory while stubbing
  #     (premature creation),
  #   * restoring a fresh Memoizable rebuilds an already cached instance on the
  #     next resolve (duplicate construction) and loses object identity.
  class ValueOnlyStubAdapter
    def initialize
      @snapshots = Hash.new { |hash, key| hash[key] = {} }
    end

    def stub(container, key, value)
      key = key.to_s
      snapshots = @snapshots[container.object_id]
      snapshots[key] = container._container.fetch(key)

      # BUG: snapshotting the "value" eagerly runs a never-resolved factory.
      snapshots[key].call

      container._container[key] =
        Dry::Container::Item::Callable.new(value, call: false)
    end

    def unstub(container, *keys)
      snapshots = @snapshots[container.object_id]
      keys = snapshots.keys if keys.empty?

      keys.each do |key|
        key = key.to_s
        original = snapshots.delete(key)
        next unless original

        container._container[key] = restore(original)
      end
    end

    private

    def restore(item)
      return item unless item.is_a?(Dry::Container::Item::Memoizable)

      # BUG: the registered value is restored but its memoized instance is not,
      # so the next real resolve builds the object a second time.
      Dry::Container::Item::Memoizable.new(item.item, item.options)
    end
  end

  # Builds one container with two memoized factories and returns call counters
  # for each factory, so construction count is observable without touching any
  # private state.
  def build_container(name, log)
    container = Dry::Container.new
    container.enable_stubs!

    database_calls = 0
    container.register(:database, -> {
      database_calls += 1
      log.record(:factory_call, container: name, key: "database", memoize: true)
      Service.new("#{name}-database")
    }, memoize: true)
    log.record(:register, container: name, key: "database", memoize: true)

    service_calls = 0
    container.register(:service, -> {
      service_calls += 1
      log.record(:factory_call, container: name, key: "service", memoize: true)
      Service.new("#{name}-service")
    }, memoize: true)
    log.record(:register, container: name, key: "service", memoize: true)

    [container, -> { database_calls }, -> { service_calls }]
  end

  def resolve_and_log(container, name, key, log)
    log.record(:resolve, container: name, key: key.to_s)
    container.resolve(key)
  end

  # Runs the deterministic two-level scenario against one stub adapter and
  # returns every fact the contract assertions need.
  def run_scenario(adapter, log)
    service_double = Object.new
    inner_dependency_double = Object.new

    memoized, memoized_database_calls, memoized_service_calls =
      build_container("memoized", log)
    lazy, lazy_database_calls, lazy_service_calls =
      build_container("lazy", log)

    # One container has the dependencies memoized already; the other must wait
    # for its first real resolve before either factory runs.
    memoized_database_before = memoized.resolve(:database)
    memoized_service_before = memoized.resolve(:service)

    # Outer double: stand in for the service in both independent containers.
    adapter.stub(memoized, :service, service_double)
    log.record(:stub, container: "memoized", key: "service")
    adapter.stub(lazy, :service, service_double)
    log.record(:stub, container: "lazy", key: "service")

    inner_error = nil

    begin
      # Inner double: simulate one failed dependency initialization.
      adapter.stub(lazy, :database, inner_dependency_double)
      log.record(:stub, container: "lazy", key: "database")

      # While the inner double is active, the outer container resolves another
      # already registered dependency through its own outer double.
      outer_service_during_inner =
        resolve_and_log(memoized, "memoized", :service, log)
      inner_dependency_seen =
        resolve_and_log(lazy, "lazy", :database, log)

      raise DependencyInitializationError, "inner initialization failed"
    rescue DependencyInitializationError => error
      inner_error = error
      log.record(:exception, container: "lazy", key: "database",
                            message: error.message)

      # Roll back only the inner double; the outer service doubles stay active.
      adapter.unstub(lazy, :database)
      log.record(:unstub, container: "lazy", key: "database")
    end

    outer_service_after_inner =
      resolve_and_log(memoized, "memoized", :service, log)
    lazy_service_after_inner =
      resolve_and_log(lazy, "lazy", :service, log)

    # Exit every double and exercise the real resolve entry points.
    adapter.unstub(memoized, :service)
    log.record(:unstub, container: "memoized", key: "service")
    adapter.unstub(lazy, :service)
    log.record(:unstub, container: "lazy", key: "service")

    memoized_service_after =
      resolve_and_log(memoized, "memoized", :service, log)
    memoized_database_after =
      resolve_and_log(memoized, "memoized", :database, log)

    lazy_service_after =
      resolve_and_log(lazy, "lazy", :service, log)
    lazy_database_after =
      resolve_and_log(lazy, "lazy", :database, log)

    {
      log: log,
      inner_error: inner_error,
      service_double: service_double,
      inner_dependency_double: inner_dependency_double,
      outer_service_during_inner: outer_service_during_inner,
      inner_dependency_seen: inner_dependency_seen,
      outer_service_after_inner: outer_service_after_inner,
      lazy_service_after_inner: lazy_service_after_inner,
      memoized_service_before: memoized_service_before,
      memoized_database_before: memoized_database_before,
      memoized_service_after: memoized_service_after,
      memoized_database_after: memoized_database_after,
      lazy_service_after: lazy_service_after,
      lazy_database_after: lazy_database_after,
      memoized_database_calls: memoized_database_calls.call,
      memoized_service_calls: memoized_service_calls.call,
      lazy_database_calls: lazy_database_calls.call,
      lazy_service_calls: lazy_service_calls.call
    }
  end

  shared_examples "the nested stub rollback contract" do |adapter|
    let(:log) { EventLog.new }
    let(:result) { run_scenario(adapter, log) }

    it "keeps the outer double alive while the failed inner double is rolled back" do
      expect(result[:inner_error]).to be_a(DependencyInitializationError)
      expect(result[:inner_dependency_seen]).to be(result[:inner_dependency_double])
      expect(result[:outer_service_during_inner]).to be(result[:service_double])
      expect(result[:outer_service_after_inner]).to be(result[:service_double])
      expect(result[:lazy_service_after_inner]).to be(result[:service_double])
    end

    it "preserves cached object identity after every double is removed" do
      expect(result[:memoized_service_after]).to be(result[:memoized_service_before])
      expect(result[:memoized_database_after]).to be(result[:memoized_database_before])
    end

    it "keeps cached memoized factories at a single construction each" do
      expect(result[:memoized_database_calls]).to be(1)
      expect(result[:memoized_service_calls]).to be(1)
    end

    it "does not build the lazy dependency until its first real resolve" do
      expect(result[:lazy_database_calls]).to be(1)
      expect(result[:lazy_service_calls]).to be(1)
      expect(result[:lazy_database_after]).to be_a(Service)
      expect(result[:lazy_service_after]).to be_a(Service)
    end

    it "keeps the two identically keyed containers independent after rollback" do
      expect(result[:lazy_service_after]).not_to be(result[:memoized_service_after])
      expect(result[:lazy_database_after]).not_to be(result[:memoized_database_after])
    end

    it "records registrations, factories, identity points and exceptions in order" do
      registrations = result[:log].registrations_for("memoized")
      expect(registrations.map { |event| event[:key] }).to eq(%w[database service])
      expect(registrations).to all(include(memoize: true))

      expect(result[:log].sequence_of(:stub, :exception, :unstub)).to eq(
        %i[
          stub stub stub
          exception unstub
          unstub unstub
        ]
      )

      database_events = result[:log].of_type(:factory_call)
        .select { |event| event[:key] == "database" }
      expect(database_events.map { |event| event[:container] })
        .to eq(%w[memoized lazy])
      expect(database_events).to all(include(memoize: true))
    end
  end

  describe "with the shipped Dry::Container::Stub entry points" do
    include_examples "the nested stub rollback contract", ShippedStubAdapter.new
  end

  describe "with a value-only control double that forgets cache state" do
    let(:log) { EventLog.new }
    let(:result) { run_scenario(ValueOnlyStubAdapter.new, log) }

    # Violates "does not build the lazy dependency until its first real resolve":
    # the eager snapshot runs each never-resolved factory while stubbing.
    it "is detected creating lazy dependencies prematurely" do
      expect(result[:lazy_database_calls]).to be > 1
      expect(result[:lazy_service_calls]).to be > 1
    end

    # Violates "preserves cached object identity" and "single construction":
    # rollback rebuilds the stubbed Memoizable key without carrying the cached
    # instance, so the memoized service is constructed a second time.
    it "is detected rebuilding an already cached instance after rollback" do
      expect(result[:memoized_service_calls]).to be > 1
      expect(result[:memoized_service_after]).not_to be(result[:memoized_service_before])
    end
  end
end
