# frozen_string_literal: true

RSpec.describe "memoized resolution under concurrent first resolution" do
  # Raised by the factory on demand. One error is produced per actual factory
  # entry because a failed resolution is never memoized by the contract.
  class FactoryBroke < RuntimeError; end

  # Deterministic stand-in for two requests racing for the very first
  # resolution of the same key. Every factory entry parks on a Queue instead of
  # sleeping, so the example advances only through explicit, observable wait
  # points and never depends on thread scheduling or timing.
  class FirstResolutionRace
    attr_reader :factory_calls, :container, :observations

    def initialize
      @container = Dry::Container.new
      @factory_calls = 0
      @calls_mutex = Mutex.new
      @entered = Queue.new
      @release = Queue.new
      @observations = []
    end

    # Register the key under test plus an unrelated dependency. The factory
    # block receives the 1-based entry number so outcomes can vary per entry.
    def register_target(memoize:, &factory)
      race = self

      @container.register(:target, memoize: memoize) do
        entry = race.send(:enter_factory)
        factory.call(entry)
      end
      @container.register(:other) { "other-ok" }
      self
    end

    # A request resolving through the real public container entry point.
    def resolve_in_thread(name)
      Thread.new do
        Thread.current.name = name
        Thread.current.report_on_exception = false
        capture(name) { @container.resolve(:target) }
      end
    end

    # Wait point: a factory entry has started and is parked on the gate.
    def wait_until_factory_entered
      @entered.pop
    end

    # Wait point: the thread has parked on the memoize mutex, proving it waits
    # for the running factory instead of entering the factory itself.
    def wait_until_blocked(thread)
      deadline = Time.now + 2
      sleep(0.001) until thread.stop? || Time.now > deadline
      raise "expected #{thread.name} to block, status=#{thread.status.inspect}" unless thread.stop?
    end

    # Release one parked factory entry.
    def release_one
      @release.push(:go)
    end

    # Resolve on the main thread, then gate the fresh factory entry the same
    # way as every other entry. Returns the captured public-call outcome.
    def resolve_follow_up
      thread = Thread.new do
        Thread.current.name = "follow-up"
        Thread.current.report_on_exception = false
        capture("follow-up") { @container.resolve(:target) }
      end
      wait_until_factory_entered
      wait_until_blocked(thread)
      release_one
      thread.join[:outcome]
    end

    def outcome_of(thread)
      thread.join[:outcome]
    end

    # Drain any still-parked gate so a failed assertion cannot deadlock the run.
    def abandon!
      release_one until @entered.empty?
    end

    private

    def enter_factory
      entry = @calls_mutex.synchronize { @factory_calls += 1 }
      @entered.push(entry)
      @release.pop
      entry
    end

    def capture(name)
      value = yield
      @observations << { thread: name, returned: value }
      Thread.current[:outcome] = [:returned, value]
    rescue StandardError => error
      @observations << { thread: name, raised: error }
      Thread.current[:outcome] = [:raised, error]
    end
  end

  describe "when the first resolver's factory raises" do
    let(:race) do
      FirstResolutionRace.new.register_target(memoize: true) do
        raise FactoryBroke, "factory exploded"
      end
    end

    it "releases the second resolver with its own failure and caches nothing" do
      first = race.resolve_in_thread("first")
      expect(race.wait_until_factory_entered).to be(1)

      second = race.resolve_in_thread("second")
      race.wait_until_blocked(second)
      expect(race.factory_calls).to be(1)

      # An unrelated, already-registered dependency still resolves while the
      # target factory is running: the per-item lock does not freeze the
      # container. This business result is observed separately from the
      # in-flight factory state.
      expect(race.container.resolve(:other)).to eq("other-ok")
      expect(race.factory_calls).to be(1)

      race.release_one
      first_outcome = race.outcome_of(first)
      expect(first_outcome).to include(:raised, an_instance_of(FactoryBroke))
      first_error = first_outcome.last

      # The raised error is not memoized: the waiting resolver re-enters the
      # factory after the mutex is released and fails on its own terms.
      expect(race.wait_until_factory_entered).to be(2)
      race.wait_until_blocked(second)
      race.release_one
      second_outcome = race.outcome_of(second)

      expect(second_outcome.first).to eq(:raised)
      expect(second_outcome.last).to be_instance_of(FactoryBroke)
      expect(second_outcome.last).not_to be(first_error)
      expect(race.factory_calls).to be(2)
      expect(race.observations.filter_map { |item| item[:raised] }.size).to be(2)
    ensure
      race&.abandon!
    end
  end

  describe "when the factory returns a falsey value" do
    [nil, false].each do |falsey|
      context "(#{falsey.inspect})" do
        let(:race) do
          FirstResolutionRace.new.register_target(memoize: true) { falsey }
        end

        it "hands the waiting resolver the falsey result but re-runs the factory" do
          first = race.resolve_in_thread("first")
          expect(race.wait_until_factory_entered).to be(1)

          second = race.resolve_in_thread("second")
          race.wait_until_blocked(second)
          expect(race.factory_calls).to be(1)
          expect(race.container.resolve(:other)).to eq("other-ok")

          race.release_one
          expect(race.outcome_of(first)).to eq([:returned, falsey])

          # The waiting resolver receives the same falsey business value, but
          # it is produced by its own factory entry rather than a cached item.
          expect(race.wait_until_factory_entered).to be(2)
          race.wait_until_blocked(second)
          race.release_one
          expect(race.outcome_of(second)).to eq([:returned, falsey])
          expect(race.factory_calls).to be(2)

          # Locked-in contract: falsey values are never memoized because the
          # item uses `||=`, so the next normal public call enters the factory
          # again instead of reading a cached value.
          expect(race.resolve_follow_up).to eq([:returned, falsey])
          expect(race.factory_calls).to be(3)

          observed = race.observations.map { |item| item.fetch(:returned) }
          expect(observed).to eq([falsey, falsey, falsey])
        ensure
          race&.abandon!
        end
      end
    end
  end

  describe "when the factory later returns an object" do
    let(:race) do
      FirstResolutionRace.new.register_target(memoize: true) { Object.new }
    end

    it "caches one identity for every later read, unlike a non-memoized item" do
      first = race.resolve_in_thread("first")
      expect(race.wait_until_factory_entered).to be(1)

      second = race.resolve_in_thread("second")
      race.wait_until_blocked(second)
      expect(race.factory_calls).to be(1)
      expect(race.container.resolve(:other)).to eq("other-ok")

      race.release_one
      first_outcome = race.outcome_of(first)
      expect(first_outcome.first).to eq(:returned)
      cached = first_outcome.last

      # The waiting resolver never enters the factory: it receives the object
      # cached by the first resolver once the mutex is released.
      expect(race.outcome_of(second)).to eq([:returned, cached])
      expect(race.factory_calls).to be(1)

      # Two more normal reads keep returning the identical cached object.
      second_read = race.container.resolve(:target)
      third_read = race.container.resolve(:target)
      expect(second_read).to be(cached)
      expect(third_read).to be(cached)
      expect(race.factory_calls).to be(1)

      # Control group: a plain callable registration without memoize builds a
      # fresh object on every public resolution.
      race.container.register(:plain) { Object.new }
      plain_first = race.container.resolve(:plain)
      plain_second = race.container.resolve(:plain)
      expect(plain_first).not_to be(plain_second)
      expect(plain_first).not_to be(cached)
    ensure
      race&.abandon!
    end
  end
end
