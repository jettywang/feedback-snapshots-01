# frozen_string_literal: true

require_relative "../spec_helper"

RSpec.describe Dry::Container::Manifest do
  let(:container) { Dry::Container.new }

  # A deliberately simple in-memory "internal client". Its inspect output
  # carries a secret marker so the spec can prove the manifest never leaks
  # registered objects or their representation.
  let(:client_class) do
    Class.new do
      attr_reader :name

      def initialize(name)
        @name = name
      end

      def inspect
        "#<InternalClient name=#{@name} secret=SUPER_SECRET_INTERNAL_TOKEN>"
      end
    end
  end

  describe "state observation without construction" do
    it "reports registered values as ready and untouched factories as pending" do
      container.register(:known, client_class.new("known"))
      container.register(:lazy_factory) { client_class.new("lazy") }
      container.register(:memoized_factory, memoize: true) { client_class.new("memo") }
      container.register(:proc_as_value, -> { client_class.new("proc") }, call: false)

      manifest = container.manifest

      states = manifest.statuses

      expect(states).to eq(
        "known" => :ready,
        "lazy_factory" => :pending,
        "memoized_factory" => :pending,
        "proc_as_value" => :ready
      )
      expect(manifest.ready_map).to eq(
        "known" => true,
        "lazy_factory" => false,
        "memoized_factory" => false,
        "proc_as_value" => true
      )
    end

    it "never calls factories while reading the manifest in any output form" do
      calls = {a: 0, b: 0, c: 0}

      container.register(:a, memoize: true) { calls[:a] += 1; client_class.new("a") }
      container.register(:b) { calls[:b] += 1; client_class.new("b") }
      container.register(:c, approved: true) { calls[:c] += 1; client_class.new("c") }

      3.times do
        container.manifest
        container.manifest.rows
        container.manifest.to_h
        container.manifest.render
        container.manifest.each { |_entry| }
        container.public_manifest
        container.public_manifest.rows
      end

      expect(calls).to eq(a: 0, b: 0, c: 0)
    end

    it "does not block on a construction held by another thread" do
      started = Queue.new
      release = Queue.new
      calls = 0

      container.register(:paused, memoize: true) do
        calls += 1
        started.push(true)
        release.pop
        client_class.new("paused")
      end

      resolver = Thread.new { container.resolve(:paused) }
      started.pop

      reader = Thread.new { container.manifest.to_a }
      completed = reader.join(2)

      expect(completed).not_to be_nil
      expect(reader.alive?).to be(false)
      expect(calls).to be(1)

      release.push(true)
      resolver.join
    end
  end

  describe "controlled public output" do
    before do
      container.register(:duty_client, memoize: true, public: true) { client_class.new("duty") }
      container.register(:known_dependency, client_class.new("known"), public: true)
      container.register(:idle_public, memoize: true, public: true) { client_class.new("idle") }

      container.namespace(:internal) do
        register(:secret_client) { client_class.new("secret") }

        namespace(:credentials) do
          register(:token) { client_class.new("token") }
        end
      end

      container.namespace(:duty) do
        register(:report_client, memoize: true, public: true) { client_class.new("report") }
      end
    end

    it "lists only approved registrations and keeps nested unapproved keys private" do
      public_names = container.public_manifest.names

      expect(public_names).to match_array(%w[duty_client known_dependency idle_public duty.report_client])
      expect(public_names).not_to include("internal.secret_client", "internal.credentials.token")

      # The internal registrations still exist in the real registry.
      expect(container.keys).to include("internal.secret_client", "internal.credentials.token")

      full = container.manifest
      internal = full.entries.select { |entry| entry.name.start_with?("internal.") }

      expect(internal.map(&:name)).to match_array(%w[internal.secret_client internal.credentials.token])
      expect(internal).to all(have_attributes(approved?: false, pending?: true))
    end

    it "accepts approval markers under their aliases" do
      container.register(:via_approved, -> { client_class.new("x") }, approved: true)
      container.register(:via_exposed, -> { client_class.new("x") }, exposed: true)
      container.register(:via_visible, -> { client_class.new("x") }, visible: true)
      container.register(:explicitly_hidden, -> { client_class.new("x") }, public: false)

      names = container.public_manifest.names

      expect(names).to include("via_approved", "via_exposed", "via_visible")
      expect(names).not_to include("explicitly_hidden")
    end

    it "supports an explicit allowlist, denylist and namespace scope" do
      allowlisted = container.public_manifest(only: %i[internal.secret_client duty_client])

      expect(allowlisted.names).to match_array(%w[internal.secret_client duty_client])
      expect(allowlisted.entries).to all(have_attributes(approved?: true))

      excepted = container.manifest(except: ["duty_client", "duty.report_client"])

      expect(excepted.names).not_to include("duty_client", "duty.report_client")
      expect(excepted.names).to include("internal.secret_client")

      scoped = container.manifest(namespace: "internal")

      expect(scoped.names).to match_array(%w[internal.secret_client internal.credentials.token])

      # The prefix boundary is respected: "inte" is not the "internal" namespace.
      expect(container.manifest(namespace: "inte").names).to be_empty
    end

    it "supports a block predicate for custom controlled output" do
      entries = container.manifest { |entry| entry.name.start_with?("duty.") }

      expect(entries.names).to eq(["duty.report_client"])
    end

    it "releases only safe fields and never leaks registered objects or inspect" do
      output = container.public_manifest.rows

      expect(output.size).to be(4)
      output.each do |row|
        expect(row.keys).to eq(%i[name state ready approved])
        expect(row[:name]).to be_a(String)
        expect(%i[ready preparing pending]).to include(row[:state])
        expect([true, false]).to include(row[:ready])
        expect(row[:approved]).to be(true)
      end

      rendered = container.public_manifest.render
      inspected = container.public_manifest.inspect

      expect(rendered).not_to include("SUPER_SECRET_INTERNAL_TOKEN")
      expect(inspected).not_to include("SUPER_SECRET_INTERNAL_TOKEN")
      expect(container.manifest.render).not_to include("SUPER_SECRET_INTERNAL_TOKEN")
    end

    it "exposes the entry through semantic aliases" do
      expect(container.ledger.names).to eq(container.manifest.names)
      expect(container.dependency_manifest.names).to eq(container.manifest.names)
      expect(container.public_ledger.names).to eq(container.public_manifest.names)
      expect(container.dependencies.names).to eq(container.public_manifest.names)
    end
  end

  describe "paused constructor compared across two manifest reads" do
    it "shows preparing while the factory is paused and ready after real resolution" do
      builder_calls = 0
      started = Queue.new
      release = Queue.new

      container.register(:duty_client, memoize: true, public: true) do
        builder_calls += 1
        started.push(true)
        release.pop
        client_class.new("duty-client")
      end

      container.register(:known_object, client_class.new("known-object"), public: true)

      cached_calls = 0
      container.register(:already_cached, memoize: true, public: true) do
        cached_calls += 1
        client_class.new("already-cached")
      end
      container.resolve(:already_cached)
      expect(cached_calls).to be(1)

      idle_calls = 0
      container.register(:never_built, memoize: true, public: true) do
        idle_calls += 1
        client_class.new("never-built")
      end

      secret_calls = 0
      container.namespace(:internal) do
        register(:secret_client) do
          secret_calls += 1
          client_class.new("secret")
        end
      end

      # The real internal resolution runs on a worker thread and pauses inside
      # the counting constructor at its "started" point.
      resolution = Thread.new { container.resolve(:duty_client) }
      started.pop

      expect(builder_calls).to be(1)

      # First public display, read while the constructor is still paused.
      first_manifest = container.public_manifest
      first_display = first_manifest.rows.map { |row| [row[:name], row[:state], row[:ready]] }
      first_states = first_manifest.statuses

      expect(first_states["duty_client"]).to eq(:preparing)
      expect(first_states["known_object"]).to eq(:ready)
      expect(first_states["already_cached"]).to eq(:ready)
      expect(first_states["never_built"]).to eq(:pending)

      duty_first = first_manifest.entries.find { |entry| entry.name == "duty_client" }
      expect(duty_first).to have_attributes(preparing?: true, ready?: false, pending?: false, approved?: true)
      expect(duty_first[:state]).to eq(:preparing)
      expect(duty_first["ready"]).to be(false)
      expect(first_manifest.rows.find { |row| row[:name] == "duty_client" }).to include(
        state: :preparing, ready: false, approved: true
      )

      # The unauthorized nested registration is absent from the public display
      # but observable in the full ledger without constructing it.
      expect(first_manifest.names).not_to include("internal.secret_client")
      full_during_pause = container.manifest
      expect(full_during_pause.statuses["internal.secret_client"]).to eq(:pending)
      expect(full_during_pause.entries.find { |e| e.name == "internal.secret_client" }).to have_attributes(approved?: false)

      # Reading the displays must not advance any constructor.
      expect(builder_calls).to be(1)
      expect(cached_calls).to be(1)
      expect(idle_calls).to be(0)
      expect(secret_calls).to be(0)

      # Let the real internal resolution finish.
      release.push(true)
      resolved = resolution.value

      expect(resolution).to_not be_alive
      expect(resolved).to be_a(client_class)
      expect(resolved.name).to eq("duty-client")
      expect(builder_calls).to be(1)

      # Normal internal resolution keeps returning the same real, cached object.
      expect(container.resolve(:duty_client)).to be(resolved)
      expect(builder_calls).to be(1)

      # Second public display after the genuine resolution completed.
      second_manifest = container.public_manifest
      second_display = second_manifest.rows.map { |row| [row[:name], row[:state], row[:ready]] }
      second_states = second_manifest.statuses

      expect(second_states["duty_client"]).to eq(:ready)
      expect(second_states["known_object"]).to eq(:ready)
      expect(second_states["already_cached"]).to eq(:ready)
      expect(second_states["never_built"]).to eq(:pending)

      duty_second = second_manifest.entries.find { |entry| entry.name == "duty_client" }
      expect(duty_second).to have_attributes(ready?: true, preparing?: false, pending?: false)

      # The two ordered displays differ only in the paused dependency's
      # preparing -> ready transition.
      expect(first_display.map(&:first)).to eq(second_display.map(&:first))

      changes = first_display.each_with_index.filter_map do |first_row, index|
        second_row = second_display[index]
        [first_row, second_row] if first_row != second_row
      end

      expect(changes.size).to be(1)
      expect(changes.first).to eq([
        ["duty_client", :preparing, false],
        ["duty_client", :ready, true]
      ])

      # Manifest re-reads and the extra internal resolve did not build anything
      # beyond the single paused construction; the nested secret factory was
      # never invoked by the reporting path.
      container.public_manifest.rows
      container.manifest.rows
      expect(builder_calls).to be(1)
      expect(cached_calls).to be(1)
      expect(idle_calls).to be(0)
      expect(secret_calls).to be(0)

      # The nested unauthorized registration remains registered and untouched.
      expect(container.key?("internal.secret_client")).to be(true)
      expect(container.public_manifest.names).not_to include("internal.secret_client")
    ensure
      release.push(true) if defined?(release)
      resolution&.join(2)
    end
  end

  describe "with a class-level (extended) container" do
    let(:klass) { Class.new { extend Dry::Container::Mixin } }

    it "provides the manifest entry on the class container" do
      klass.register(:svc, -> { Object.new }, public: true)

      manifest = klass.public_manifest

      expect(manifest.names).to eq(["svc"])
      expect(manifest.statuses["svc"]).to eq(:pending)
    end
  end
end
