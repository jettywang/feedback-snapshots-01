# frozen_string_literal: true

require "minitest/autorun"
require "fileutils"
require "tmpdir"
require "timeout"

$LOAD_PATH.unshift(File.expand_path("../lib", __dir__))
require "rack"
require "rack/mock"

class TestFileMapping < Minitest::Test
  def clock
    Process.clock_gettime(Process::CLOCK_MONOTONIC)
  end

  def observe(timeout: 1.0, interval: 0.005)
    deadline = clock + timeout
    loop do
      result = yield
      return result if result
      return nil if clock >= deadline

      sleep interval
    end
  end

  def drain_queue(queue)
    items = []
    loop { items << queue.pop(true) }
  rescue ThreadError
    items
  end

  def build_generation(root, id, files:, headers: {})
    FileUtils.mkdir_p(root)
    files.each do |name, content|
      path = File.join(root, name)
      FileUtils.mkdir_p(File.dirname(path))
      File.binwrite(path, content)
    end
    Rack::FileMapping::Generation.new(id, root, headers: headers)
  end

  def with_pair(&block)
    Dir.mktmpdir("rack-file-mapping-") do |dir|
      old_root = File.join(dir, "mount-old")
      new_root = File.join(dir, "mount-new")
      old_content = "OLD-GENERATION-" + ("a" * 70_000)
      new_content = "NEW-GENERATION-" + ("b" * 70_000)
      old_gen = build_generation(old_root, "mount-old",
                                files: { "same.txt" => "old-same-body",
                                         "slow.bin" => old_content,
                                         "index-only.txt" => "old-index" },
                                headers: { "x-mapping-label" => "old-label" })
      new_gen = build_generation(new_root, "mount-new",
                                files: { "same.txt" => "new-same-body",
                                         "slow.bin" => new_content,
                                         "index-only.txt" => "new-index" },
                                headers: { "x-mapping-label" => "new-label" })
      registry = Rack::FileMapping::Registry.new
      registry.register(old_gen)
      registry.register(new_gen)
      registry.activate(old_gen)
      block.call(dir, old_gen, new_gen, registry, old_content, new_content)
    end
  end

  def test_generation_resolves_paths_inside_root_and_rejects_traversal
    with_pair do |_dir, old_gen, _new_gen, _registry, _old, _new|
      assert_equal File.join(old_gen.root, "same.txt"), old_gen.resolve("/same.txt")
      assert_equal File.join(old_gen.root, "sub", "x"),
                   old_gen.resolve("/sub/./x")

      assert_raises(ArgumentError) do
        old_gen.resolve("/\0etc/passwd")
      end
    end
  end

  def test_activate_switches_current_atomically_and_supports_rollback
    with_pair do |_dir, old_gen, new_gen, registry, _old, _new|
      assert_equal "mount-old", registry.current_id
      assert_same old_gen, registry.current

      previous = registry.activate(new_gen)
      assert_same old_gen, previous
      assert_equal "mount-new", registry.current_id
      assert_same new_gen, registry.current

      registry.activate_id("mount-old")
      assert_equal "mount-old", registry.current_id
      assert_same old_gen, registry.current

      assert_raises(KeyError) { registry.activate_id("missing") }
    end
  end

  def test_accept_pins_current_generation_and_counts_leases
    with_pair do |_dir, old_gen, _new_gen, registry, _old, _new|
      lease = registry.accept("/same.txt")
      assert_same old_gen, lease.generation
      assert_equal File.join(old_gen.root, "same.txt"), lease.path
      assert_equal 1, registry.lease_count("mount-old")
      refute lease.released?

      assert_same nil, registry.release(lease)
      assert lease.released?
      assert_equal 0, registry.lease_count("mount-old")

      # Releasing the same lease again is a no-op.
      assert_nil registry.release(lease)
      assert_equal 0, registry.lease_count
    end
  end

  def test_retired_generation_is_evicted_when_last_lease_ends
    closed = []
    Dir.mktmpdir("rack-file-mapping-evict-") do |dir|
      gen_a = Rack::FileMapping::Generation.new("a", File.join(dir, "a")) { closed << "a" }
      gen_b = Rack::FileMapping::Generation.new("b", File.join(dir, "b")) { closed << "b" }
      FileUtils.mkdir_p(gen_a.root)
      FileUtils.mkdir_p(gen_b.root)
      registry = Rack::FileMapping::Registry.new
      registry.activate(gen_a)
      lease_a = registry.accept("/x")

      registry.activate(gen_b) # a is retired while its download is in flight
      assert_equal ["a", "b"], registry.retained_ids.sort

      evicted = registry.release(lease_a)
      assert_same gen_a, evicted
      assert gen_a.closed?
      assert_includes closed, "a"
      assert_nil registry["a"]
      assert_includes registry.retained_ids, "b"
      refute gen_b.closed?
    end
  end

  def test_current_generation_is_never_evicted_on_lease_release
    with_pair do |_dir, old_gen, _new_gen, registry, _old, _new|
      lease = registry.accept("/same.txt")
      registry.release(lease)
      assert_same old_gen, registry["mount-old"]
      refute old_gen.closed?
      assert_equal ["mount-old", "mount-new"].sort, registry.retained_ids.sort
    end
  end

  def test_files_app_headers_and_body_belong_to_the_same_generation
    with_pair do |_dir, _old_gen, new_gen, registry, _old, _new|
      app = Rack::FileMapping::Files.new(registry)
      request = lambda { |path, method = "GET"|
        Rack::MockRequest.new(app).request(method, path)
      }

      response = request.call("/same.txt")
      assert_equal 200, response.status
      assert_equal "mount-old", response.headers["x-file-generation"]
      assert_equal "old-label", response.headers["x-mapping-label"]
      assert_equal "old-same-body", response.body
      assert_equal "13", response.headers[Rack::CONTENT_LENGTH]
      assert_equal 0, registry.lease_count

      registry.activate(new_gen)
      response = request.call("/same.txt")
      assert_equal 200, response.status
      assert_equal "mount-new", response.headers["x-file-generation"]
      assert_equal "new-label", response.headers["x-mapping-label"]
      assert_equal "new-same-body", response.body
      assert_equal 0, registry.lease_count

      registry.activate_id("mount-old")
      response = request.call("/same.txt")
      assert_equal "mount-old", response.headers["x-file-generation"]
      assert_equal "old-same-body", response.body
    end
  end

  def test_files_app_serves_index_head_and_error_statuses
    with_pair do |_dir, old_gen, _new_gen, registry, _old, _new|
      app = Rack::FileMapping::Files.new(registry)

      index = Rack::MockRequest.new(app).get("/")
      assert_equal 200, index.status
      assert_equal "mount-old", index.headers["x-file-generation"]
      assert_includes index.body, "same.txt\n"
      assert_includes index.body, "slow.bin\n"
      assert_equal 0, registry.lease_count

      head = Rack::MockRequest.new(app).request("HEAD", "/same.txt")
      assert_equal 200, head.status
      assert_equal "13", head.headers[Rack::CONTENT_LENGTH]
      assert_equal "", head.body
      assert_equal 0, registry.lease_count

      missing = Rack::MockRequest.new(app).get("/missing.txt")
      assert_equal 404, missing.status

      post = Rack::MockRequest.new(app).post("/same.txt")
      assert_equal 405, post.status
      assert_equal "GET, HEAD", post.headers["allow"]

      traversal = Rack::MockRequest.new(app).get("/../../../../etc/passwd")
      assert_includes [400, 404], traversal.status
      refute_includes traversal.body, "root:"
    end
  end

  def test_sendfile_delegation_pins_the_accepted_generation_path
    with_pair do |_dir, old_gen, new_gen, registry, _old, _new|
      app = Rack::Builder.new do
        use Rack::Sendfile, "x-sendfile"
        run Rack::FileMapping::Files.new(registry)
      end.to_app

      old_response = Rack::MockRequest.new(app).get("/same.txt")
      assert_equal 200, old_response.status
      assert_equal "mount-old", old_response.headers["x-file-generation"]
      old_path = old_response.headers["x-sendfile"]
      assert_equal File.join(old_gen.root, "same.txt"), old_path
      assert_equal "", old_response.body

      # The rule switches before the delegated downstream opens the path.
      registry.activate(new_gen)
      new_response = Rack::MockRequest.new(app).get("/same.txt")
      assert_equal File.join(new_gen.root, "same.txt"), new_response.headers["x-sendfile"]

      # The downstream still opens the exact old-generation file.
      assert_equal "old-same-body", File.binread(old_path)
      assert_equal "new-same-body", File.binread(new_response.headers["x-sendfile"])
      assert_equal 0, registry.lease_count
    end
  end

  def test_online_switch_keeps_inflight_downloads_on_acceptance_mapping
    Timeout.timeout(30) do
      with_pair do |_dir, old_gen, new_gen, registry, old_content, new_content|
        opened = []
        opened_mutex = Mutex.new
        record_open = lambda do |generation, path, io|
          opened_mutex.synchronize { opened << [generation.id, path, io.fileno] }
        end

        mapping_app = Rack::FileMapping::Files.new(registry, on_open: record_open)

        started = Queue.new
        release_gate = Queue.new

        gated_body_class = Class.new do
          def initialize(iterator, started, gate)
            @iterator = iterator
            @started = started
            @gate = gate
          end

          def each
            first_chunk = true
            @iterator.each do |chunk|
              if first_chunk
                @started.push(true)
                @gate.pop
                first_chunk = false
              end
              yield chunk
            end
          end

          def close
            @iterator.close
          end
        end

        slow_app = lambda do |_env|
          lease = registry.accept("/slow.bin")
          iterator = Rack::FileMapping::Iterator.new(lease, on_open: record_open)
          body = Rack::BodyProxy.new(gated_body_class.new(iterator, started, release_gate)) do
            registry.release(lease)
          end
          [200,
           { Rack::CONTENT_TYPE => "application/octet-stream",
             Rack::CONTENT_LENGTH => File.size(lease.path).to_s,
             "x-file-generation" => lease.generation.id },
           body]
        end

        router = lambda do |env|
          if env["PATH_INFO"] == "/slow.bin"
            slow_app.call(env)
          else
            mapping_app.call(env)
          end
        end

        # Two long downloads are accepted under mount-old and pause after the
        # backend has opened the old-generation file.
        slow_responses = 2.times.map do
          Thread.new { Rack::MockRequest.new(router).get("/slow.bin") }
        end
        2.times { started.pop }

        opened_old = observe(timeout: 2) { opened.count { |id, _path, _fd| id == "mount-old" } == 2 }
        assert opened_old, "expected both long downloads to open mount-old files"
        opened.each do |id, path, fd|
          assert_equal "mount-old", id
          assert_equal File.join(old_gen.root, "slow.bin"), path
          assert_kind_of Integer, fd
        end
        assert_equal 2, registry.lease_count("mount-old")

        # Forward switch: a new download sees mount-new headers and bytes.
        registry.activate(new_gen)
        fresh = Rack::MockRequest.new(router).get("/same.txt")
        assert_equal "mount-new", fresh.headers["x-file-generation"]
        assert_equal "new-same-body", fresh.body

        # Switch back while the two long downloads are still unfinished.
        registry.activate(old_gen)
        assert slow_responses.all?(&:alive?), "long downloads must still be in flight"

        # Concurrent mixed short downloads and index queries while the rule
        # keeps toggling. Every response must be consistent with the mapping
        # captured for that request.
        errors = Queue.new
        latencies = Queue.new
        switcher = Thread.new do
          6.times do |index|
            registry.activate(index.even? ? old_gen : new_gen)
            sleep 0.01
          end
          registry.activate(new_gen)
        end

        workers = 16.times.map do |worker_index|
          Thread.new do
            10.times do |step|
              path = (worker_index + step).even? ? "/same.txt" : "/"
              began = clock
              response = Rack::MockRequest.new(router).get(path)
              latencies.push((clock - began) * 1000)
              next unless response.status == 200

              generation = response.headers["x-file-generation"]
              unless %w[mount-old mount-new].include?(generation)
                errors << "bad generation #{generation}"
                next
              end

              if path == "/same.txt"
                expected = generation == "mount-old" ? "old-same-body" : "new-same-body"
                errors << "body/header generation mismatch" unless response.body == expected
              elsif response.body !~ /same\.txt/
                errors << "index missing entries"
              end
            rescue StandardError => error
              errors << error.message
            end
          end
        end
        workers.each(&:join)
        switcher.join
        error_list = drain_queue(errors)
        assert error_list.empty?, "concurrent traffic failed: #{error_list.inspect}"

        latency_values = Array.new(latencies.size) { latencies.pop }
        p99 = latency_values.sort.fetch((latency_values.size * 0.99).ceil - 1)
        puts "concurrent short requests=#{latency_values.size} p99_ms=#{p99.round(3)}"
        # The registry lock is only held for the accept/release bookkeeping,
        # never during body transfer, so slow downloads cannot block indices.
        assert_operator p99, :<, 500, "short index/download P99 regressed: #{p99} ms"
        assert slow_responses.all?(&:alive?), "long downloads must survive mixed traffic"

        # Drain the two long downloads; they must keep the acceptance mapping.
        2.times { release_gate.push(true) }
        finished = slow_responses.map { |thread| thread.value }
        finished.each do |response|
          assert_equal 200, response.status
          assert_equal "mount-old", response.headers["x-file-generation"]
          assert_equal old_content, response.body
        end

        # The old generation is retired (current is mount-new) and its last
        # leases have just ended: the mapping is released within 1 second.
        released = observe(timeout: 1.0) do
          registry.lease_count("mount-old") == 0 &&
            registry["mount-old"].nil? &&
            old_gen.closed?
        end
        assert released, "retired mapping was not released within 1 s"
        assert_equal 0, registry.lease_count

        # Short index queries against the current generation keep working.
        index = Rack::MockRequest.new(router).get("/")
        assert_equal 200, index.status
        assert_equal "mount-new", index.headers["x-file-generation"]
        assert_includes index.body, "same.txt\n"
        assert_equal "new-same-body", Rack::MockRequest.new(router).get("/same.txt").body
      end
    end
  end

  def test_registry_remains_consistent_under_concurrent_accept_release_switch
    with_pair do |_dir, old_gen, new_gen, registry, _old, _new|
      errors = Queue.new
      threads = 8.times.map do |worker|
        Thread.new do
          200.times do |index|
            registry.activate((worker + index).even? ? old_gen : new_gen)
            lease = registry.accept("/same.txt")
            raise "bad lease path" unless File.exist?(lease.path)

            registry.release(lease)
          end
        rescue StandardError => error
          errors << error.message
        end
      end
      threads.each(&:join)
      error_list = drain_queue(errors)
      assert error_list.empty?, error_list.inspect
      assert_equal 0, registry.lease_count
    end
  end

  def test_sweep_releases_retired_zero_lease_generations
    Dir.mktmpdir("rack-file-mapping-sweep-") do |dir|
      gen_a = Rack::FileMapping::Generation.new("a", File.join(dir, "a"))
      gen_b = Rack::FileMapping::Generation.new("b", File.join(dir, "b"))
      FileUtils.mkdir_p(gen_a.root)
      FileUtils.mkdir_p(gen_b.root)
      registry = Rack::FileMapping::Registry.new
      registry.activate(gen_a)
      registry.activate(gen_b) # a retired with no leases

      evicted = registry.sweep!
      assert_equal ["a"], evicted.map(&:id)
      assert gen_a.closed?
      assert_nil registry["a"]
      assert_same gen_b, registry.current
    end
  end
end
