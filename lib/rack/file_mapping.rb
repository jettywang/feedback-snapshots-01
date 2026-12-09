# frozen_string_literal: true

require_relative "utils"
require_relative "request"
require_relative "body_proxy"

module Rack
  # Rack::FileMapping provides generation-pinned file downloads for services
  # that switch their file-download forwarding rules (mount roots) while the
  # Rack process keeps running.
  #
  # A forwarding rule points a URL namespace at a mount generation. When the
  # rule is changed (or rolled back) a new {Generation} is published
  # atomically by the {Registry}. A download captures a {Lease} for the
  # generation that is current when the request is accepted. The lease pins
  # the generation root and the resolved absolute file path, so the response
  # headers and the bytes the backend opens always belong to the same
  # generation even when the rule switches while the download is still
  # streaming. The lease is released exactly once when the response body is
  # closed; a retired generation whose last lease ends is released immediately.
  #
  # @example
  #   old = Rack::FileMapping::Generation.new("mount-1", "/srv/mounts/gen-1",
  #     headers: { "x-mount-generation" => "mount-1" })
  #   new = Rack::FileMapping::Generation.new("mount-2", "/srv/mounts/gen-2",
  #     headers: { "x-mount-generation" => "mount-2" })
  #   registry = Rack::FileMapping::Registry.new
  #   registry.activate(old)
  #   app = Rack::Builder.new do
  #     use Rack::Sendfile, "x-sendfile"
  #     run Rack::FileMapping::Files.new(registry)
  #   end.to_app
  #   registry.activate(new) # online switch; in-flight leases stay on old
  module FileMapping
    # An immutable snapshot of one mount generation: its identity, root
    # directory and the response headers that describe it.
    class Generation
      attr_reader :id, :root, :headers

      # @param id [#to_s] stable generation identifier, e.g. "mount-1"
      # @param root [String] absolute path of the generation mount root
      # @param headers [Hash] generation-specific response headers
      # @yield optional callback invoked once when the generation is closed
      def initialize(id, root, headers: {}, &on_close)
        @id = id.to_s
        @root = File.expand_path(root)
        @headers = headers.dup
        @on_close = on_close
        @closed = false
        @close_mutex = Mutex.new
      end

      # Resolve a Rack path info against this generation root. The result is
      # always an absolute path inside +root+; path traversal is rejected.
      def resolve(path_info)
        raise ArgumentError, "path info is required" if path_info.nil?
        unless Rack::Utils.valid_path?(path_info)
          raise ArgumentError, "invalid path info: #{path_info.inspect}"
        end

        cleaned = Rack::Utils.clean_path_info(Rack::Utils.unescape_path(path_info))
        path = File.expand_path(File.join(@root, cleaned))
        unless inside_root?(path)
          raise ArgumentError,
                "path #{path_info.inspect} escapes generation #{@id} root"
        end
        path
      end

      # Whether +path_info+ names a readable regular file in this generation.
      def file?(path_info)
        path = resolve(path_info)
        File.file?(path) && File.readable?(path)
      rescue ArgumentError, SystemCallError
        false
      end

      # Close the generation backing resources (if any) exactly once.
      def close
        @close_mutex.synchronize do
          return false if @closed

          @closed = true
          @on_close&.call
          true
        end
      end

      def closed?
        @close_mutex.synchronize { @closed }
      end

      private

      def inside_root?(path)
        path == @root || path.start_with?(@root + File::SEPARATOR)
      end
    end

    # A per-download pin on the generation captured at request acceptance.
    class Lease
      attr_reader :generation, :path, :token

      def initialize(generation, path, token)
        @generation = generation
        @path = path
        @token = token
        @released = false
        @mutex = Mutex.new
      end

      def released?
        @mutex.synchronize { @released }
      end

      # Mark the lease released. Returns true only for the first call.
      def mark_released
        @mutex.synchronize do
          return false if @released

          @released = true
          true
        end
      end
    end

    # Thread-safe registry of mount generations and their download leases.
    class Registry
      # @param on_event [Proc] optional observer called with
      #   +(event, generation, detail)+ for +:activate+, +:accept+,
      #   +:release+ and +:evict+ events. Observer errors never break serving.
      def initialize(on_event: nil)
        @mutex = Mutex.new
        @generations = {}
        @lease_counts = Hash.new(0)
        @current_id = nil
        @next_token = 0
        @on_event = on_event
      end

      # Register a generation without changing the current mapping.
      def register(generation)
        synchronize { @generations[generation.id] = generation }
        generation
      end

      # The generation currently used by new downloads, or +nil+.
      def current
        synchronize { current_locked }
      end

      def current_id
        synchronize { @current_id }
      end

      # Fetch a registered generation by id.
      def [](id)
        synchronize { @generations[id.to_s] }
      end

      # Atomically publish +generation+ as the current forwarding mapping.
      # Returns the previously current generation (or +nil+). New downloads
      # accepted after this call use +generation+; existing leases are
      # unaffected.
      def activate(generation)
        previous = synchronize do
          previous_generation = @current_id ? @generations[@current_id] : nil
          @generations[generation.id] = generation
          @current_id = generation.id
          previous_generation
        end
        emit(:activate, generation, previous)
        previous
      end
      alias switch activate

      # Activate a previously registered generation by id (used for rollback).
      def activate_id(id)
        generation = synchronize { @generations[id.to_s] }
        raise KeyError, "unknown file mapping generation: #{id}" unless generation

        activate(generation)
      end

      # Capture the current generation for one accepted download and resolve
      # the requested file path once. This is the linearization point that
      # binds a response to a generation.
      def accept(path_info = "/")
        lease, count = synchronize do
          generation = current_locked
          raise RuntimeError, "no active file mapping" unless generation

          path = generation.resolve(path_info)
          @next_token += 1
          lease = Lease.new(generation, path, @next_token)
          @lease_counts[generation.id] += 1
          [lease, @lease_counts[generation.id]]
        end
        emit(:accept, lease.generation,
             { lease: lease, count: count, path: lease.path })
        lease
      end

      # Release a lease. Idempotent. When a generation that is no longer
      # current reaches zero leases it is evicted and closed immediately, so
      # retired mappings are reclaimed as soon as their last download ends.
      # Returns the evicted {Generation}, or +nil+.
      def release(lease)
        return nil unless lease.is_a?(Lease)
        return nil unless lease.mark_released

        evicted, count = synchronize do
          generation_id = lease.generation.id
          remaining = @lease_counts[generation_id] - 1

          if remaining > 0
            @lease_counts[generation_id] = remaining
            [nil, remaining]
          else
            @lease_counts.delete(generation_id)
            if generation_id == @current_id
              [nil, 0]
            else
              [@generations.delete(generation_id), 0]
            end
          end
        end

        if evicted
          evicted.close
          emit(:evict, evicted, lease)
        else
          emit(:release, lease.generation, lease: lease, count: count)
        end
        evicted
      end

      # Number of active leases for one generation, or the total when +id+
      # is omitted.
      def lease_count(id = nil)
        synchronize do
          id ? @lease_counts[id.to_s].to_i : @lease_counts.values.sum
        end
      end

      # Ids of all generations still retained by the registry.
      def retained_ids
        synchronize { @generations.keys.dup }
      end

      # Close and remove every retired generation that currently has no
      # leases. Normally unnecessary because {#release} evicts immediately;
      # useful for explicit lifecycle sweeps.
      def sweep!
        evicted = synchronize do
          @generations.values.each_with_object([]) do |generation, removed|
            next if generation.id == @current_id
            next if @lease_counts[generation.id].to_i > 0

            @generations.delete(generation.id)
            removed << generation
          end
        end
        evicted.each do |generation|
          generation.close
          emit(:evict, generation, nil)
        end
        evicted
      end

      private

      def synchronize(&block)
        @mutex.synchronize(&block)
      end

      def current_locked
        @current_id ? @generations[@current_id] : nil
      end

      def emit(event, generation, detail)
        @on_event&.call(event, generation, detail)
      rescue StandardError
        # A faulty observer must not break an in-flight download.
      end
    end

    # A streaming file body bound to a {Lease}. It opens the pinned absolute
    # path when iterated (which may happen after the Rack application has
    # returned, e.g. behind a sendfile/delegation downstream) and reports the
    # actual opened IO through +on_open+.
    class Iterator
      attr_reader :lease, :path

      def initialize(lease, chunk_size: 16_384, on_open: nil)
        @lease = lease
        @path = lease.path
        @chunk_size = chunk_size
        @on_open = on_open
      end

      # Exposes the pinned path so Rack::Sendfile can delegate the exact
      # generation file instead of re-resolving a URL.
      alias to_path path

      def each
        ::File.open(@path, "rb") do |file|
          @on_open&.call(@lease.generation, @path, file)
          while (chunk = file.read(@chunk_size))
            yield chunk
          end
        end
      end

      def close; end

      def bytesize
        ::File.size(@path)
      end
    end

    # A Rack application that serves files from the registry current
    # generation while pinning every response to the generation captured at
    # acceptance. Response headers (including +x-file-generation+) and the
    # streamed file always come from the same {Generation}; the registry
    # lease is released when the response body closes.
    #
    # Directory paths render a short plain-text index of the generation root,
    # which stays cheap and independent of long downloads.
    class Files
      ALLOWED_VERBS = %w[GET HEAD].freeze

      def initialize(registry, headers: {}, on_open: nil)
        @registry = registry
        @default_headers = headers.dup
        @on_open = on_open
      end

      def call(env)
        request = Rack::Request.new(env)

        unless ALLOWED_VERBS.include?(request.request_method)
          body = "Method Not Allowed\n"
          return [405,
                  { "allow" => ALLOWED_VERBS.join(", "),
                    Rack::CONTENT_TYPE => "text/plain",
                    Rack::CONTENT_LENGTH => body.bytesize.to_s },
                  [body]]
        end

        lease =
          begin
            @registry.accept(request.path_info)
          rescue ArgumentError => error
            return error_response(400, "Bad Request: #{error.message}")
          rescue RuntimeError => error
            return error_response(503, "No active file mapping: #{error.message}")
          end

        stat =
          begin
            ::File.stat(lease.path)
          rescue SystemCallError
            @registry.release(lease)
            return error_response(404, "File not found")
          end

        return index_response(lease, request) if stat.directory?

        unless stat.file? && ::File.readable?(lease.path)
          @registry.release(lease)
          return error_response(404, "File not found")
        end

        headers = {
          Rack::CONTENT_TYPE => Rack::Mime.mime_type(::File.extname(lease.path),
                                                     "application/octet-stream"),
          Rack::CONTENT_LENGTH => stat.size.to_s,
          "last-modified" => stat.mtime.httpdate,
          "x-file-generation" => lease.generation.id
        }
        @default_headers.each { |key, value| headers[key.to_s] = value.to_s }
        lease.generation.headers.each { |key, value| headers[key.to_s] = value.to_s }

        if request.head?
          @registry.release(lease)
          return [200, headers, []]
        end

        iterator = Iterator.new(lease, on_open: @on_open)
        body = Rack::BodyProxy.new(iterator) { @registry.release(lease) }
        [200, headers, body]
      end

      private

      def index_response(lease, request)
        generation = lease.generation
        names = ::Dir.children(lease.path).sort
        listing = names.map { |name| "#{name}\n" }.join

        headers = {
          Rack::CONTENT_TYPE => "text/plain; charset=utf-8",
          Rack::CONTENT_LENGTH => listing.bytesize.to_s,
          "x-file-generation" => generation.id
        }
        generation.headers.each { |key, value| headers[key.to_s] = value.to_s }

        @registry.release(lease)
        [200, headers, request.head? ? [] : [listing]]
      end

      def error_response(status, message)
        body = "#{message}\n"
        [status,
         { Rack::CONTENT_TYPE => "text/plain",
           Rack::CONTENT_LENGTH => body.bytesize.to_s },
         [body]]
      end
    end
  end
end
