# frozen_string_literal: true

require "digest"
require "json"
require "fileutils"
require "securerandom"
require "time"

class Shrine
  # Recoverable, version-fenced asynchronous mirror coordination.
  #
  # A mirror task pins the identity (SHA-256 digest + size) of the exact
  # source bytes it was created for. Each mirror target keeps its own
  # confirmation state (pending / succeeded / failed) together with its
  # attempt count and the receipt of the committed bytes.
  #
  # The background worker only visits targets that are not yet confirmed.
  # Before any write it re-reads the source location and checks that the
  # current bytes still match the pinned version. When the same location has
  # been reused for a new version, the old task is fenced: it performs no
  # mirror writes and its report names the current version that must be
  # republished as a new task.
  module Mirror
    ALGORITHM = "sha256"

    # Raised when a mirror task cannot proceed because the source location
    # now serves a different version than the task was pinned to.
    class StaleVersionError < Shrine::Error
      attr_reader :task, :pinned_version, :current_version

      def initialize(task:, current_version:)
        @task = task
        @pinned_version = task.source_version
        @current_version = current_version
        super(task.stale_notice || "mirror task #{task.id} is stale")
      end
    end

    # Raised when bytes read back from a mirror do not match the pinned
    # source version (for example a partially committed write).
    class ReceiptMismatchError < Shrine::Error
      attr_reader :storage_key, :location, :expected, :actual

      def initialize(storage_key:, location:, expected:, actual:)
        @storage_key = storage_key
        @location = location
        @expected = expected
        @actual = actual
        super(
          "mirror receipt mismatch on #{storage_key}:#{location}: " \
          "expected #{expected.identity}, read back #{actual.identity}"
        )
      end
    end

    # Content identity of one exact version of an object.
    class Version
      attr_reader :algorithm, :digest, :size

      def initialize(digest:, size:, algorithm: ALGORITHM)
        @algorithm = algorithm.to_s
        @digest = digest.to_s.downcase
        @size = Integer(size)
      end

      def self.of_bytes(bytes)
        new(digest: Digest::SHA256.hexdigest(bytes.to_s), size: bytes.bytesize)
      end

      # Reads an IO-like object to EOF and fingerprints every chunk.
      def self.of_io(io)
        digest = Digest::SHA256.new
        size = 0
        while (chunk = io.read(65_536)) && !chunk.empty?
          digest.update(chunk)
          size += chunk.bytesize
        end
        new(digest: digest.hexdigest, size: size)
      end

      def identity
        "#{algorithm}:#{digest}"
      end

      alias to_s identity

      def ==(other)
        other.is_a?(Version) &&
          algorithm == other.algorithm &&
          digest == other.digest &&
          size == other.size
      end
      alias eql? ==

      def hash
        [algorithm, digest, size].hash
      end

      def to_h
        { "algorithm" => algorithm, "digest" => digest, "size" => size }
      end

      def self.from_h(data)
        data = data.transform_keys(&:to_s)
        new(
          algorithm: data["algorithm"] || ALGORITHM,
          digest:     data["digest"],
          size:       data["size"]
        )
      end
    end

    # Receipt produced after a target has committed bytes and the worker has
    # read them back and verified the checksum.
    class Receipt
      attr_reader :storage_key, :location, :version, :bytes_written, :confirmed_at

      def initialize(storage_key:, location:, version:, bytes_written:, confirmed_at: Time.now.utc)
        @storage_key = storage_key.to_sym
        @location = location
        @version = version
        @bytes_written = Integer(bytes_written)
        @confirmed_at = confirmed_at
      end

      def checksum
        version.identity
      end

      def to_h
        {
          "storage"       => storage_key.to_s,
          "location"       => location,
          "version"        => version.to_h,
          "checksum"       => checksum,
          "bytes_written"  => bytes_written,
          "confirmed_at"   => confirmed_at.utc.iso8601
        }
      end

      def self.from_h(data)
        data = data.transform_keys(&:to_s)
        version = Version.from_h(data["version"])
        new(
          storage_key:    data["storage"],
          location:       data["location"],
          version:        version,
          bytes_written:  data["bytes_written"] || version.size,
          confirmed_at:   data["confirmed_at"] ? Time.iso8601(data["confirmed_at"]) : Time.now.utc
        )
      end
    end

    # Per-target state machine: pending -> succeeded, or pending/failed with
    # an incremented attempt counter and a retryable error.
    class TargetState
      STATUSES = %w[pending succeeded failed].freeze

      attr_reader :storage_key
      attr_accessor :status, :attempts, :last_error, :receipt, :updated_at

      def initialize(storage_key, status: "pending", attempts: 0, last_error: nil, receipt: nil, updated_at: nil)
        @storage_key = storage_key.to_sym
        @status = status
        @attempts = Integer(attempts)
        @last_error = last_error
        @receipt = receipt
        @updated_at = updated_at
      end

      def pending?
        status == "pending"
      end

      def succeeded?
        status == "succeeded"
      end

      def failed?
        status == "failed"
      end

      # Failed targets are still retryable; only confirmed targets are skipped.
      def unconfirmed?
        !succeeded?
      end

      def record_attempt!
        @attempts += 1
        @updated_at = Time.now.utc
      end

      def record_failure!(error)
        @status = "failed"
        @last_error = "#{error.class}: #{error.message}"
        @updated_at = Time.now.utc
      end

      def confirm!(receipt)
        @status = "succeeded"
        @receipt = receipt
        @last_error = nil
        @updated_at = receipt.confirmed_at
      end

      def to_h
        {
          "storage"    => storage_key.to_s,
          "status"     => status,
          "attempts"   => attempts,
          "last_error" => last_error,
          "receipt"    => receipt&.to_h,
          "updated_at" => updated_at&.utc&.iso8601
        }
      end

      def self.from_h(data)
        data = data.transform_keys(&:to_s)
        new(
          data["storage"],
          status:     data["status"] || "pending",
          attempts:   data["attempts"] || 0,
          last_error: data["last_error"],
          receipt:    data["receipt"] ? Receipt.from_h(data["receipt"]) : nil,
          updated_at: data["updated_at"] ? Time.iso8601(data["updated_at"]) : nil
        )
      end
    end

    # A mirror task for one source location and one pinned source version,
    # covering all configured mirror targets.
    class Task
      STATUSES = %w[open complete stale].freeze

      attr_reader :id, :source_storage_key, :location, :source_version, :mirror_keys,
                  :targets, :created_at
      attr_accessor :status, :fence, :stale_notice, :updated_at, :last_error

      def initialize(id:, source_storage_key:, location:, source_version:, mirror_keys:,
                     targets: nil, status: "open", fence: nil, stale_notice: nil,
                     last_error: nil, created_at: nil, updated_at: nil)
        @id = id
        @source_storage_key = source_storage_key.to_sym
        @location = location
        @source_version = source_version
        @mirror_keys = mirror_keys.map(&:to_sym)
        @targets = build_targets(targets)
        @status = status
        @fence = fence
        @stale_notice = stale_notice
        @last_error = last_error
        @created_at = created_at || Time.now.utc
        @updated_at = updated_at || @created_at
      end

      def self.create(source_storage_key:, location:, source_version:, mirror_keys:, id: nil)
        new(
          id: id || "mirror-#{SecureRandom.uuid}",
          source_storage_key: source_storage_key,
          location: location,
          source_version: source_version,
          mirror_keys: mirror_keys
        )
      end

      def target(storage_key)
        targets[storage_key.to_sym]
      end

      def unconfirmed_targets
        mirror_keys.map { |key| targets[key] }.select(&:unconfirmed?)
      end

      def all_confirmed?
        mirror_keys.all? { |key| targets[key].succeeded? }
      end

      def open?
        status == "open"
      end

      def complete?
        status == "complete"
      end

      def stale?
        status == "stale"
      end

      def mark_complete!
        @status = "complete"
        @updated_at = Time.now.utc
      end

      # Fence the task against a source location that now serves a different
      # version. The old task is terminal and its report states exactly which
      # current version must be republished.
      def mark_stale!(current_version)
        @status = "stale"
        @fence = {
          "pinned"     => source_version.to_h,
          "current"    => current_version.to_h,
          "checked_at" => Time.now.utc.iso8601
        }
        @stale_notice = build_stale_notice(current_version)
        @updated_at = Time.now.utc
      end

      def republish_version
        return nil unless stale? && fence
        Version.from_h(fence["current"])
      end

      def build_stale_notice(current_version)
        lines = []
        lines << "Mirror task #{id} is fenced: source #{source_storage_key}://#{location} " \
                 "was pinned to #{source_version.identity} (#{source_version.size} bytes) at enqueue, " \
                 "but the location now reads #{current_version.identity} (#{current_version.size} bytes)."
        committed = mirror_keys.select { |key| targets[key].succeeded? }
                              .map { |key| "#{key}=#{targets[key].receipt.checksum}" }
        if committed.any?
          lines << "Previously committed receipts stay bound to the pinned version: #{committed.join(', ')}."
        end
        lines << "The stale task performs no mirror writes and must not overwrite those backups. " \
                 "Republish the current source version #{current_version.identity} " \
                 "as a new mirror task for #{source_storage_key}://#{location}."
        lines.join("\n")
      end

      def to_h
        {
          "id"             => id,
          "source_storage" => source_storage_key.to_s,
          "location"       => location,
          "source_version" => source_version.to_h,
          "mirror_keys"    => mirror_keys.map(&:to_s),
          "status"         => status,
          "fence"          => fence,
          "stale_notice"   => stale_notice,
          "last_error"    => last_error,
          "created_at"     => created_at.utc.iso8601,
          "updated_at"     => updated_at.utc.iso8601,
          "targets"        => mirror_keys.each_with_object({}) do |key, hash|
                                hash[key.to_s] = targets[key].to_h
                              end
        }
      end

      def self.from_h(data)
        data = data.transform_keys(&:to_s)
        source_version = Version.from_h(data["source_version"])
        mirror_keys = Array(data["mirror_keys"])
        mirror_keys = data["targets"].keys if mirror_keys.empty? && data["targets"]
        targets =
          if data["targets"]
            data["targets"].each_with_object({}) do |(key, target_data), hash|
              state = TargetState.from_h(target_data)
              hash[state.storage_key] = state
            end
          end
        new(
          id:                 data["id"],
          source_storage_key: data["source_storage"],
          location:           data["location"],
          source_version:     source_version,
          mirror_keys:        mirror_keys,
          targets:            targets,
          status:             data["status"] || "open",
          fence:              data["fence"],
          stale_notice:       data["stale_notice"],
          last_error:         data["last_error"],
          created_at:         data["created_at"] ? Time.iso8601(data["created_at"]) : nil,
          updated_at:         data["updated_at"] ? Time.iso8601(data["updated_at"]) : nil
        )
      end

      private

      def build_targets(targets)
        result = {}
        mirror_keys.each do |key|
          existing = targets&.[](key) || targets&.[](key.to_s)
          result[key] = existing || TargetState.new(key)
        end
        result
      end
    end

    # In-memory task repository. The same serialization format is used by
    # JsonStateStore, so state can survive a worker restart.
    class StateStore
      def initialize
        @tasks = {}
        @mutex = Mutex.new
      end

      def save_task(task)
        synchronize { @tasks[task.id] = task }
        task
      end

      def fetch(id)
        synchronize { @tasks[id] }
      end

      def tasks
        synchronize { @tasks.values.dup }
      end

      def size
        synchronize { @tasks.size }
      end

      def export_hash
        {
          "format"  => "shrine-mirror-state",
          "version" => 1,
          "tasks"   => tasks.map(&:to_h)
        }
      end

      def import_hash(data)
        synchronize do
          @tasks = {}
          Array(data["tasks"]).each do |task_data|
            task = Task.from_h(task_data)
            @tasks[task.id] = task
          end
        end
        self
      end

      def write_json(path)
        directory = File.dirname(path)
        FileUtils.mkdir_p(directory) unless directory == "." || directory.empty?
        temporary = "#{path}.tmp-#{Process.pid}-#{Thread.current.object_id}"
        File.write(temporary, JSON.pretty_generate(export_hash))
        File.rename(temporary, path)
        path
      end

      def self.read_json(path)
        new.import_hash(JSON.parse(File.read(path)))
      end

      private

      def synchronize(&block)
        @mutex.synchronize(&block)
      end
    end

    # File-backed state store with atomic writes. A background process can
    # construct a new instance from the same path and resume exactly where
    # the previous worker stopped.
    class JsonStateStore < StateStore
      attr_reader :path

      def initialize(path)
        super()
        @path = path
        load_from_disk if File.exist?(path)
      end

      def save_task(task)
        super
        persist
        task
      end

      def persist
        write_json(@path)
      end

      def load_from_disk
        import_hash(JSON.parse(File.read(@path)))
      end
    end

    # Counts bytes and incrementally fingerprints an IO while it is read by
    # a mirror storage.
    class DigestCountingIO
      def initialize(io)
        @io = io
        @digest = Digest::SHA256.new
        @bytes_read = 0
      end

      attr_reader :bytes_read

      def read(*args)
        chunk = @io.read(*args)
        if chunk
          @digest.update(chunk)
          @bytes_read += chunk.bytesize
        end
        chunk
      end

      def version
        Version.new(digest: @digest.hexdigest, size: @bytes_read)
      end

      def rewind
        @io.rewind
        @digest.reset
        @bytes_read = 0
      end

      def eof?
        @io.eof?
      end

      def close
        @io.close
      end

      def size
        @io.size
      end

      def respond_to_missing?(method_name, include_private = false)
        @io.respond_to?(method_name, include_private)
      end

      def method_missing(method_name, *, &block)
        @io.__send__(method_name, *, &block)
      end
    end

    # Outcome of running one target attempt.
    class TargetOutcome
      attr_reader :storage_key, :attempt, :status, :bytes_sent, :receipt, :error

      def initialize(storage_key, attempt)
        @storage_key = storage_key
        @attempt = attempt
        @status = "pending"
        @bytes_sent = 0
        @receipt = nil
        @error = nil
      end

      def succeed!(receipt, bytes_sent:)
        @status = "succeeded"
        @receipt = receipt
        @bytes_sent = bytes_sent
      end

      def fail!(error)
        @status = "failed"
        @error = error
      end

      def succeeded?
        status == "succeeded"
      end

      def failed?
        status == "failed"
      end
    end

    # Outcome of processing one task in a worker run.
    class TaskOutcome
      attr_reader :kind, :task, :target_outcomes, :current_version

      def initialize(kind:, task:, target_outcomes: [], current_version: nil)
        @kind = kind
        @task = task
        @target_outcomes = target_outcomes
        @current_version = current_version
      end

      def stale?
        kind == :stale
      end

      def complete?
        kind == :complete
      end

      def partial?
        kind == :partial
      end

      def already_complete?
        kind == :already_complete
      end

      def blocked?
        kind == :blocked
      end

      def error?
        kind == :error
      end

      def target_outcome(storage_key)
        target_outcomes.find { |outcome| outcome.storage_key == storage_key.to_sym }
      end
    end

    # Background executor. Each #run_once call processes every open task and
    # only attempts targets whose state is not confirmed.
    class Worker
      attr_reader :shrine_class, :store, :events

      def initialize(shrine_class, store, events = [])
        @shrine_class = shrine_class
        @store = store
        @events = events
      end

      # Runs all recoverable work once. Stale (fenced) and complete tasks
      # are terminal and are never touched. A failure on one task is recorded
      # and isolated so it cannot block the remaining tasks in the sweep.
      def run_once
        outcomes = []
        store.tasks.each do |task|
          next if task.stale?
          next if task.all_confirmed?
          begin
            outcomes << run_task(task)
          rescue StandardError => error
            task.last_error = "#{error.class}: #{error.message}"
            store.save_task(task)
            emit(:task_error, task_id: task.id, error: task.last_error)
            outcomes << TaskOutcome.new(kind: :error, task: task)
          end
        end
        outcomes
      end

      alias run_pending run_once

      # Runs a single task (or task id), performing the version fence and
      # retrying only its unconfirmed targets.
      def run_task(task_or_id)
        task = task_or_id.is_a?(Task) ? task_or_id : store.fetch(task_or_id)
        raise ArgumentError, "unknown mirror task: #{task_or_id.inspect}" if task.nil?

        return TaskOutcome.new(kind: :already_complete, task: task) if task.all_confirmed?

        current_version =
          begin
            fingerprint_source(task.source_storage_key, task.location)
          rescue Shrine::FileNotFound => error
            # The source cannot be read right now; leave the task open and
            # retryable instead of writing blind or crashing the sweep.
            task.last_error = "#{error.class}: #{error.message}"
            store.save_task(task)
            emit(:task_blocked, task_id: task.id, error: task.last_error)
            return TaskOutcome.new(kind: :blocked, task: task)
          end

        if current_version != task.source_version
          task.mark_stale!(current_version)
          store.save_task(task)
          emit(
            :task_stale,
            task_id: task.id,
            source: "#{task.source_storage_key}://#{task.location}",
            pinned_version: task.source_version.identity,
            current_version: current_version.identity
          )
          return TaskOutcome.new(kind: :stale, task: task, current_version: current_version)
        end

        task.last_error = nil
        target_outcomes = task.unconfirmed_targets.map { |target| attempt_target(task, target) }

        if task.all_confirmed?
          task.mark_complete!
          emit(:task_complete, task_id: task.id)
        else
          emit(
            :task_partial,
            task_id: task.id,
            remaining: task.unconfirmed_targets.map { |target| target.storage_key.to_s }
          )
        end
        store.save_task(task)

        kind = task.all_confirmed? ? :complete : :partial
        TaskOutcome.new(kind: kind, task: task, target_outcomes: target_outcomes)
      end

      # Reads the current bytes of a source location and fingerprints them.
      def fingerprint_source(source_storage_key, location)
        storage = shrine_class.find_storage(source_storage_key)
        io = storage.open(location)
        begin
          Version.of_io(io)
        ensure
          io.close if io.respond_to?(:close)
        end
      end

      private

      def attempt_target(task, target)
        target.record_attempt!
        outcome = TargetOutcome.new(target.storage_key, target.attempts)
        source_io = nil

        begin
          source_storage = shrine_class.find_storage(task.source_storage_key)
          target_storage = shrine_class.find_storage(target.storage_key)

          source_io = source_storage.open(task.location)
          counting = DigestCountingIO.new(source_io)

          # Go through Shrine's upload path so the mirror uses the registered
          # storage and normal upload semantics; close: false because we own
          # the source IO lifetime here.
          shrine_class.upload(
            counting,
            target.storage_key,
            location: task.location,
            close: false,
            action: :mirror
          )

          sent_version = counting.version

          unless sent_version == task.source_version
            raise StaleVersionError.new(task: task, current_version: sent_version)
          end

          readback_version = readback_version(target_storage, task.location)
          unless readback_version == task.source_version
            raise ReceiptMismatchError.new(
              storage_key: target.storage_key,
              location: task.location,
              expected: task.source_version,
              actual: readback_version
            )
          end

          receipt = Receipt.new(
            storage_key: target.storage_key,
            location: task.location,
            version: readback_version,
            bytes_written: readback_version.size
          )
          target.confirm!(receipt)
          outcome.succeed!(receipt, bytes_sent: counting.bytes_read)

          emit(
            :target_confirmed,
            task_id: task.id,
            target: target.storage_key.to_s,
            attempt: target.attempts,
            bytes: receipt.bytes_written,
            checksum: receipt.checksum
          )
        rescue StandardError => error
          target.record_failure!(error)
          outcome.fail!(error)
          emit(
            :target_failed,
            task_id: task.id,
            target: target.storage_key.to_s,
            attempt: target.attempts,
            error: "#{error.class}: #{error.message}"
          )
        ensure
          source_io&.close rescue nil
        end

        outcome
      end

      def readback_version(storage, location)
        io = storage.open(location)
        begin
          Version.of_io(io)
        ensure
          io.close if io.respond_to?(:close)
        end
      end

      def emit(event, **payload)
        @events << { at: Time.now.utc.iso8601, event: event }.merge(payload)
      end
    end

    # Entry point used by the mirroring background block and by operators:
    # enqueue a pinned task for a primary upload, then drive the Worker.
    class Coordinator
      attr_reader :shrine_class, :store, :worker, :events

      def initialize(shrine_class, store = StateStore.new)
        @shrine_class = shrine_class
        @store = store
        @events = []
        @worker = Worker.new(shrine_class, store, @events)
      end

      # Enqueues a mirror task for a Shrine::UploadedFile, or for explicit
      # `{ storage:, id:/location: }` source coordinates.
      def enqueue(source, mirror_keys: nil)
        source_storage_key, location = parse_source(source)
        version = fingerprint_source(source_storage_key, location)
        keys = mirror_keys || mirror_keys_for(source_storage_key)

        if keys.empty?
          raise ArgumentError,
                "no mirror targets configured for source storage #{source_storage_key.inspect}"
        end

        task = Task.create(
          source_storage_key: source_storage_key,
          location: location,
          source_version: version,
          mirror_keys: keys
        )
        store.save_task(task)

        @events << {
          at: Time.now.utc.iso8601,
          event: :task_enqueued,
          task_id: task.id,
          source: "#{source_storage_key}://#{location}",
          pinned_version: version.identity,
          mirrors: keys.map(&:to_s)
        }
        task
      end

      # Enqueues a fresh task for whatever the source location currently
      # reads -- the correct response to a fenced old task.
      def enqueue_current(source_storage_key:, location:, mirror_keys: nil)
        enqueue({ storage: source_storage_key, id: location }, mirror_keys: mirror_keys)
      end

      def run_once
        worker.run_once
      end

      def run_task(task_or_id)
        worker.run_task(task_or_id)
      end

      def fingerprint_source(source_storage_key, location)
        worker.fingerprint_source(source_storage_key, location)
      end

      private

      def parse_source(source)
        case source
        when Shrine::UploadedFile
          [source.storage_key, source.id]
        when Hash
          key = source[:storage] || source["storage"] ||
                source[:source_storage] || source["source_storage"]
          location = source[:id] || source["id"] ||
                     source[:location] || source["location"]
          raise ArgumentError, "source hash must include :storage and :id/:location" unless key && location
          [key.to_sym, location.to_s]
        else
          raise ArgumentError, "cannot enqueue mirror task from #{source.inspect}"
        end
      end

      def mirror_keys_for(source_storage_key)
        mirror_config = shrine_class.opts.dig(:mirroring, :mirror)
        return [] unless mirror_config
        keys = mirror_config[source_storage_key] || mirror_config[source_storage_key.to_s]
        Array(keys).map(&:to_sym)
      end
    end
  end
end
