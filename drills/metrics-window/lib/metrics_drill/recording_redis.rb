# frozen_string_literal: true

require "json"
require "logger"

module MetricsDrill
  # RecordingRedis is a scriptable Redis double that implements exactly the
  # redis-client/redis-rb surface used by the REAL Sidekiq metrics code:
  #
  #   pool.with { |conn| ... }
  #   conn.pipelined { |pipe| pipe.hincrby / pipe.hgetall / pipe.hmget /
  #                             pipe.expire / pipe.bitfield ... }
  #   conn.hgetall / conn.hmget / conn.bitfield_ro
  #
  # It keeps an in-memory hash + u16-bitfield store (so the real Query can
  # read back what the real middleware/flush wrote), appends every command
  # to an ordered log (the "actual writes" evidence), and can script the two
  # incident failure classes:
  #
  #   * :not_accepted - the refresh's first W0 pipeline is rejected BEFORE
  #     any command is applied (storage never accepted the write).
  #   * :ack_lost     - every command of the old-window refresh is applied,
  #     but the final pipeline's reply/ack is lost (the client sees failure
  #     while Redis durably stored the data).
  class RecordingRedis
    class Error < StandardError; end

    # Raised before application: the storage did not accept the write.
    class StorageNotAccepted < Error; end

    # Raised after application: the write landed but the receipt came back lost.
    class AckLost < Error; end

    BITFIELD_WORDS = 26
    U16_MAX = 65_535

    def initialize(time_provider: nil)
      @hashes = Hash.new { |hash, key| hash[key] = {} }
      @bit_words = Hash.new { |hash, key| hash[key] = Array.new(BITFIELD_WORDS, 0) }
      @ttls = {}
      @command_log = []
      @fault_events = []
      @seq = 0
      @phase = "init"
      @fault_policy = nil
      @time_provider = time_provider
    end

    attr_accessor :phase, :fault_policy
    attr_reader :command_log, :fault_events

    # Pool seam: Sidekiq::Metrics::Query receives a pool-like object.
    class RecordingPool
      def initialize(redis)
        @redis = redis
      end

      def with
        yield @redis
      end
    end

    def pool
      RecordingPool.new(self)
    end

    # ---- pipeline -----------------------------------------------------------

    def pipelined
      pipeline = Pipeline.new(self)
      yield pipeline
      execute_pipeline(pipeline.commands)
    end

    # ---- direct read/write commands (used by Histogram#fetch / Query) -------

    def hgetall(key)
      reply = @hashes[key].dup
      record_command("HGETALL", key, [], applied: true, reply: reply)
      reply
    end

    def hmget(key, *fields)
      reply = @hashes[key].values_at(*fields)
      record_command("HMGET", key, fields, applied: true, reply: reply)
      reply
    end

    def expire(key, seconds)
      @ttls[key] = seconds
      record_command("EXPIRE", key, [seconds], applied: true, reply: 1)
      1
    end

    def hincrby(key, field, increment)
      reply = apply_hincrby(key, field, increment)
      record_command("HINCRBY", key, [field, increment], applied: true, reply: reply)
      reply
    end

    def bitfield(key, *args)
      reply = apply_bitfield_write(key, args)
      record_command("BITFIELD", key, args, applied: true, reply: reply)
      reply
    end

    def bitfield_ro(key, *args)
      reply = parse_bitfield_read(key, args)
      record_command("BITFIELD_RO", key, args, applied: true, reply: reply)
      reply
    end

    # ---- store / evidence ---------------------------------------------------

    def snapshot_store
      {
        "hashes" => @hashes.transform_values(&:dup),
        "bitfields" => @bit_words.transform_values { |words| words.dup },
        "ttls" => @ttls.dup
      }
    end

    def hash_field(key, field)
      @hashes.dig(key, field)
    end

    def bit_word(key, index)
      @bit_words[key][index]
    end

    def log_jsonl
      @command_log.map { |entry| JSON.generate(entry) }.join("\n") + "\n"
    end

    def fault_events_json
      JSON.pretty_generate(@fault_events)
    end

    # ---- pipeline execution + fault injection ------------------------------

    def execute_pipeline(commands)
      policy = @fault_policy

      if policy && policy.reject_before_apply?(commands)
        error = StorageNotAccepted.new(
          "Redis double rejected the old-window refresh before applying any command " \
          "(fault=storage_not_accepted, pipeline=#{commands.size} command(s))"
        )
        commands.each do |cmd|
          name, key, *rest = cmd
          record_command(name, key, rest, applied: false, error: error.class.name)
        end
        record_fault_event(:storage_not_accepted, commands, error)
        raise error
      end

      replies = commands.map { |cmd| apply_and_record(cmd) }

      if policy && policy.lose_ack_after_apply?(commands)
        error = AckLost.new(
          "Redis double applied the old-window refresh but the reply/ack was lost " \
          "(fault=ack_lost, #{commands.size} command(s) applied)"
        )
        record_fault_event(:ack_lost, commands, error)
        raise error
      end

      replies
    end

    def apply_and_record(cmd)
      name, key, *rest = cmd
      reply = apply_command(name, key, rest)
      record_command(name, key, rest, applied: true, reply: reply)
      reply
    end

    def apply_command(name, key, args)
      case name
      when "HINCRBY" then apply_hincrby(key, args[0], args[1].to_i)
      when "EXPIRE" then apply_expire(key, args[0].to_i)
      when "BITFIELD" then apply_bitfield_write(key, args)
      when "HGETALL" then @hashes[key].dup
      when "HMGET" then @hashes[key].values_at(*args)
      when "BITFIELD_RO" then parse_bitfield_read(key, args)
      else raise ArgumentError, "RecordingRedis does not implement #{name}"
      end
    end

    def apply_hincrby(key, field, increment)
      hash = @hashes[key]
      hash[field] = (hash[field].to_i + increment).to_s
      hash[field].to_i
    end

    def apply_expire(key, seconds)
      @ttls[key] = seconds
      1
    end

    # Models the exact BITFIELD shapes emitted by Histogram#persist and
    # Histogram::FETCH. Sidekiq addresses 26 unsigned 16-bit counters with
    # `u16 #idx`; the `#idx` form means "offset = idx * width bits", i.e. the
    # idx-th u16 word.
    def apply_bitfield_write(key, args)
      words = @bit_words[key]
      replies = []
      position = 0
      if args[0].to_s.upcase == "OVERFLOW"
        # args[1] is OVERFLOW behaviour (SAT in the real code).
        position = 2
      end

      while position < args.size
        subcommand = args[position].to_s.upcase
        case subcommand
        when "INCRBY"
          type = args[position + 1].to_s
          offset = args[position + 2].to_s
          increment = args[position + 3].to_i
          index = word_index(offset, type)
          current = words[index]
          updated = current + increment
          updated = U16_MAX if updated > U16_MAX # OVERFLOW SAT
          words[index] = updated
          replies << updated
          position += 4
        when "SET"
          type = args[position + 1].to_s
          offset = args[position + 2].to_s
          value = args[position + 3].to_i
          words[word_index(offset, type)] = value
          replies << value
          position += 4
        else
          raise ArgumentError, "unsupported BITFIELD subcommand #{subcommand}"
        end
      end
      replies
    end

    def parse_bitfield_read(key, args)
      words = @bit_words[key]
      replies = []
      position = 0
      while position < args.size
        raise ArgumentError, "expected GET in BITFIELD_RO, got #{args[position]}" \
          unless args[position].to_s.upcase == "GET"

        type = args[position + 1].to_s
        offset = args[position + 2].to_s
        replies << words[word_index(offset, type)]
        position += 3
      end
      replies
    end

    def word_index(offset, type)
      width_bits = type[/u(\d+)/, 1].to_i # u16 -> 16
      if offset.start_with?("#")
        # `#<n>` => bit offset n * width; for u16 that is word index n.
        offset[1..].to_i
      else
        (offset.to_i / width_bits).floor
      end
    end

    def record_command(name, key, args, applied:, reply: nil, error: nil)
      @seq += 1
      entry = {
        "seq" => @seq,
        "phase" => @phase,
        "at" => @time_provider ? @time_provider.call : nil,
        "command" => name,
        "key" => key,
        "args" => JSON.parse(JSON.generate(args.map { |value| json_safe(value) })),
        "applied" => applied
      }
      entry["reply"] = json_safe(reply) unless reply.nil?
      entry["error"] = error if error
      @command_log << entry
      entry
    end

    def record_fault_event(kind, commands, error)
      @seq += 1
      event = {
        "seq" => @seq,
        "phase" => @phase,
        "at" => @time_provider ? @time_provider.call : nil,
        "event" => "redis_fault",
        "kind" => kind.to_s,
        "error_class" => error.class.name,
        "error_message" => error.message,
        "pipeline_commands" => commands.map { |cmd| cmd[0..1] },
        "store_applied" => kind == :ack_lost
      }
      @fault_events << event
      @command_log << event
      event
    end

    def json_safe(value)
      case value
      when Array
        value.map { |item| json_safe(item) }
      when Hash
        value.transform_keys(&:to_s).transform_values { |item| json_safe(item) }
      when Integer, Float, String, TrueClass, FalseClass, NilClass
        value
      else
        value.to_s
      end
    end

    # Queues commands exactly like a redis-rb pipeline object.
    class Pipeline
      def initialize(connection)
        @connection = connection
        @commands = []
      end

      attr_reader :commands

      def hincrby(key, field, increment)
        @commands << ["HINCRBY", key, field, increment]
      end

      def hgetall(key)
        @commands << ["HGETALL", key]
      end

      def hmget(key, *fields)
        @commands << ["HMGET", key, *fields]
      end

      def expire(key, seconds)
        @commands << ["EXPIRE", key, seconds]
      end

      def bitfield(key, *args)
        @commands << ["BITFIELD", key, *args]
      end

      def bitfield_ro(key, *args)
        @commands << ["BITFIELD_RO", key, *args]
      end
    end
  end

  # Scripts the old-window (W0 = 03:04) refresh failure.
  #
  # Target keys for the W0 flush of the drill's OldWindowOk sample:
  #   histogram : h|Drill::OldWindowOk-4-3:4
  #   10m rollup : j|261204|3:0   (shared with W1, additive)
  #   1m bucket : j|261204|3:04
  class FaultPolicy
    W0_HIST_KEY = "h|Drill::OldWindowOk-4-3:4".freeze
    W0_SHORT_KEY = "j|261204|3:04".freeze
    W0_MID_KEY = "j|261204|3:0".freeze

    def initialize(mode:)
      unless %i[not_accepted ack_lost].include?(mode)
        raise ArgumentError, "unknown fault mode #{mode.inspect}"
      end

      @mode = mode
      @fired = false
    end

    attr_reader :mode

    def fired?
      @fired
    end

    def reject_before_apply?(commands)
      return false if @fired || @mode != :not_accepted

      hit = commands.any? { |cmd| w0_key?(cmd[1]) }
      @fired = true if hit
      hit
    end

    def lose_ack_after_apply?(commands)
      return false if @fired || @mode != :ack_lost

      # The one-minute W0 stats pipeline is the LAST pipeline emitted by
      # ExecutionTracker#flush for the old window. Apply it first, then lose
      # the receipt for the whole refresh.
      hit = commands.any? { |cmd| cmd[1].to_s == W0_SHORT_KEY }
      @fired = true if hit
      hit
    end

    def snapshot
      { mode: @mode, fired: @fired,
        targets: { hist: W0_HIST_KEY, mid: W0_MID_KEY, short: W0_SHORT_KEY } }
    end

    private

    def w0_key?(key)
      [W0_HIST_KEY, W0_SHORT_KEY, W0_MID_KEY].include?(key.to_s)
    end
  end

  # Minimal Sidekiq::Config stand-in: Component#redis delegates here and the
  # real ExecutionTracker only needs #redis and #logger.
  class DrillConfig
    def initialize(pool, logger: nil)
      @pool = pool
      @logger = logger || Logger.new(File::NULL)
    end

    attr_reader :logger

    def redis(&block)
      @pool.with { |connection| block.call(connection) }
    end

    def redis_pool
      @pool
    end
  end
end
