# frozen_string_literal: true

require "digest"

class Redis
  # A Lua script whose SHA is computed locally, so +evalsha+ never has to guess which
  # version of a script a particular server has cached.
  #
  # The gem's plain +evalsha+ only knows a SHA, not the source that produced it. When the
  # server reports +NOSCRIPT+ the SHA is gone and the source is unrecoverable, so a caller
  # that retries is guessing: it may re-submit the script against the wrong server, or
  # retry an execution that had already taken effect. A +Script+ pairs every SHA with
  # the exact body that hashes to it and can therefore repair a missing script safely:
  #
  # * <b>A SHA tells the server which *rule version* to run.</b> +evalsha+ is always the
  #   fast path; the body is only sent when the server authoritatively answers +NOSCRIPT+,
  #   and then by +EVAL+ so a loaded script is not mutated between the check and the run.
  # * <b>A +NOSCRIPT+ means the script did not execute.</b> Redis raises it while resolving
  #   the SHA, before the body is entered, so retrying can never double-apply a write.
  #   A dropped connection or a read timeout is different: the command may have run and
  #   only the reply was lost. Those outcomes are surfaced, never silently retried.
  #
  #   @example
  #     debit = Redis::Script.new(<<~LUA, keys: 1)
  #       local remaining = redis.call("HINCRBY", KEYS[1], ARGV[1], -tonumber(ARGV[2]))
  #       ...
  #     LUA
  #     debit.call(redis, ["quota:acct:42"], ["used", "1", "receipt-123"])
  #
  # +keys:+ is the number of leading KEYS/ARGV values that are Redis keys (it only
  # matters for cluster routing; the server derives it from the call itself). A script
  # with its own ledger can report an +:deduplicated+ outcome per receipt when handed a
  # block, so a caller distinguishes "this call moved the quota" from "this receipt had
  # already moved it on a previous attempt" without double-charging.
  class Script
    # The outcome of one logical execution. +state+ is one of:
    #
    # * +:executed+    - the reply is the script's own result from this call
    # * +:deduplicated+ - the server recognised the receipt and did not run the write again
    # * +:ambiguous+   - the command may have executed but the reply was lost (reconnect or
    #                   timeout); callers must not blindly re-issue it
    class Result
      STATES = %i[executed deduplicated ambiguous].freeze

      attr_reader :value, :state, :sha, :attempts

      def initialize(value, state:, sha:, attempts:)
        raise ArgumentError, "unknown state #{state.inspect}" unless STATES.include?(state)

        @value = value
        @state = state
        @sha = sha
        @attempts = attempts
        freeze
      end

      def executed?
        state == :executed
      end

      def deduplicated?
        state == :deduplicated
      end

      def ambiguous?
        state == :ambiguous
      end

      def to_s
        "#<Redis::Script::Result state=#{state} sha=#{sha} attempts=#{attempts}>"
      end
      alias inspect to_s
    end

    attr_reader :source, :sha

    # The reply a ledger-backed script sends when the receipt it was given has already
    # been applied: the write did not run again. Must match +redis.replicate_commands()+
    # -free +return+ in the generated ledger body.
    DEDUPE_REPLY = "REDIS_SCRIPT_DEDUPLICATED"

    # The message raised (as +AmbiguousError#cause+'s message) when the server-execution
    # outcome is unknown. Kept stable so callers can key retry policy off it.
    AMBIGUOUS_MESSAGE = "script execution result is unknown; the command may have run"

    # Raised by +Script#call+ when a connection error or read timeout interrupted the
    # command after it was written. The script may have executed and only the reply was
    # lost; retrying blindly can double-apply a write. +result+ carries the +:ambiguous+
    # outcome (with the +attempts+ made); +cause+ is the underlying transport error.
    class AmbiguousError < Redis::BaseConnectionError
      attr_reader :result

      def initialize(result)
        @result = result
        super("#{AMBIGUOUS_MESSAGE} (script #{result.sha})")
      end
    end

    # @param source [String] the Lua body, hashed exactly as the server hashes it
    # @param keys [Integer] how many leading key arguments to route on (cluster)
    def initialize(source, keys: 0)
      source = String(source)
      raise ArgumentError, "script source must not be empty" if source.empty?

      keys = Integer(keys)
      raise ArgumentError, "keys must be >= 0" if keys.negative?

      @sha = ::Digest::SHA1.hexdigest(source)
      @keys = keys
      @source = source.freeze
      freeze
    end

    def key_count
      @keys
    end

    # Build a +Script+ from a body fragment that performs a write, wrapping it so a single
    # receipt can be applied at most once on any server that ever sees it.
    #
    # The generated body checks a receipt key first and returns
    # +DEDUPE_REPLY+ without running +body+ when the receipt is already
    # present. Otherwise it runs +body+, stores the receipt (the receipt key names its
    # server-side execution time via its own +TTL+) and returns the body's result.
    #
    # Because the check and the write run inside one atomic script, a duplicate delivery
    # of the same receipt - a client retry, a replay after +NOSCRIPT+, or the same receipt
    # reaching the other Redis - can no longer move the quota twice. Each Redis keeps its
    # own receipt namespace, so a receipt is spent independently on each authoritative
    # side (exactly one charge per side per receipt, as a dual-run design requires), and
    # the +:deduplicated+ state makes a caller able to tell the two apart.
    #
    # @param body [String] Lua body ending in +return <result>+
    # @param receipt_prefix [String] prefix used for the per-receipt key
    # @param receipt_ttl [Integer] seconds a receipt is remembered (>= one retry horizon)
    # @param keys [Integer] leading key arguments to route on (cluster)
    # @return [Script] script safe to retry by receipt
    def self.with_ledger(body, receipt_prefix:, receipt_ttl:, keys: 1)
      receipt_prefix = String(receipt_prefix)
      raise ArgumentError, "receipt_prefix must not be empty" if receipt_prefix.empty?

      receipt_ttl = Integer(receipt_ttl)
      raise ArgumentError, "receipt_ttl must be positive" if receipt_ttl <= 0

      marker = lua_string(DEDUPE_REPLY)
      source = <<~LUA
        local receipt = ARGV[1]
        local receipt_key = #{lua_string(receipt_prefix)} .. receipt
        if redis.call("SET", receipt_key, "1", "NX", "EX", #{receipt_ttl}) == false then
          return #{marker}
        end
        -- pcall, not a bare call: if the write fails the receipt must not stay claimed,
        -- or a retry with the same receipt would be answered "deduplicated" without ever
        -- having run the write.
        local ok, result = pcall(function()
          #{body}
        end)
        if not ok then
          redis.call("DEL", receipt_key)
          if type(result) == "table" and result.err then
            return redis.error_reply(result.err)
          end
          return redis.error_reply(tostring(result))
        end
        if result == "#{DEDUPE_REPLY}" then
          -- The body itself reports that the business receipt has already been applied
          -- (for example a second account using the same receipt): release the claim.
          redis.call("DEL", receipt_key)
        end
        return result
      LUA
      new(source, keys: keys)
    end

    # Escape +value+ as a Lua double-quoted string literal. Every byte but the ones Lua
    # requires to be escaped is emitted as-is; control bytes are decimal escapes so the
    # body stays one line and the digest is stable across Ruby versions.
    def self.lua_string(value)
      escaped = String(value).gsub(/[\\"\x00-\x1f]/) do |char|
        case char
        when "\\" then "\\\\"
        when '"' then '\\"'
        else format("\\%03d", char.ord)
        end
      end
      "\"#{escaped}\""
    end

    # Run the script, preferring +EVALSHA+.
    #
    # On +NOSCRIPT+ the exact source is replayed once with +EVAL+; the extra attempt is
    # provably free of the "already ran" case because Redis raises +NOSCRIPT+ while
    # resolving the SHA, before the body is entered. TRANSPORT failures are not treated
    # as +NOSCRIPT+: they raise +Redis::Script::AmbiguousError+ (with the outcome carried
    # on the error) so a caller can decide whether to re-submit by receipt, instead of
    # silently retrying a write whose reply merely arrived late.
    #
    # Scripts generated by +Script.with_ledger+ return +DEDUPE_REPLY+ when the receipt
    # has already been applied; those calls are reported as +:deduplicated+. Every other
    # reply is +:executed+.
    #
    # @param redis [Redis, Redis::Distributed, Redis::Cluster] any client with #evalsha
    # @param keys [Array] key arguments (at most +keys:+ of them)
    # @param argv [Array] non-key arguments
    # @yieldparam value the script reply
    # @yieldparam result [Result] the full outcome, including +:deduplicated+
    # @return the script reply, or the block's value when one is given
    def call(redis, keys = [], argv = [])
      raise ArgumentError, "choose at most #{@keys} key argument(s)" if keys.length > @keys

      keys = keys.to_a
      argv = argv.to_a
      attempts = 0
      begin
        attempts += 1
        value = redis.evalsha(@sha, keys, argv)
        state = value == DEDUPE_REPLY ? :deduplicated : :executed
      rescue Redis::NoScriptError
        # The server resolved the command but had no script for this SHA: nothing ran.
        # Send the body itself, which is also the only way to be sure the intended
        # *version* (not whatever body happens to hash to this SHA) executes.
        attempts += 1
        value = redis.eval(@source, keys, argv)
        state = value == DEDUPE_REPLY ? :deduplicated : :executed
      rescue Redis::TimeoutError, Redis::ConnectionError => error
        # The command was written but the reply was lost (read timeout, dropped link). It may
        # have executed, so it is never retried here; the receipt ledger is what a caller uses
        # to decide safely. CannotConnectError is excluded: nothing was sent, so the retry is
        # the caller's ordinary reconnect.
        result = Result.new(nil, state: :ambiguous, sha: @sha, attempts: attempts)
        raise AmbiguousError.new(result), cause: error
      end

      result = Result.new(value, state: state, sha: @sha, attempts: attempts)
      block_given? ? yield(value, result) : value
    end

    def inspect
      "#<Redis::Script sha=#{@sha} keys=#{@keys}>"
    end
    alias to_s inspect
  end

  # Reference implementation of a usage-quota debit that stays correct while a service is
  # hot-switched between two independent Redis instances and their script caches are
  # flushed.
  #
  # The ledger is a pair of +Redis+ connections (one per authoritative side) that share one
  # +Script+. A debit carries a business receipt id; the generated script applies it at most
  # once *per side* and reports whether this call applied it (+:executed+) or found it
  # already applied (+:deduplicated+). That makes the three failure modes distinguishable:
  #
  # * +NOSCRIPT+ after a cache flush - the script body is available locally, so it is
  #   reloaded and run once; the ledger still suppresses a double charge if the receipt had
  #   already landed.
  # * A late reply / dropped connection (+AmbiguousError+) - the ledger (or the caller's
  #   receipt) is re-checked on the side that may have seen it; it never blindly re-runs.
  # * Switching and switching back - each side's charges are independent, but a receipt is
  #   never applied twice *on the same side*, so every receipt is charged exactly once per
  #   authoritative side and the returned +Result+ names which execution really happened.
  #
  # The two connections are built once and reused, so no extra Redis connection threads are
  # created per call.
  #
  #   ledger = Redis::QuotaLedger.new(old_redis: r_old, new_redis: r_new)
  #   ledger.debit(receipt: "b-42", account: "acct-42", amount: 1)
  #
  # The script must return a number (the remaining quota); the ledger's receipt bookkeeping
  # lives in keys prefixed with +receipt_prefix+ and is bounded by +receipt_ttl+.
  #
  # The script sees the account quota in +KEYS[1]+, the receipt id in +ARGV[1]+ and the
  # amount to debit in +ARGV[2]+ (the ledger body consumes only +ARGV[1]+ so the caller's
  # contract stays one-based):
  #
  #   local remaining = redis.call("HINCRBY", KEYS[1], "used", ARGV[2])
  #   return remaining
  class QuotaLedger
    # The write applied once per receipt. +ARGV[1]+ is the receipt that
    # +Script.with_ledger+ consumes; the caller's amount is +ARGV[2]+.
    DEFAULT_BODY = <<~LUA
      local remaining = redis.call("HINCRBY", KEYS[1], "used", ARGV[2])
      return remaining
    LUA

    attr_reader :script

    # @param old_redis [Redis] first authoritative side
    # @param new_redis [Redis] second authoritative side
    # @param body [String] body run after the receipt gate; sees KEYS[1] and ARGV[1..]
    # @param receipt_prefix [String]
    # @param receipt_ttl [Integer]
    def initialize(old_redis:, new_redis:, body: DEFAULT_BODY, receipt_prefix: "quota:receipt:",
                   receipt_ttl: 86_400)
      @sides = { old: old_redis, new: new_redis }.freeze
      @script = Script.with_ledger(body, receipt_prefix: receipt_prefix, receipt_ttl: receipt_ttl, keys: 1)
    end

    # The Redis client for +side+ (+:old+ or +:new+).
    def side(side)
      @sides.fetch(side) { raise ArgumentError, "unknown side #{side.inspect}" }
    end

    # Apply +receipt+ against +side+ (+:old+ or +:new+), returning the ledger +Result+.
    # An +AmbiguousError+ is re-checked on the same side: the generated script is idempotent
    # per receipt, so a receipt that is now present was applied by the interrupted call
    # (+:deduplicated+) and is not charged again.
    def debit(side:, receipt:, account:, amount:)
      redis = self.side(side)
      keys = ["quota:#{account}"]
      argv = [receipt.to_s, amount.to_i.to_s]
      result = nil
      runner = lambda do
        @script.call(redis, keys, argv) do |value, outcome|
          result = outcome
          value
        end
      end
      begin
        runner.call
      rescue Redis::Script::AmbiguousError
        # The interrupted execution may have stored the receipt; the idempotent re-run either
        # applies it now (:executed) or confirms it already landed (:deduplicated).
        runner.call
      end
      result
    end

    def inspect
      "#<Redis::QuotaLedger script=#{@script.sha}>"
    end
    alias to_s inspect
  end
end

class Redis
  module Commands
    module Scripting
      # Control remote script registry.
      #
      # @example Load a script
      #   sha = redis.script(:load, "return 1")
      #     # => <sha of this script>
      # @example Check if a script exists
      #   redis.script(:exists, sha)
      #     # => true
      # @example Check if multiple scripts exist
      #   redis.script(:exists, [sha, other_sha])
      #     # => [true, false]
      # @example Flush the script registry
      #   redis.script(:flush)
      #     # => "OK"
      # @example Kill a running script
      #   redis.script(:kill)
      #     # => "OK"
      #
      # @param [String] subcommand e.g. `exists`, `flush`, `load`, `kill`
      # @param [Array<String>] args depends on subcommand
      # @return [String, Boolean, Array<Boolean>, ...] depends on subcommand
      #
      # @see #eval
      # @see #evalsha
      def script(subcommand, *args)
        subcommand = subcommand.to_s.downcase

        if subcommand == "exists"
          arg = args.first

          send_command([:script, :exists, arg]) do |reply|
            reply = reply.map { |r| Boolify.call(r) }

            if arg.is_a?(Array)
              reply
            else
              reply.first
            end
          end
        else
          send_command([:script, subcommand] + args)
        end
      end

      # Evaluate Lua script.
      #
      # @example EVAL without KEYS nor ARGV
      #   redis.eval("return 1")
      #     # => 1
      # @example EVAL with KEYS and ARGV as array arguments
      #   redis.eval("return { KEYS, ARGV }", ["k1", "k2"], ["a1", "a2"])
      #     # => [["k1", "k2"], ["a1", "a2"]]
      # @example EVAL with KEYS and ARGV in a hash argument
      #   redis.eval("return { KEYS, ARGV }", :keys => ["k1", "k2"], :argv => ["a1", "a2"])
      #     # => [["k1", "k2"], ["a1", "a2"]]
      #
      # @param [Array<String>] keys optional array with keys to pass to the script
      # @param [Array<String>] argv optional array with arguments to pass to the script
      # @param [Hash] options
      #   - `:keys => Array<String>`: optional array with keys to pass to the script
      #   - `:argv => Array<String>`: optional array with arguments to pass to the script
      # @return depends on the script
      #
      # @see #script
      # @see #evalsha
      def eval(*args)
        _eval(:eval, args)
      end

      # Evaluate Lua script by its SHA.
      #
      # @example EVALSHA without KEYS nor ARGV
      #   redis.evalsha(sha)
      #     # => <depends on script>
      # @example EVALSHA with KEYS and ARGV as array arguments
      #   redis.evalsha(sha, ["k1", "k2"], ["a1", "a2"])
      #     # => <depends on script>
      # @example EVALSHA with KEYS and ARGV in a hash argument
      #   redis.evalsha(sha, :keys => ["k1", "k2"], :argv => ["a1", "a2"])
      #     # => <depends on script>
      #
      # @param [Array<String>] keys optional array with keys to pass to the script
      # @param [Array<String>] argv optional array with arguments to pass to the script
      # @param [Hash] options
      #   - `:keys => Array<String>`: optional array with keys to pass to the script
      #   - `:argv => Array<String>`: optional array with arguments to pass to the script
      # @return depends on the script
      #
      # @see #script
      # @see #eval
      def evalsha(*args)
        _eval(:evalsha, args)
      end

      # Manage Redis Functions libraries.
      #
      # @example Load a library
      #   redis.function(:load, "#!lua name=mylib\n...")
      #     # => "mylib"
      # @example Replace an existing library
      #   redis.function(:load, code, replace: true)
      #     # => "mylib"
      # @example List loaded libraries
      #   redis.function(:list)
      #     # => [{ "library_name" => "mylib", "engine" => "LUA", "functions" => [...] }]
      # @example List one library including its source code
      #   redis.function(:list, libraryname: "mylib", withcode: true)
      # @example Delete a library
      #   redis.function(:delete, "mylib")
      #     # => "OK"
      # @example Dump and restore all libraries
      #   payload = redis.function(:dump)
      #   redis.function(:restore, payload, policy: :replace)
      #     # => "OK"
      # @example Get engine and running-function statistics
      #   redis.function(:stats)
      #     # => { "running_script" => nil,
      #     #      "engines" => { "LUA" => { "libraries_count" => 1, "functions_count" => 2 } } }
      # @example Kill the currently running function
      #   redis.function(:kill)
      #     # => "OK"
      #
      # @param [String, Symbol] subcommand e.g. `load`, `delete`, `flush`, `list`, `dump`, `restore`, `stats`, `kill`
      # @param [Array<String>] args depends on subcommand
      # @param [Hash] options
      #   - `:replace => true`: (`load`) overwrite an existing library of the same name
      #   - `:libraryname => String`: (`list`) only list libraries matching this pattern
      #   - `:withcode => true`: (`list`) include each library's source code in the reply
      #   - `:policy => Symbol`: (`restore`) one of `:append` (default), `:flush`, `:replace`
      # @return [String, Array<Hash>, Hash] depends on subcommand
      #
      # @see #fcall
      # @see #fcall_ro
      def function(subcommand, *args, **options)
        subcommand = subcommand.to_s.downcase

        case subcommand
        when "load"
          command = %i[function load]
          command << "REPLACE" if options[:replace]
          send_command(command + args)
        when "list"
          command = %i[function list] + args
          command << "LIBRARYNAME" << options[:libraryname] if options[:libraryname]
          command << "WITHCODE" if options[:withcode]
          send_command(command, &HashifyFunctionList)
        when "restore"
          command = %i[function restore] + args
          command << options[:policy].to_s.upcase if options[:policy]
          send_command(command)
        when "stats"
          send_command(%i[function stats], &HashifyFunctionStats)
        else
          send_command([:function, subcommand] + args)
        end
      end

      # Invoke a Redis Function loaded with FUNCTION LOAD.
      #
      # @example FCALL without keys nor arguments
      #   redis.fcall("myfunc")
      #     # => <depends on the function>
      # @example FCALL with keys and arguments as array arguments
      #   redis.fcall("myfunc", ["k1", "k2"], ["a1", "a2"])
      #     # => <depends on the function>
      # @example FCALL with keys and arguments in a hash argument
      #   redis.fcall("myfunc", :keys => ["k1", "k2"], :argv => ["a1", "a2"])
      #     # => <depends on the function>
      #
      # @param [Array<String>] keys optional array with keys to pass to the function
      # @param [Array<String>] argv optional array with arguments to pass to the function
      # @param [Hash] options
      #   - `:keys => Array<String>`: optional array with keys to pass to the function
      #   - `:argv => Array<String>`: optional array with arguments to pass to the function
      # @return depends on the function
      #
      # @see #function
      # @see #fcall_ro
      def fcall(*args)
        _eval(:fcall, args)
      end

      # Invoke a read-only Redis Function loaded with FUNCTION LOAD.
      #
      # The function must have been registered with the `no-writes` flag.
      #
      # @example FCALL_RO with a key
      #   redis.fcall_ro("myfunc", ["k1"])
      #     # => <depends on the function>
      #
      # @param [Array<String>] keys optional array with keys to pass to the function
      # @param [Array<String>] argv optional array with arguments to pass to the function
      # @param [Hash] options
      #   - `:keys => Array<String>`: optional array with keys to pass to the function
      #   - `:argv => Array<String>`: optional array with arguments to pass to the function
      # @return depends on the function
      #
      # @see #function
      # @see #fcall
      def fcall_ro(*args)
        _eval(:fcall_ro, args)
      end

      private

      def _eval(cmd, args)
        script = args.shift
        options = args.pop if args.last.is_a?(Hash)
        options ||= {}

        keys = args.shift || options[:keys] || []
        argv = args.shift || options[:argv] || []

        send_command([cmd, script, keys.length] + keys + argv)
      end
    end
  end
end
