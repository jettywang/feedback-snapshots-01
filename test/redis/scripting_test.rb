# frozen_string_literal: true

require "helper"

class TestScripting < Minitest::Test
  include Helper::Client

  FUNCTIONS_LIB = <<~LUA
    #!lua name=mylib
    local function myfunc(keys, args)
      return { keys, args }
    end
    redis.register_function('myfunc', myfunc)
    redis.register_function{function_name='myfunc_ro', callback=myfunc, flags={'no-writes'}}
  LUA

  def to_sha(script)
    r.script(:load, script)
  end

  def load_functions
    r.function(:flush)
    r.function(:load, FUNCTIONS_LIB)
  end

  def test_script_exists
    a = to_sha("return 1")
    b = a.succ

    assert_equal true, r.script(:exists, a)
    assert_equal false, r.script(:exists, b)
    assert_equal [true], r.script(:exists, [a])
    assert_equal [false], r.script(:exists, [b])
    assert_equal [true, false], r.script(:exists, [a, b])
  end

  def test_script_flush
    sha = to_sha("return 1")
    assert r.script(:exists, sha)
    assert_equal "OK", r.script(:flush)
    assert !r.script(:exists, sha)
  end

  def test_script_kill
    redis_mock(script: ->(arg) { "+#{arg.upcase}" }) do |redis|
      assert_equal "KILL", redis.script(:kill)
    end
  end

  def test_eval
    assert_equal 0, r.eval("return #KEYS")
    assert_equal 0, r.eval("return #ARGV")
    assert_equal ["k1", "k2"], r.eval("return KEYS", ["k1", "k2"])
    assert_equal ["a1", "a2"], r.eval("return ARGV", [], ["a1", "a2"])
  end

  def test_eval_with_options_hash
    assert_equal 0, r.eval("return #KEYS", {})
    assert_equal 0, r.eval("return #ARGV", {})
    assert_equal ["k1", "k2"], r.eval("return KEYS", { keys: ["k1", "k2"] })
    assert_equal ["a1", "a2"], r.eval("return ARGV", { argv: ["a1", "a2"] })
  end

  def test_evalsha
    assert_equal 0, r.evalsha(to_sha("return #KEYS"))
    assert_equal 0, r.evalsha(to_sha("return #ARGV"))
    assert_equal ["k1", "k2"], r.evalsha(to_sha("return KEYS"), ["k1", "k2"])
    assert_equal ["a1", "a2"], r.evalsha(to_sha("return ARGV"), [], ["a1", "a2"])
  end

  def test_evalsha_no_script
    error = defined?(RedisClient::NoScriptError) ? Redis::NoScriptError : Redis::CommandError
    assert_raises error do
      redis.evalsha("invalid")
    end
  end

  def test_evalsha_with_options_hash
    assert_equal 0, r.evalsha(to_sha("return #KEYS"), {})
    assert_equal 0, r.evalsha(to_sha("return #ARGV"), {})
    assert_equal ["k1", "k2"], r.evalsha(to_sha("return KEYS"), { keys: ["k1", "k2"] })
    assert_equal ["a1", "a2"], r.evalsha(to_sha("return ARGV"), { argv: ["a1", "a2"] })
  end

  def test_function_load
    target_version "7.0.0" do
      r.function(:flush)

      assert_equal "mylib", r.function(:load, FUNCTIONS_LIB)
      assert_raises(Redis::CommandError) { r.function(:load, FUNCTIONS_LIB) }
      assert_equal "mylib", r.function(:load, FUNCTIONS_LIB, replace: true)
    end
  end

  def test_function_list
    target_version "7.0.0" do
      load_functions

      reply = r.function(:list)
      assert_equal 1, reply.size

      library = reply.first
      assert_equal "mylib", library["library_name"]
      assert_equal "LUA", library["engine"]
      assert_nil library["library_code"]

      functions = library["functions"].sort_by { |function| function["name"] }
      assert_equal(%w[myfunc myfunc_ro], functions.map { |function| function["name"] })
      assert_nil functions.first["description"]
      assert_equal [], functions.first["flags"]
      assert_equal ["no-writes"], functions.last["flags"]
    end
  end

  def test_function_list_with_options
    target_version "7.0.0" do
      load_functions

      assert_equal [], r.function(:list, libraryname: "nosuchlib")

      reply = r.function(:list, libraryname: "mylib", withcode: true)
      assert_equal 1, reply.size
      assert_equal FUNCTIONS_LIB, reply.first["library_code"]

      positional = r.function(:list, "LIBRARYNAME", "mylib", "WITHCODE")
      assert_equal 1, positional.size
      assert_equal FUNCTIONS_LIB, positional.first["library_code"]
    end
  end

  def test_function_delete
    target_version "7.0.0" do
      load_functions

      assert_equal "OK", r.function(:delete, "mylib")
      assert_equal [], r.function(:list)
      assert_raises(Redis::CommandError) { r.function(:delete, "mylib") }
    end
  end

  def test_function_flush
    target_version "7.0.0" do
      load_functions

      assert_equal 1, r.function(:list).size
      assert_equal "OK", r.function(:flush)
      assert_equal [], r.function(:list)

      r.function(:load, FUNCTIONS_LIB)
      assert_equal "OK", r.function(:flush, "ASYNC")
      assert_equal [], r.function(:list)
    end
  end

  def test_function_dump_and_restore
    target_version "7.0.0" do
      load_functions

      payload = r.function(:dump)
      assert_kind_of String, payload

      r.function(:flush)
      assert_equal "OK", r.function(:restore, payload)
      assert_equal(["mylib"], r.function(:list).map { |library| library["library_name"] })

      # APPEND (the default policy) aborts on collision; REPLACE and FLUSH succeed.
      assert_raises(Redis::CommandError) { r.function(:restore, payload) }
      assert_equal "OK", r.function(:restore, payload, policy: :replace)
      assert_equal "OK", r.function(:restore, payload, policy: :flush)
    end
  end

  def test_function_stats
    target_version "7.0.0" do
      load_functions

      stats = r.function(:stats)
      assert_nil stats["running_script"]
      assert stats["engines"].key?("LUA")
      assert_kind_of Integer, stats["engines"]["LUA"]["libraries_count"]
      assert_kind_of Integer, stats["engines"]["LUA"]["functions_count"]
    end
  end

  def test_function_kill
    target_version "7.0.0" do
      error = assert_raises(Redis::CommandError) { r.function(:kill) }
      assert_match(/NOTBUSY/, error.message)
    end
  end

  def test_fcall
    target_version "7.0.0" do
      load_functions

      assert_equal [[], []], r.fcall("myfunc")
      assert_equal [["k1", "k2"], []], r.fcall("myfunc", ["k1", "k2"])
      assert_equal [["k1"], ["a1", "a2"]], r.fcall("myfunc", ["k1"], ["a1", "a2"])
    end
  end

  def test_fcall_with_options_hash
    target_version "7.0.0" do
      load_functions

      assert_equal [[], []], r.fcall("myfunc", {})
      assert_equal [["k1"], ["a1"]], r.fcall("myfunc", { keys: ["k1"], argv: ["a1"] })
    end
  end

  def test_fcall_unknown_function
    target_version "7.0.0" do
      load_functions

      assert_raises(Redis::CommandError) { r.fcall("nosuchfunc") }
    end
  end

  def test_fcall_ro
    target_version "7.0.0" do
      load_functions

      assert_equal [["k1"], ["a1"]], r.fcall_ro("myfunc_ro", ["k1"], ["a1"])
      assert_equal [["k1"], ["a1"]], r.fcall_ro("myfunc_ro", { keys: ["k1"], argv: ["a1"] })

      # myfunc is not registered with the no-writes flag.
      assert_raises(Redis::CommandError) { r.fcall_ro("myfunc") }
    end
  end

  def test_fcall_in_pipeline
    target_version "7.0.0" do
      load_functions

      result = r.pipelined do |pipeline|
        pipeline.fcall("myfunc", ["k1"], ["a1"])
        pipeline.function(:list)
      end

      assert_equal [["k1"], ["a1"]], result.first
      assert_equal(["mylib"], result.last.map { |library| library["library_name"] })
    end
  end
end

# Redis::Script locates the source for a SHA so a flushed script cache can be repaired,
# and it keeps the two failure classes apart: NOSCRIPT means "did not run" (safe to
# reload and retry), a transport failure means "may have run" (never retried blindly).
class TestScriptWrapper < Minitest::Test
  include Helper::Client

  def test_sha_matches_server
    script = Redis::Script.new("return 1")
    assert_equal r.script(:load, "return 1"), script.sha
  end

  def test_key_count_is_validated
    script = Redis::Script.new("return #KEYS", keys: 1)
    assert_equal 1, script.key_count

    assert_raises(ArgumentError) { Redis::Script.new("return 1", keys: -1) }
    assert_raises(ArgumentError) { Redis::Script.new("") }
    assert_raises(ArgumentError) { script.call(r, %w[a b]) }
  end

  def test_evalsha_is_the_fast_path_and_reports_executed
    script = Redis::Script.new("return 1")
    r.script(:load, script.source)

    result = nil
    value = nil
    script.call(r) { |v, outcome| value = v; result = outcome }
    assert_equal 1, value
    assert_equal :executed, result.state
    assert_equal 1, result.attempts
    assert_equal script.sha, result.sha
  end

  def test_flushed_cache_is_repaired_by_the_exact_version
    v1 = Redis::Script.new("return 1")
    v2 = Redis::Script.new("return 2")
    r.script(:load, v1.source)

    r.script(:flush)

    result = nil
    value = nil
    v1.call(r) { |v, outcome| value = v; result = outcome }
    assert_equal 1, value
    assert_equal :executed, result.state
    assert_equal 2, result.attempts, "evalsha + one eval after NOSCRIPT"

    # The missing SHA is repaired from its own body, so v2 runs its own rule version.
    assert_equal 2, v2.call(r)
    assert_equal false, r.script(:exists, v1.sha.succ)
  end

  def test_retry_after_noscript_cannot_double_apply_when_ledger_is_used
    body = <<~LUA
      local remaining = redis.call("HINCRBY", KEYS[1], "used", ARGV[2])
      return remaining
    LUA
    script = Redis::Script.with_ledger(body, receipt_prefix: "receipt:", receipt_ttl: 60)

    r.script(:load, script.source)
    assert_equal 1, script.call(r, ["quota:a"], %w[receipt-1 1])

    r.script(:flush) # simulate the scheduled cache purge between the two attempts

    result = nil
    script.call(r, ["quota:a"], %w[receipt-1 1]) { |_v, outcome| result = outcome }
    assert_equal :deduplicated, result.state, "the replayed EVAL must observe the stored receipt"

    assert_equal "1", r.hget("quota:a", "used")
    assert_equal "1", r.get("receipt:receipt-1")
  end

  def test_transport_failure_is_ambiguous_and_not_retried
    script = Redis::Script.new("return 1")
    r.script(:load, script.source)
    # The reply is lost after the body already ran (a dropped link / read timeout,
    # not a NOSCRIPT): the call must surface it, not silently re-run the write.
    r.enqueue_reply_loss

    error = assert_raises(Redis::Script::AmbiguousError) { script.call(r) }
    assert error.result.ambiguous?
    assert_equal 1, error.result.attempts
    assert_kind_of Redis::ConnectionError, error.cause
  end

  def test_ledger_charges_once_per_side_while_switching_and_switching_back
    body = <<~LUA
      local remaining = redis.call("HINCRBY", KEYS[1], "used", ARGV[2])
      return remaining
    LUA
    ledger = Redis::QuotaLedger.new(old_redis: r, new_redis: r2, receipt_ttl: 60)

    first = ledger.debit(side: :old, receipt: "receipt-2", account: "b", amount: 1)
    assert_equal :executed, first.state
    assert_equal 1, first.value

    # The scheduled flush between sides must not re-charge the receipt on the side that
    # already has it, while the other side still applies it exactly once.
    r.script(:flush)
    again = ledger.debit(side: :old, receipt: "receipt-2", account: "b", amount: 1)
    assert_equal :deduplicated, again.state
    on_new = ledger.debit(side: :new, receipt: "receipt-2", account: "b", amount: 1)
    assert_equal :executed, on_new.state

    assert_equal "1", r.hget("quota:b", "used")
    assert_equal "1", r2.hget("quota:b", "used")
  end
end
