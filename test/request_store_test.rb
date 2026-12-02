require 'minitest/autorun'

require 'request_store'

class RequestStoreTest < Minitest::Test
  def setup
    RequestStore.clear!
  end

  def teardown
    RequestStore.clear!
  end

  def test_initial_state
    Thread.current[:request_store] = nil
    assert_equal RequestStore.store, Hash.new
  end

  def test_init_with_hash
    assert_equal Hash.new, RequestStore.store
  end

  def test_assign_store
    store_obj = { test_key: 'test' }
    RequestStore.store = store_obj
    assert_equal 'test', RequestStore.store[:test_key]
    assert_equal store_obj, RequestStore.store
  end

  def test_clear
    RequestStore.store[:foo] = 1
    RequestStore.clear!
    assert_equal Hash.new, RequestStore.store
  end

  def test_quacks_like_hash
    RequestStore.store[:foo] = 1
    assert_equal 1, RequestStore.store[:foo]
    assert_equal 1, RequestStore.store.fetch(:foo)
  end

  def test_read
    RequestStore.store[:foo] = 1
    assert_equal 1, RequestStore.read(:foo)
    assert_equal 1, RequestStore[:foo]
  end

  def test_write
    RequestStore.write(:foo, 1)
    assert_equal 1, RequestStore.store[:foo]
    RequestStore[:foo] = 2
    assert_equal 2, RequestStore.store[:foo]
  end

  def test_fetch
    assert_equal 2, RequestStore.fetch(:foo) { 1 + 1 }
    assert_equal 2, RequestStore.fetch(:foo) { 2 + 2 }
  end

  def test_delete
    assert_equal 2, RequestStore.fetch(:foo) { 1 + 1 }
    assert_equal 2, RequestStore.delete(:foo) { 2 + 2 }
    assert_equal 4, RequestStore.delete(:foo) { 2 + 2 }
  end

  def test_delegates_to_thread
    RequestStore.store[:foo] = 1
    assert_equal 1, Thread.current[:request_store][:foo]
  end

  def test_active_state
    assert_equal false, RequestStore.active?

    RequestStore.begin!
    assert_equal true, RequestStore.active?

    RequestStore.end!
    assert_equal false, RequestStore.active?
  end

  def test_capture_only_selected_keys
    RequestStore.write(:tracking_id, "abc")
    RequestStore.write(:user_id, 42)

    captured = RequestStore.capture(:tracking_id)

    assert_equal({ tracking_id: "abc" }, captured)
    refute captured.key?(:user_id)
  end

  def test_capture_keeps_values_at_capture_time
    RequestStore.write(:tracking_id, "abc")
    captured = RequestStore.capture(:tracking_id)

    RequestStore.write(:tracking_id, "xyz")

    assert_equal "abc", captured[:tracking_id]
    assert_equal "xyz", RequestStore.read(:tracking_id)
  end

  def test_capture_skips_absent_keys
    assert_equal({}, RequestStore.capture(:missing))
  end

  def test_restore_exposes_only_captured_keys_and_restores_store
    RequestStore.write(:tracking_id, "abc")
    RequestStore.write(:request_only, "keep")
    captured = RequestStore.capture(:tracking_id)

    result = nil
    RequestStore.restore(captured) do
      result = RequestStore.read(:tracking_id)
      refute RequestStore.exist?(:request_only)
      RequestStore.write(:child_task, "done")
    end

    assert_equal "abc", result
    assert_equal "keep", RequestStore.read(:request_only)
    refute RequestStore.exist?(:child_task)
    assert_equal "abc", RequestStore.read(:tracking_id)
  end

  def test_restore_isolated_from_caller_writes
    RequestStore.write(:tracking_id, "abc")
    captured = RequestStore.capture(:tracking_id)

    RequestStore.restore(captured) do
      RequestStore.write(:tracking_id, "changed")
    end

    assert_equal "abc", RequestStore.read(:tracking_id)
  end

  def test_restore_keeps_active_state
    RequestStore.begin!
    captured = RequestStore.capture
    active_inside = nil

    begin
      RequestStore.restore(captured) do
        active_inside = RequestStore.active?
      end
    ensure
      RequestStore.end!
    end

    assert_equal true, active_inside
    assert_equal false, RequestStore.active?
  end

  def test_restore_exits_scope_on_error
    RequestStore.write(:tracking_id, "abc")
    captured = RequestStore.capture(:tracking_id)

    assert_raises RuntimeError do
      RequestStore.restore(captured) do
        raise "FAIL"
      end
    end

    assert_equal "abc", RequestStore.read(:tracking_id)
    refute RequestStore.exist?(:child_task)
  end

  def test_restore_requires_block
    assert_raises ArgumentError do
      RequestStore.restore({})
    end
  end

  def test_fiber_worker_uses_captured_snapshot
    RequestStore.write(:tracking_id, "abc")
    RequestStore.write(:request_only, "keep")
    RequestStore.begin!
    captured = RequestStore.capture(:tracking_id)

    observed = {}
    worker = Fiber.new do
      RequestStore.restore(captured) do
        observed[:tracking_id] = RequestStore.read(:tracking_id)
        observed[:request_only] = RequestStore.read(:request_only)
        RequestStore.write(:tracking_id, "worker")
        observed[:captured_at_capture] = captured[:tracking_id]
      end
      observed[:active] = RequestStore.active?
    end

    worker.resume

    assert_equal "abc", observed[:tracking_id]
    assert_nil observed[:request_only]
    assert_equal "abc", observed[:captured_at_capture]
    assert_equal false, observed[:active]
    assert_equal "abc", RequestStore.read(:tracking_id)
    assert_equal "keep", RequestStore.read(:request_only)
    RequestStore.end!
  end
end
