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

  def test_nested_begin_gives_a_fresh_store_and_restores_on_end
    RequestStore.begin!
    RequestStore.write(:shared, "outer")

    RequestStore.begin!
    assert_equal true, RequestStore.active?
    assert_nil RequestStore.read(:shared)
    assert_equal({}, RequestStore.store)

    RequestStore.write(:shared, "inner")
    assert_equal "inner", RequestStore.read(:shared)

    RequestStore.end!
    assert_equal true, RequestStore.active?
    assert_equal "outer", RequestStore.read(:shared)
  end

  def test_nested_end_restores_even_when_the_inner_level_raised
    RequestStore.begin!
    RequestStore.write(:shared, "outer")

    RequestStore.begin!
    RequestStore.write(:shared, "inner")

    assert_raises RuntimeError do
      begin
        raise "inner boom"
      ensure
        RequestStore.end!
      end
    end

    assert_equal true, RequestStore.active?
    assert_equal "outer", RequestStore.read(:shared)
  end

  def test_explicitly_inherited_context_is_visible_only_to_the_inner_level
    RequestStore.begin!
    RequestStore.write(:shared, "outer")

    RequestStore.begin!(inherited: { shared: RequestStore.read(:shared) })
    assert_equal "outer", RequestStore.read(:shared)

    RequestStore.write(:shared, "inner-override")
    assert_equal "inner-override", RequestStore.read(:shared)

    RequestStore.end!
    assert_equal "outer", RequestStore.read(:shared)
  end

  def test_depth_tracks_synchronous_nesting
    assert_equal 0, RequestStore.depth

    RequestStore.begin!
    assert_equal 1, RequestStore.depth

    RequestStore.begin!
    assert_equal 2, RequestStore.depth

    RequestStore.end!
    assert_equal 1, RequestStore.depth

    RequestStore.end!
    assert_equal 0, RequestStore.depth
    assert_equal false, RequestStore.active?
  end

  def test_clear_resets_nesting_completely
    RequestStore.begin!
    RequestStore.write(:shared, "outer")
    RequestStore.begin!
    RequestStore.write(:shared, "inner")

    RequestStore.clear!

    assert_equal 0, RequestStore.depth
    assert_equal false, RequestStore.active?
    assert_equal({}, RequestStore.store)
  end
end
