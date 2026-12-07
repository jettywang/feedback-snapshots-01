require 'minitest/autorun'
require 'request_store'

class NilFetchDiagnosticTest < Minitest::Test
  KEY = :reconcile

  class RecordingStore < Hash
    attr_reader :label, :events

    def initialize(label)
      super()
      @label = label
      @events = []
    end

    def [](key)
      value = super
      @events << [:read, key, value]
      value
    end

    def []=(key, value)
      @events << [:write, key, value]
      super
    end

    def key?(key)
      present = super
      @events << [:key?, key, present]
      present
    end

    def delete(key, &block)
      existed = raw_key?(key)
      value = existed ? raw_read(key) : :__absent__
      result = super(key, &block)
      @events << [:delete, key, value, existed]
      result
    end

    def raw_key?(key)
      Hash.instance_method(:key?).bind(self).call(key)
    end

    def raw_read(key)
      Hash.instance_method(:[]).bind(self).call(key)
    end

    def write_count
      @events.count { |event| event[0] == :write }
    end
  end

  def setup
    RequestStore.clear!
    @outer = RecordingStore.new(:outer)
    @inner = RecordingStore.new(:inner)
    RequestStore.store = @outer
  end

  def teardown
    RequestStore.clear!
  end

  def switch(store)
    saved = RequestStore.store
    RequestStore.store = store
    yield
  ensure
    RequestStore.store = saved
  end

  def clear_events
    @outer.events.clear
    @inner.events.clear
  end

  def test_nil_fetch_timeline
    switch(@inner) { RequestStore.write(KEY, nil) }
    clear_events

    # Inner already holds nil: the nested fetch must hit and skip its generator.
    outer_calls = 0
    inner_calls = 0
    result = RequestStore.fetch(KEY) do
      outer_calls += 1
      switch(@inner) do
        RequestStore.fetch(KEY) do
          inner_calls += 1
          raise 'inner generator must not run when the key exists'
        end
      end
    end

    assert_nil result
    assert_equal 1, outer_calls
    assert_equal 0, inner_calls
    assert @outer.raw_key?(KEY)
    assert @inner.raw_key?(KEY)
    assert_same @outer, RequestStore.store
    assert_equal 1, @outer.write_count
    assert_equal 0, @inner.write_count

    # Deleting the inner nil forces the inner store to recalculate.
    RequestStore.delete(KEY)
    switch(@inner) { RequestStore.delete(KEY) }
    clear_events

    outer_calls = 0
    inner_calls = 0
    result = RequestStore.fetch(KEY) do
      outer_calls += 1
      switch(@inner) do
        RequestStore.fetch(KEY) do
          inner_calls += 1
          nil
        end
      end
    end

    assert_nil result
    assert_equal 1, outer_calls
    assert_equal 1, inner_calls
    assert @outer.raw_key?(KEY)
    assert @inner.raw_key?(KEY)
    assert_same @outer, RequestStore.store
    assert_equal 1, @outer.write_count
    assert_equal 1, @inner.write_count

    # The inner generator raises: neither fetch may write, and the outer store
    # must be restored after handling the exception.
    RequestStore.delete(KEY)
    switch(@inner) { RequestStore.delete(KEY) }
    clear_events

    outer_calls = 0
    inner_calls = 0
    error = assert_raises(RuntimeError) do
      RequestStore.fetch(KEY) do
        outer_calls += 1
        switch(@inner) do
          RequestStore.fetch(KEY) do
            inner_calls += 1
            raise 'inner generation failed'
          end
        end
      end
    end

    assert_equal 'inner generation failed', error.message
    assert_equal 1, outer_calls
    assert_equal 1, inner_calls
    refute @outer.raw_key?(KEY)
    refute @inner.raw_key?(KEY)
    assert_same @outer, RequestStore.store
    assert_equal 0, @outer.write_count
    assert_equal 0, @inner.write_count

    # Fetch outer again after the failure: it is a real miss and must save.
    clear_events

    outer_calls = 0
    inner_calls = 0
    result = RequestStore.fetch(KEY) do
      outer_calls += 1
      switch(@inner) do
        RequestStore.fetch(KEY) do
          inner_calls += 1
          nil
        end
      end
    end

    assert_nil result
    assert_equal 1, outer_calls
    assert_equal 1, inner_calls
    assert @outer.raw_key?(KEY)
    assert @inner.raw_key?(KEY)
    assert_same @outer, RequestStore.store
    assert_equal 1, @outer.write_count
    assert_equal 1, @inner.write_count

    # Control: outer has no key and generation succeeds without switching.
    # A unique object proves the stored value is the generated object itself.
    RequestStore.delete(KEY)
    clear_events

    generated = Object.new
    outer_calls = 0
    result = RequestStore.fetch(KEY) do
      outer_calls += 1
      generated
    end

    assert_equal 1, outer_calls
    assert_same generated, result
    assert_same generated, @outer.raw_read(KEY)
    assert @outer.raw_key?(KEY)
    assert_same @outer, RequestStore.store
    assert_equal 1, @outer.write_count
    assert_equal 0, @inner.write_count
  end
end
