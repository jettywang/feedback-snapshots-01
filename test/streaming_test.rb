require 'minitest/test'
require 'minitest/autorun'

require 'request_store'

class StreamingLifecycleTest < Minitest::Test
  # In-memory body with marked chunks. It can be enumerated several
  # times at different call points, records the marker visible from
  # inside on every segment, and fails once at a configured segment.
  class SegmentBody
    def initialize(name, chunks, observations, fail_at: nil)
      @name = name
      @chunks = chunks
      @observations = observations
      @fail_at = fail_at
      @failed = false
      @closed = false
    end

    def each
      return enum_for(:each) unless block_given?

      @chunks.each_with_index do |chunk, index|
        @observations << [@name, chunk, RequestStore.store[:marker]]

        if index == @fail_at && !@failed
          @failed = true
          raise "boom-#{@name}"
        end

        yield chunk
      end
    end

    def close
      @closed = true
    end

    def closed?
      @closed
    end
  end

  # App that registers its marker and returns headers before the body
  # runs any of its (lazy) queries.
  class MarkerApp
    def initialize(marker, body)
      @marker = marker
      @body = body
    end

    def call(_env)
      RequestStore.store[:marker] = @marker
      [200, {}, @body]
    end
  end

  def test_interleaved_streaming_bodies_keep_their_own_lifecycle
    observations = []
    body_a = SegmentBody.new("A", %w[A1 A2], observations, :fail_at => 1)
    body_b = SegmentBody.new("B", %w[B1 B2 B3], observations)

    middleware_a = RequestStore::Middleware.new(MarkerApp.new("A", body_a))
    middleware_b = RequestStore::Middleware.new(MarkerApp.new("B", body_b))

    _, _, response_a = middleware_a.call({})
    _, _, response_b = middleware_b.call({})

    enum_a = response_a.to_enum
    enum_b = response_b.to_enum
    stale_a = response_a.to_enum # kept in hand while A is still open

    outside = []

    # A 首段: A renders while B's request is the current one
    assert_equal "A1", enum_a.next
    outside << [:after_a1, RequestStore.store[:marker]]

    # B 首段
    assert_equal "B1", enum_b.next
    outside << [:after_b1, RequestStore.store[:marker]]

    # A 故障: the failing segment must not pollute B
    error = assert_raises(RuntimeError) { enum_a.next }
    assert_equal "boom-A", error.message
    outside << [:after_a_failure, RequestStore.store[:marker]]

    response_a.close
    assert body_a.closed?
    outside << [:after_a_close, RequestStore.store[:marker]]
    assert RequestStore.active?

    # B 继续: full output still sees B's own state
    assert_equal "B2", enum_b.next
    assert_equal "B3", enum_b.next
    assert_raises(StopIteration) { enum_b.next }
    response_b.close
    outside << [:after_b_close, RequestStore.store[:marker]]

    # Values read from inside each body segment
    assert_equal [
      ["A", "A1", "A"],
      ["B", "B1", "B"],
      ["A", "A2", "A"],
      ["B", "B2", "B"],
      ["B", "B3", "B"],
    ], observations

    # Values read by the outside caller at every step
    assert_equal [
      [:after_a1, "B"],
      [:after_b1, "B"],
      [:after_a_failure, "B"],
      [:after_a_close, "B"],
      [:after_b_close, nil],
    ], outside

    refute RequestStore.active?
    assert_equal({}, RequestStore.store)

    # 再从旧 A 枚举: the stale iterator can no longer read registered
    # values, it only sees the end boundary
    assert_equal "A1", stale_a.next
    assert_equal "A2", stale_a.next
    assert_raises(StopIteration) { stale_a.next }
    assert_equal [
      ["A", "A1", nil],
      ["A", "A2", nil],
    ], observations.last(2)
  end
end
