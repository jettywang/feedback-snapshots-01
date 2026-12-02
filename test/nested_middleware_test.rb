require 'minitest/autorun'

require 'request_store'

# A RequestStore::Middleware that snapshots the nesting state while its wrapped
# application runs. The "inside" snapshot observes this middleware's own active
# level; the level is only torn down later, when the response body proxy closes.
class ObservingMiddleware < RequestStore::Middleware
  attr_reader :inside

  def initialize(app, label, _observations)
    @label = label
    @inside = []
    wrapped = lambda do |env|
      @inside << {
        level: @label,
        active: RequestStore.active?,
        depth: RequestStore.depth,
        marker: RequestStore.read(:marker)
      }
      app.call(env)
    end
    super(wrapped)
  end
end

# Regression coverage for two Rack applications mounted in the same process,
# each wrapped by RequestStore::Middleware and invoked synchronously (the outer
# app calls the inner app). The inner app raises, the outer app renders an
# error page, and the same outer request then calls a healthy sub app.
#
# The contract under test:
#   * entering a level leaves the outer store untouched and gives the inner
#     level a fresh store, so same-named keys never leak across the boundary;
#   * exiting a level (success, raised error, or error converted to a normal
#     response) restores the outer store and the outer active state;
#   * after the outer level exits, the next independent request starts empty.
class NestedMiddlewareTest < Minitest::Test
  def setup
    RequestStore.clear!

    @outer_app = OuterRackApp.new
    @observations = RequestStoreObservations.new

    # Local middleware stack: an outer middleware wraps an inner middleware,
    # which dispatches to the erroring or healthy leaf sub application. The two
    # leaves share the inner middleware because they run one after another in
    # the single outer request.
    inner_app = lambda do |env|
      if env[:route] == :explode
        ErroringSubApp.new(@observations).call(env)
      else
        NormalSubApp.new(@observations).call(env)
      end
    end
    @inner = ObservingMiddleware.new(inner_app, :inner, @observations)

    outer_app = lambda do |env|
      env[:erroring_sub_app] = RoutePicker.new(@inner, :explode)
      env[:normal_sub_app] = RoutePicker.new(@inner, :healthy)
      @outer_app.call(env)
    end
    @outer = ObservingMiddleware.new(outer_app, :outer, @observations)
  end

  def teardown
    RequestStore.clear!
  end

  def call_stack
    status, headers, body = @outer.call({})
    body.close
    [status, headers, body]
  end

  def outer_event(stage)
    @outer_app.events.find { |event| event[:stage] == stage }
  end

  def inner_events(phase)
    @observations.entries.select do |entry|
      entry[:level] == :inner && entry[:phase] == phase
    end
  end

  def test_raised_error_then_normal_response_keep_outer_value_and_active
    status, _headers, body = call_stack

    # The raised inner error is converted by the outer app into a normal
    # response, so nothing propagates out of the stack.
    assert_equal 200, status
    assert_equal ["error-page:inner boom", "inner-ok"], body.to_a

    # At every outer observation point the outer level must still be active.
    # A single-flag implementation reports false here once the inner
    # middleware unwinds, so these are the observations that fail it.
    assert_equal true, outer_event(:outer_enter)[:active]
    assert_equal true, outer_event(:after_error)[:active]
    assert_equal true, outer_event(:after_normal)[:active]

    # The outer marker survives both inner invocations. The leaves use the same
    # :marker key in their own stores and must not overwrite the outer value.
    assert_nil outer_event(:outer_enter)[:marker]
    assert_equal "outer", outer_event(:after_error)[:marker]
    assert_equal "outer", outer_event(:after_normal)[:marker]

    # The outer level is always the outermost (depth 1) at its own points.
    assert_equal 1, outer_event(:outer_enter)[:depth]
    assert_equal 1, outer_event(:after_error)[:depth]
    assert_equal 1, outer_event(:after_normal)[:depth]
  end

  def test_each_inner_call_runs_in_its_own_deeper_active_level
    call_stack

    # Two inner invocations: the erroring one and the healthy one.
    assert_equal 2, @inner.inside.size
    @inner.inside.each do |snapshot|
      assert_equal :inner, snapshot[:level]
      assert_equal 2, snapshot[:depth]
      assert_equal true, snapshot[:active]
    end

    # Each inner level starts from a fresh store, so it cannot read the outer
    # marker before writing its own.
    assert_equal [nil, nil], inner_events(:before_write).map { |e| e[:marker] }
    inner_events(:before_write).each do |entry|
      assert_equal 2, entry[:depth]
      assert_equal true, entry[:active]
    end

    # After the leaves write the same key, each inner level sees only its own
    # value; the outer store is unaffected.
    after = inner_events(:after_write)
    assert_equal %w[inner-error inner-normal], after.map { |e| e[:marker] }
    assert_equal "outer", outer_event(:after_normal)[:marker]

    # After the body proxy closes, every middleware has unwound and the thread
    # is back to a single, inactive, empty level.
    assert_equal 0, RequestStore.depth
    assert_equal false, RequestStore.active?
    assert_equal({}, RequestStore.store)
  end

  def test_outer_exit_resets_to_empty_for_the_next_independent_request
    call_stack

    assert_equal false, RequestStore.active?
    assert_equal({}, RequestStore.store)
    assert_equal 0, RequestStore.depth

    # A brand new independent request starts from an empty store even though
    # the previous request populated the same keys.
    second_outer_app = OuterRackApp.new
    fresh_observations = RequestStoreObservations.new
    inner = ObservingMiddleware.new(
      lambda { |_env| [200, {}, ["fresh"]] }, :inner, fresh_observations
    )
    second_outer = ObservingMiddleware.new(
      lambda do |env|
        env[:erroring_sub_app] = NoopSubApp.new
        env[:normal_sub_app] = RoutePicker.new(inner, :healthy)
        second_outer_app.call(env)
      end,
      :outer, fresh_observations
    )

    _status, _headers, second_body = second_outer.call({})
    second_body.close

    assert_equal({}, RequestStore.store)
    assert_equal false, RequestStore.active?
    assert_equal 0, RequestStore.depth
    assert_equal ["fresh"], second_body.to_a
  end
end

# Picks a route for the shared inner middleware and forwards the env.
class RoutePicker
  def initialize(inner, route)
    @inner = inner
    @route = route
  end

  def call(env)
    env[:route] = @route
    @inner.call(env)
  end
end

# Stands in for the erroring sub application where no error path is exercised.
class NoopSubApp
  def call(_env)
    [200, {}, ["noop"]]
  end
end
