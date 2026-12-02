class RackApp
  attr_reader :last_value, :store_active

  def call(env)
    RequestStore.store[:foo] ||= 0
    RequestStore.store[:foo] += 1
    @last_value = RequestStore.store[:foo]
    @store_active = RequestStore.active?
    raise 'FAIL' if env[:error]

    [200, {}, ["response"]]
  end
end

class RackAppWithConstResponse
  RESPONSE = [200, {}, ["response"]]

  attr_reader :last_value, :store_active

  def call(env)
    RequestStore.store[:foo] ||= 0
    RequestStore.store[:foo] += 1
    @last_value = RequestStore.store[:foo]
    @store_active = RequestStore.active?
    raise 'FAIL' if env[:error]

    RESPONSE
  end
end

# Doubles for a two-level Rack stack that runs synchronously inside one
# process/request. Both levels rely on RequestStore for their short-lived
# data and may use the same keys.

# Shared recorder of what each level actually observes at run time. Each entry
# captures the read value, the active flag and the nesting depth at a point.
class RequestStoreObservations
  attr_reader :entries

  def initialize
    @entries = []
  end

  def record(level, phase)
    @entries << {
      level: level,
      phase: phase,
      active: RequestStore.active?,
      depth: RequestStore.depth,
      marker: RequestStore.read(:marker)
    }
  end
end

# A leaf sub-application that always raises, letting the outer app turn the
# failure into an ordinary error-page response.
class ErroringSubApp
  def initialize(observations)
    @observations = observations
  end

  def call(_env)
    @observations.record(:inner, :before_write)
    RequestStore.write(:marker, "inner-error")
    @observations.record(:inner, :after_write)
    raise "inner boom"
  end
end

# A healthy leaf sub-application. It writes the shared :marker key in its own
# (nested) store and records what it can actually observe.
class NormalSubApp
  def initialize(observations)
    @observations = observations
  end

  def call(_env)
    @observations.record(:inner, :before_write)
    RequestStore.write(:marker, "inner-normal")
    @observations.record(:inner, :after_write)
    [200, {}, ["inner-ok"]]
  end
end

# The outer application: it writes its own marker, invokes an erroring sub
# application, converts the raised exception into an error page, and then
# invokes a healthy sub application - all within the same outer request.
#
# Every lifecycle observation is snapshotted into `events` so the test can
# assert on the values that were actually read at each stage.
class OuterRackApp
  attr_reader :events, :response

  def initialize
    @events = []
  end

  def call(env)
    record(:outer_enter)
    RequestStore.write(:marker, "outer")

    begin
      env.fetch(:erroring_sub_app).call(env)
    rescue RuntimeError => error
      @error_message = error.message
      record(:after_error)
      error_page = ["error-page:#{error.message}"]
    end

    status, _headers, normal_body = env.fetch(:normal_sub_app).call(env)
    record(:after_normal)

    body = Array(error_page) + Array(normal_body)
    @response = [status, {}, body]
  end

  private

  def record(stage)
    @events << {
      stage: stage,
      active: RequestStore.active?,
      marker: RequestStore.read(:marker),
      depth: RequestStore.depth
    }
  end
end
