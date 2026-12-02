require 'minitest/test'
require 'minitest/autorun'

require 'request_store'

# Request-level integration acceptance for a permission surrogate that
# reuses settled verdicts through RequestStore within a single Rack request.
#
# Reuse is decided by policy version, resource and purpose together:
# explicit denial (false) is a valid verdict and is reused, a transient
# failure (nil) is never cached and may be retried inside the same request,
# and a mid-request policy switch must never see a stale approval.

class RecordingPermissionService
  Call = Struct.new(:purpose, :resource, :version)

  attr_reader :calls

  def initialize(verdicts, transient_failures: {})
    @verdicts = verdicts
    @transient_failures = transient_failures
    @calls = []
  end

  def allowed?(purpose:, resource:, version:)
    @calls << Call.new(purpose, resource, version)

    key = [version, purpose, resource]
    if @transient_failures[key].to_i > 0
      @transient_failures[key] -= 1
      return nil
    end

    @verdicts[key]
  end
end

class RequestPermissionSurrogate
  def initialize(service, resource)
    @service = service
    @resource = resource
  end

  def allowed?(purpose, version)
    key = cache_key(purpose, version)
    return RequestStore.read(key) if RequestStore.exist?(key)

    verdict = @service.allowed?(purpose: purpose, resource: @resource, version: version)
    RequestStore.write(key, verdict) unless verdict.nil?
    verdict
  end

  private

  def cache_key(purpose, version)
    [:permission_surrogate, @resource, purpose, version]
  end
end

# Anti-pattern kept here to prove the acceptance scenario rejects it:
# caches by resource name only, even though it keeps nil and false apart.
class ResourceOnlyPermissionSurrogate
  def initialize(service, resource)
    @service = service
    @resource = resource
  end

  def allowed?(purpose, version)
    key = [:permission_surrogate, @resource]
    return RequestStore.read(key) if RequestStore.exist?(key)

    verdict = @service.allowed?(purpose: purpose, resource: @resource, version: version)
    RequestStore.write(key, verdict) unless verdict.nil?
    verdict
  end
end

class PermissionBusinessApp
  attr_reader :operations

  def initialize(service, surrogate_class: RequestPermissionSurrogate)
    @service = service
    @surrogate_class = surrogate_class
    @operations = []
  end

  def call(env)
    surrogates = Hash.new do |hash, resource|
      hash[resource] = @surrogate_class.new(@service, resource)
    end

    env.fetch(:script).each do |version, purpose, resource|
      if surrogates[resource].allowed?(purpose, version)
        @operations << [env[:request_id], purpose, resource, version]
      end
    end

    [200, {}, ["ok"]]
  end
end

class PermissionSurrogateIntegrationTest < Minitest::Test
  def build_middleware(verdicts, transient_failures: {}, surrogate_class: RequestPermissionSurrogate)
    service = RecordingPermissionService.new(verdicts, transient_failures: transient_failures)
    app = PermissionBusinessApp.new(service, surrogate_class: surrogate_class)
    [service, app, RequestStore::Middleware.new(app)]
  end

  def perform_request(middleware, request_id, script)
    _, _, proxy = middleware.call(:request_id => request_id, :script => script)
    proxy.close
  end

  def service_log(service)
    service.calls.map { |call| [call.purpose, call.resource, call.version] }
  end

  def test_reuse_is_decided_by_version_resource_and_purpose_together
    service, app, middleware = build_middleware(
      {
        ["v1", :export, "report"] => false,
        ["v1", :export, "invoice"] => true,
        ["v1", :preview, "report"] => true,
        ["v2", :preview, "report"] => false,
        ["v2", :export, "report"] => true,
      },
      :transient_failures => { ["v1", :preview, "report"] => 1 }
    )

    perform_request(middleware, 1, [
      ["v1", :export, "report"],   # explicit denial, settles into the store
      ["v1", :export, "report"],   # same version+resource+purpose: reused, no call
      ["v1", :export, "invoice"],  # different resource: must query
      ["v1", :preview, "report"],  # transient failure (nil): not cached
      ["v1", :preview, "report"],  # retried inside the request: allowed
      ["v2", :preview, "report"],  # policy switched mid-request: must requery
    ])

    perform_request(middleware, 2, [
      ["v2", :preview, "report"],  # independent request: store was cleared
      ["v2", :export, "report"],   # v2 flips the v1 denial on this item
    ])

    assert_equal [
      [:export, "report", "v1"],
      [:export, "invoice", "v1"],
      [:preview, "report", "v1"],
      [:preview, "report", "v1"],
      [:preview, "report", "v2"],
      [:preview, "report", "v2"],
      [:export, "report", "v2"],
    ], service_log(service)

    assert_equal [
      [1, :export, "invoice", "v1"],
      [1, :preview, "report", "v1"],
      [2, :export, "report", "v2"],
    ], app.operations
  end

  def test_explicit_denial_is_a_valid_verdict_and_is_reused
    service, app, middleware = build_middleware(
      { ["v1", :export, "report"] => false }
    )

    perform_request(middleware, 1, [
      ["v1", :export, "report"],
      ["v1", :export, "report"],
      ["v1", :export, "report"],
    ])

    assert_equal [[:export, "report", "v1"]], service_log(service)
    assert_equal [], app.operations
  end

  def test_transient_failure_is_not_cached_and_may_be_retried_within_request
    service, app, middleware = build_middleware(
      { ["v1", :preview, "report"] => true },
      :transient_failures => { ["v1", :preview, "report"] => 1 }
    )

    perform_request(middleware, 1, [
      ["v1", :preview, "report"],
      ["v1", :preview, "report"],
      ["v1", :preview, "report"],
    ])

    assert_equal [
      [:preview, "report", "v1"],
      [:preview, "report", "v1"],
    ], service_log(service)
    assert_equal [
      [1, :preview, "report", "v1"],
      [1, :preview, "report", "v1"],
    ], app.operations
  end

  def test_policy_switch_mid_request_cannot_reuse_prior_approval
    service, app, middleware = build_middleware(
      {
        ["v1", :preview, "report"] => true,
        ["v2", :preview, "report"] => false,
      }
    )

    perform_request(middleware, 1, [
      ["v1", :preview, "report"],
      ["v2", :preview, "report"],
      ["v2", :preview, "report"],
    ])

    assert_equal [
      [:preview, "report", "v1"],
      [:preview, "report", "v2"],
    ], service_log(service)
    assert_equal [[1, :preview, "report", "v1"]], app.operations
  end

  def test_verdicts_never_leak_into_an_independent_request
    service, app, middleware = build_middleware(
      { ["v1", :preview, "report"] => true }
    )

    script = [["v1", :preview, "report"]]
    perform_request(middleware, 1, script)
    perform_request(middleware, 2, script)

    assert_equal [
      [:preview, "report", "v1"],
      [:preview, "report", "v1"],
    ], service_log(service)
    assert_equal [
      [1, :preview, "report", "v1"],
      [2, :preview, "report", "v1"],
    ], app.operations
  end

  def test_resource_only_cache_key_would_serve_stale_verdicts
    service, app, middleware = build_middleware(
      {
        ["v1", :preview, "report"] => true,
        ["v1", :export, "report"] => false,
        ["v2", :preview, "report"] => false,
      },
      :surrogate_class => ResourceOnlyPermissionSurrogate
    )

    perform_request(middleware, 1, [
      ["v1", :preview, "report"],
      ["v1", :export, "report"],
      ["v2", :preview, "report"],
    ])

    # The resource-only key cannot tell purposes or versions apart, so the
    # settled preview approval is replayed for both the denied export and
    # the next policy generation. The acceptance scenario above rejects
    # any surrogate keyed this way.
    assert_equal [[:preview, "report", "v1"]], service_log(service)
    assert_equal [
      [1, :preview, "report", "v1"],
      [1, :export, "report", "v1"],
      [1, :preview, "report", "v2"],
    ], app.operations
  end
end
