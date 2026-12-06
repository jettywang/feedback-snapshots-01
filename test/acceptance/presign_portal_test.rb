# frozen_string_literal: true

# Local acceptance tests for the role-based upload portal's presigning flow.
#
# The portal decides *where* an upload goes based on the caller's role:
#
#   * ordinary uploaders use the public entry point,
#   * reviewers route their uploads to a separate storage for manual review.
#
# Everything here runs against in-memory storages and a single signer double,
# so no network or real object store is required.

require "minitest/autorun"
require "json"

require "shrine"
require "shrine/storage/memory"
require "shrine/plugins/presign_endpoint"
require "rack/test"

class PresignPortalTest < Minitest::Test
  include Rack::Test::Methods

  DISPLAY_FILENAME = "quarterly-report.pdf"

  # Every presigned upload is valid for this long, unless the caller requests
  # a shorter lifetime within the approved maximum.
  SIGNING_TTL = 900

  # The signer double: a single stand-in that records exactly what enters the
  # signer (the storage, object key and merged options) and answers with a
  # serializable presign shape the endpoint understands.
  class SignerDouble
    attr_reader :calls

    def initialize
      @calls = []
    end

    def call(storage, object_key, options, request)
      @calls << {
        storage:    storage,
        object_key: object_key,
        options:    options,
        request:    request,
      }

      {
        method:  :put,
        url:     "memory://#{storage.object_id}/#{object_key}",
        fields:  { "key" => object_key },
        headers: { "content-type" => options[:content_type] },
      }
    end
  end

  # Minimal role-based portal built as a plain Rack app on top of Shrine's
  # presign endpoint. Each registered purpose maps to its own storage, while
  # the browser-facing filename stays the same.
  class Portal
    PURPOSES = {
      "public_upload" => {
        storage:  :public_cache,
        prefix:   "public",
        max_ttl:  900,
        options:  { content_type: "application/pdf" },
      },
      "manual_review" => {
        storage:  :review_cache,
        prefix:   "review",
        max_ttl:  900,
        options:  {
          content_type:        "application/pdf",
          x_amz_storage_class: "STANDARD",
        },
      },
    }.freeze

    ROLES = {
      "uploader" => { allowed_purposes: ["public_upload"] },
      "reviewer" => { allowed_purposes: ["manual_review"] },
    }.freeze

    class PortalError < StandardError
      attr_reader :status

      def initialize(status, message)
        super(message)
        @status = status
      end
    end

    def initialize(shrine_class, signer)
      @shrine_class = shrine_class
      @signer       = signer
    end

    def call(env)
      request = Rack::Request.new(env)

      return preflight_response if request.options?

      halt!(405, "Method Not Allowed") unless request.get?

      role    = request.env["HTTP_X_PORTAL_ROLE"].to_s
      purpose = request.params["purpose"]

      role_config = ROLES.fetch(role) { halt!(403, "Unknown Role") }
      halt!(403, "Purpose Not Permitted") unless role_config[:allowed_purposes].include?(purpose)

      purpose_config = PURPOSES.fetch(purpose) { halt!(403, "Unknown Purpose") }

      # Options the endpoint is configured with, merged with the options the
      # purpose contributes for this request.
      options = purpose_config[:options].merge(
        expires_in: requested_ttl(request),
        approved:   request.params["approved"] == "true",
      )

      verify_before_signing!(purpose_config, options)

      @shrine_class.presign_response(
        purpose_config[:storage],
        env,
        presign_location: -> (_req) { build_object_key(purpose_config, request) },
        presign_options:  options,
        presign:          -> (object_key, merged_options, req) {
          @signer.call(
            @shrine_class.find_storage(purpose_config[:storage]),
            object_key,
            merged_options,
            req,
          )
        },
      )
    rescue PortalError => error
      [error.status, { "content-type" => "text/plain" }, [error.message]]
    end

    private

    # A preflight only carries what the browser needs to negotiate the
    # cross-origin request; it never reveals a storage location or a presign.
    def preflight_response
      [
        204,
        {
          "access-control-allow-methods" => "GET, OPTIONS",
          "access-control-allow-headers" => "X-Portal-Role, Content-Type",
          "access-control-max-age"       => "600",
        },
        [],
      ]
    end

    def requested_ttl(request)
      value = request.params["ttl"]
      value.nil? || value.empty? ? SIGNING_TTL : Integer(value)
    rescue ArgumentError
      halt!(400, "Invalid TTL")
    end

    # Final check performed before anything is handed to the signer: the
    # resolved location must belong to the purpose's prefix, and the requested
    # validity must stay within the approved lifetime.
    def verify_before_signing!(purpose_config, options)
      halt!(403, "Approval Scope Mismatch") unless options[:approved]
      halt!(403, "Validity Exceeds Approval") unless options[:expires_in] <= purpose_config[:max_ttl]
    end

    def build_object_key(purpose_config, request)
      "#{purpose_config[:prefix]}/#{SecureRandom.hex}/#{File.basename(request.params['filename'].to_s)}"
    end

    def halt!(status, message)
      raise PortalError.new(status, message)
    end
  end

  attr_reader :signer

  def app
    Rack::Lint.new(Portal.new(@shrine, @signer))
  end

  def build_shrine
    shrine_class = Class.new(Shrine)
    shrine_class.plugin :presign_endpoint
    shrine_class.storages[:public_cache] = Shrine::Storage::Memory.new
    shrine_class.storages[:review_cache] = Shrine::Storage::Memory.new
    shrine_class
  end

  def setup
    @signer = SignerDouble.new
    @shrine = build_shrine
  end

  def presign(role:, purpose:, approved: true, **extra_params)
    params = { filename: DISPLAY_FILENAME, purpose: purpose, approved: approved }.merge(extra_params)
    header "X-Portal-Role", role
    get "/", params
  end

  def test_ordinary_upload_goes_to_the_public_storage
    response = presign(role: "uploader", purpose: "public_upload")

    assert_equal 200, response.status
    result = JSON.parse(response.body)

    assert_equal "put", result["method"]
    assert_match %r{\Apublic/[0-9a-f]+/#{Regexp.escape(DISPLAY_FILENAME)}\z},
      result["fields"]["key"]
    assert_equal 1, signer.calls.size

    recorded = signer.calls.first
    assert_same @shrine.find_storage(:public_cache), recorded[:storage]
    assert_equal result["fields"]["key"], recorded[:object_key]
    assert_equal "application/pdf", recorded[:options][:content_type]
    assert_equal SIGNING_TTL, recorded[:options][:expires_in]
  end

  def test_manual_review_goes_to_a_different_storage_but_keeps_the_filename
    public_response = presign(role: "uploader", purpose: "public_upload")
    review_response = presign(role: "reviewer", purpose: "manual_review")

    public_key = JSON.parse(public_response.body)["fields"]["key"]
    review_key = JSON.parse(review_response.body)["fields"]["key"]

    assert_match %r{\Apublic/}, public_key
    assert_match %r{\Areview/}, review_key
    refute_equal public_key, review_key

    # Same display filename, distinct in-memory storages.
    assert_equal DISPLAY_FILENAME, File.basename(public_key)
    assert_equal DISPLAY_FILENAME, File.basename(review_key)

    assert_same @shrine.find_storage(:public_cache), signer.calls[0][:storage]
    assert_same @shrine.find_storage(:review_cache), signer.calls[1][:storage]
  end

  def test_endpoint_merges_purpose_options_and_checks_location_and_validity
    response = presign(role: "reviewer", purpose: "manual_review", ttl: "600")

    assert_equal 200, response.status
    recorded = signer.calls.first

    # Purpose-supplied options are merged into the endpoint options.
    assert_equal "application/pdf", recorded[:options][:content_type]
    assert_equal "STANDARD", recorded[:options][:x_amz_storage_class]
    assert_equal 600, recorded[:options][:expires_in]

    # Final location is checked against the review prefix before signing.
    assert_match %r{\Areview/}, recorded[:object_key]
    assert_equal DISPLAY_FILENAME, File.basename(recorded[:object_key])

    # The response echoes the same final object key that was signed.
    assert_equal recorded[:object_key], JSON.parse(response.body)["fields"]["key"]
  end

  def test_rejects_a_request_whose_approval_scope_does_not_match_the_final_options
    response = presign(role: "reviewer", purpose: "manual_review", approved: false)

    assert_equal 403, response.status
    assert_equal "Approval Scope Mismatch", response.body
    assert_empty signer.calls
  end

  def test_rejects_validity_longer_than_the_approved_lifetime_before_signing
    response = presign(role: "uploader", purpose: "public_upload", ttl: (SIGNING_TTL + 1).to_s)

    assert_equal 403, response.status
    assert_equal "Validity Exceeds Approval", response.body
    assert_empty signer.calls
  end

  def test_a_role_cannot_reach_another_purpose_storage
    response = presign(role: "uploader", purpose: "manual_review")

    assert_equal 403, response.status
    assert_equal "Purpose Not Permitted", response.body
    assert_empty signer.calls
  end

  def test_preflight_only_returns_browser_negotiation_information
    header "X-Portal-Role", "reviewer"
    options "/"

    assert_equal 204, last_response.status
    assert_equal "GET, OPTIONS", last_response.headers["Access-Control-Allow-Methods"]
    assert_equal "X-Portal-Role, Content-Type", last_response.headers["Access-Control-Allow-Headers"]
    assert_equal "600", last_response.headers["Access-Control-Max-Age"]
    assert_equal "", last_response.body
    assert_empty signer.calls
  end
end
