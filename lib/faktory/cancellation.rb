require "cgi"
require "json"
require "net/http"
require "time"
require "uri"

require "faktory/client"

module Faktory
  # Structured result of cancelling one exact job on one specific Faktory broker.
  #
  # A cancellation is only safe when it is bound to (a) the exact broker that
  # owns the operation and (b) the exact JID of that job.  A business number such
  # as a summary id is not unique across a migration's old/new brokers: dual
  # writing creates two independent jobs which share that number but have
  # different JIDs and live on different servers.  Every result therefore carries
  # the broker endpoint and the resolved locations before/after the action so
  # the caller can audit which real operation changed.
  class CancellationResult
    # :canceled          the pending entry was removed from retries/scheduled
    # :killed            the entry was moved to the Dead set
    # :running           the job had already been fetched and is executing (Busy)
    # :queued            the retry/scheduled entry had just been released to a queue
    # :dead              the job is already terminal in the Dead set
    # :not_found         no job with this JID exists on this broker
    # :identity_mismatch the payload's business identity did not match the expected one
    # :uncertain         the mutation was sent but the post-state could not be read
    # :failed            the protocol interaction failed
    STATUSES = %i[
      canceled killed running queued dead not_found identity_mismatch
      uncertain failed
    ].freeze

    attr_reader :status, :jid, :broker, :action,
                :location_before, :location_after,
                :jobtype, :queue, :business_key, :message,
                :elapsed_ms, :checked_at

    def initialize(status:, jid:, broker:, action: :discard,
                   location_before: nil, location_after: nil,
                   jobtype: nil, queue: nil, business_key: nil,
                   message: nil, elapsed_ms: nil, checked_at: nil)
      @status = status.to_sym
      unless STATUSES.include?(@status)
        raise ArgumentError, "unknown cancellation status: #{status.inspect}"
      end
      @jid = jid.to_s
      @broker = broker
      @action = action.to_sym
      @location_before = location_before.nil? ? nil : location_before.to_sym
      @location_after = location_after.nil? ? nil : location_after.to_sym
      @jobtype = jobtype
      @queue = queue
      @business_key = business_key
      @message = message
      @elapsed_ms = elapsed_ms
      @checked_at = checked_at || Time.now.utc
    end

    def success?
      %i[canceled killed].include?(@status)
    end

    def canceled?
      @status == :canceled
    end

    def killed?
      @status == :killed
    end

    # True when the target had already started and therefore could not be
    # cancelled through a state-set mutation.
    def already_started?
      @status == :running
    end

    def not_found?
      @status == :not_found
    end

    def identity_mismatch?
      @status == :identity_mismatch
    end

    def uncertain?
      @status == :uncertain
    end

    def found?
      !%i[not_found identity_mismatch failed].include?(@status)
    end

    def to_h
      {
        status: @status,
        jid: @jid,
        broker: @broker,
        action: @action,
        location_before: @location_before,
        location_after: @location_after,
        jobtype: @jobtype,
        queue: @queue,
        business_key: @business_key,
        message: @message,
        elapsed_ms: @elapsed_ms,
        checked_at: iso_timestamp(@checked_at)
      }
    end

    def to_json(*args)
      JSON.generate(to_h)
    end

    def inspect
      "#<Faktory::CancellationResult status=#{@status} jid=#{@jid} broker=#{@broker}>"
    end

    private

    def iso_timestamp(time)
      time = time.utc
      time.strftime("%Y-%m-%dT%H:%M:%S.") + format("%03dZ", time.usec / 1000)
    end
  end

  # The actual location of one JID on a broker at one instant.  Locations are
  # :retries, :scheduled, :dead, :busy, :queue, :none or :unknown.
  class JobState
    attr_reader :location, :jid, :queue, :jobtype, :score, :retry_count,
                :args, :custom, :business_key, :detail_path, :message, :checked_at

    def initialize(location:, jid:, queue: nil, jobtype: nil, score: nil,
                   retry_count: nil, args: nil, custom: nil, business_key: nil,
                   detail_path: nil, message: nil, checked_at: nil)
      @location = location.to_sym
      @jid = jid.to_s
      @queue = queue
      @jobtype = jobtype
      @score = score
      @retry_count = retry_count
      @args = args
      @custom = custom || {}
      @business_key = business_key
      @detail_path = detail_path
      @message = message
      @checked_at = checked_at || Time.now.utc
    end

    def exists?
      !%i[none unknown].include?(@location)
    end

    def cancellable?
      %i[retries scheduled].include?(@location)
    end

    def to_h
      {
        location: @location,
        jid: @jid,
        queue: @queue,
        jobtype: @jobtype,
        score: @score,
        retry_count: @retry_count,
        args: @args,
        custom: @custom,
        business_key: @business_key,
        detail_path: @detail_path,
        message: @message,
        checked_at: iso_timestamp(@checked_at)
      }
    end

    def to_json(*args)
      JSON.generate(to_h)
    end

    private

    def iso_timestamp(time)
      time = time.utc
      time.strftime("%Y-%m-%dT%H:%M:%S.") + format("%03dZ", time.usec / 1000)
    end
  end

  # Reads a JID's real state from the Faktory Web UI.  The worker protocol on
  # port 7419 exposes MUTATE for the retries/scheduled/dead sets but no
  # per-JID lookup; the server's own dashboard pages are the supported
  # inspection surface and render every state the cancellation can race with
  # (retry timer release, fetch into Busy, queue placement, Dead).
  class JobInspector
    DEFAULT_WEB_PORT = 7420
    SET_PAGES = {
      retries: "/retries",
      scheduled: "/scheduled",
      dead: "/morgue"
    }.freeze

    KEY_ATTRIBUTE = /name=["']key["']\s+value=["']([^"']+)["']/

    def initialize(client, web_url: nil, http_timeout: 3)
      @client = client
      @http_timeout = http_timeout
      @web_uri = build_web_uri(web_url)
    end

    attr_reader :web_uri

    def web_base
      @web_uri.to_s.sub(%r{/+\z}, "")
    end

    # Return the current JobState for +jid+.  Never raises: transport or parse
    # problems surface as location :unknown so callers can decide how to proceed.
    def state_for(jid)
      jid = jid.to_s
      SET_PAGES.each do |location, path|
        html = get(path)
        entry = self.class.parse_set_entry(html, jid)
        next unless entry

        custom = {}
        detail_path = nil
        if entry[:key]
          detail_path = "#{path}/#{CGI.escape(entry[:key])}"
          begin
            detail = get(detail_path)
            custom = self.class.parse_custom(detail)
          rescue StandardError
            detail_path = nil
          end
        end
        business_key = custom["business_key"] || custom["biz"]
        return JobState.new(
          location: location,
          jid: jid,
          queue: entry[:queue],
          jobtype: entry[:jobtype],
          score: entry[:score],
          retry_count: entry[:retry_count],
          args: entry[:args],
          custom: custom,
          business_key: business_key,
          detail_path: detail_path
        )
      end

      busy_html = get("/busy")
      if self.class.busy_contains?(busy_html, jid)
        return JobState.new(location: :busy, jid: jid)
      end

      queue_name = self.class.queue_pages(get("/queues")).find do |name|
        self.class.queue_contains?(get("/queues/#{CGI.escape(name)}"), jid)
      end
      if queue_name
        return JobState.new(location: :queue, jid: jid, queue: queue_name)
      end

      JobState.new(location: :none, jid: jid)
    rescue StandardError => error
      JobState.new(location: :unknown, jid: jid, message: "#{error.class}: #{error.message}")
    end

    private

    def build_web_uri(web_url)
      if web_url && !web_url.to_s.empty?
        URI.parse(web_url.to_s)
      elsif (env_url = ENV["FAKTORY_WEB_URL"]) && !env_url.empty?
        URI.parse(env_url)
      else
        location = @client.respond_to?(:location) ? @client.location : nil
        scheme = location && location.scheme.to_s.include?("tls") ? "https" : "http"
        host = location ? location.hostname : "localhost"
        user = location&.user
        password = location&.password
        port = ENV["FAKTORY_WEB_PORT"] ? ENV["FAKTORY_WEB_PORT"].to_i : DEFAULT_WEB_PORT
        uri = URI::Generic.build(scheme: scheme, host: host, port: port)
        uri.user = user if user
        uri.password = password if password
        uri
      end
    rescue URI::InvalidURIError
      URI.parse("http://localhost:#{DEFAULT_WEB_PORT}")
    end

    def get(path)
      uri = URI.parse(web_base + path)
      Net::HTTP.start(uri.host, uri.port,
                      use_ssl: uri.scheme == "https",
                      open_timeout: @http_timeout,
                      read_timeout: @http_timeout) do |http|
        if uri.user
          http.basic_auth(CGI.unescape(uri.user), CGI.unescape(uri.password || ""))
        end
        response = http.get(uri.request_uri)
        unless response.is_a?(Net::HTTPSuccess)
          raise "Web UI #{path} returned #{response.code}"
        end
        response.body.to_s
      end
    end

    class << self
      ROW_PATTERN = /<tr[^>]*>(.*?)<\/tr>/m

      # Extract the row for +jid+ from a retries/scheduled/morgue page.
      def parse_set_entry(html, jid)
        jid = jid.to_s
        html.scan(ROW_PATTERN) do |(row)|
          key = row[KEY_ATTRIBUTE, 1]
          next unless key
          score, key_jid = key.split("|", 2)
          next unless key_jid == jid
          return {
            key: key,
            score: score,
            queue: row[%r{href="/queues/([^"#?]+)"}, 1],
            jobtype: row[/<td>\s*<code>([^<]+)<\/code>/, 1]&.strip,
            retry_count: row[/<td>\s*(\d+)\s*<\/td>/, 1]&.to_i,
            args: parse_args(row[/<div class="args">(.*?)<\/div>/m, 1])
          }
        end
        nil
      end

      def parse_custom(detail_html)
        section = detail_html[/<th>\s*Custom\s*<\/th>.*?<\/tr>/m] || ""
        custom = {}
        section.scan(/<code>([A-Za-z0-9_]+)\s*:\s*(?:&#34;(.*?)&#34;|([^<]*))<\/code>/m) do |name, quoted, bare|
          value = quoted ? CGI.unescapeHTML(quoted) : CGI.unescapeHTML(bare.to_s).strip
          custom[name] = value
        end
        custom
      end

      def busy_contains?(html, jid)
        jid = Regexp.escape(jid.to_s)
        html.scan(ROW_PATTERN) do |(row)|
          return true if row =~ /<code>\s*#{jid}\s*<\/code>/
        end
        html.include?(jid.to_s)
      end

      def queue_pages(queues_html)
        queues_html.scan(%r{href="/queues/([^"#?]+)"}).flatten.uniq.reject { |name| name.empty? }
      end

      def queue_contains?(queue_html, jid)
        escaped = Regexp.escape(jid.to_s)
        queue_html.scan(ROW_PATTERN) do |(row)|
          return true if row =~ /<td>\s*#{escaped}\s*<\/td>/
          bkey = row[/name="bkey"\s+value="([^"]+)"/, 1]
          if bkey
            begin
              payload = JSON.parse(Base64.decode64(bkey))
              return true if payload["jid"] == jid.to_s
            rescue StandardError
              nil
            end
          end
        end
        false
      end

      def parse_args(fragment)
        return nil if fragment.nil?
        decoded = CGI.unescapeHTML(fragment).strip
        JSON.parse(decoded)
      rescue JSON::ParserError
        decoded
      end
    end
  end

  # Migration-safe exact-JID cancellation.  Included into Faktory::Client so
  # every client is bound to one broker endpoint: the connection itself is the
  # broker scoping, and the JID is the only job identity used in the mutation.
  module Cancellation
    # Cancel the exact job identified by +jid+ on THIS client's broker.
    #
    # Options:
    #   action:         :discard (default, delete the pending entry) or
    #                   :kill (move it to the Dead set for audit)
    #   target:         override the state set (:retries/:scheduled); defaults
    #                   to the location resolved from the broker
    #   business_key:   optional business number that must identify the job
    #                   (checked against custom.business_key/custom.biz and the
    #                   arguments); a mismatch aborts without mutating
    #   business_match: optional callable receiving the Faktory::JobState and
    #                   returning true when the payload is the intended operation
    #   inspector:      inject a Faktory::JobInspector-compatible reader (tests)
    #   settle_timeout: seconds to wait for post-mutation state visibility
    #
    # Returns a Faktory::CancellationResult with an explicit status.  It never
    # raises for a job-level miss; transport errors are reported as :failed.
    def cancel_job(jid, action: :discard, target: nil, business_key: nil,
                   business_match: nil, inspector: nil, settle_timeout: 2.0)
      raise ArgumentError, "jid is required" if jid.nil? || jid.to_s.empty?
      jid = jid.to_s
      action = action.to_sym
      unless %i[discard kill].include?(action)
        raise ArgumentError, "action must be :discard or :kill, got #{action.inspect}"
      end
      if target && !%i[retries scheduled].include?(target.to_sym)
        raise ArgumentError, "target must be :retries or :scheduled, got #{target.inspect}"
      end

      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      broker = broker_identity
      inspector ||= Faktory::JobInspector.new(self)

      begin
        before = inspector.state_for(jid)
      rescue StandardError => error
        before = Faktory::JobState.new(location: :unknown, jid: jid,
                                      message: "#{error.class}: #{error.message}")
      end

      elapsed = -> { ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - started) * 1000).round(2) }

      # Non-cancellable locations get an explicit outcome before any identity
      # check or mutation; an already-started job must always report :running.
      case before.location
      when :busy
        return build_result(status: :running, jid: jid, broker: broker, action: action,
                      before: before,
                      message: "job is already executing on this broker (Busy); MUTATE cannot cancel a started job",
                      elapsed_ms: elapsed.call)
      when :queue
        return build_result(status: :queued, jid: jid, broker: broker, action: action,
                      before: before,
                      message: "job has been released to a ready queue; it is no longer in a cancellable retry/scheduled set",
                      elapsed_ms: elapsed.call)
      when :dead
        return build_result(status: :dead, jid: jid, broker: broker, action: action,
                      before: before,
                      message: "job is already in the Dead set; nothing to cancel",
                      elapsed_ms: elapsed.call)
      when :none
        return build_result(status: :not_found, jid: jid, broker: broker, action: action,
                      before: before,
                      message: "no job with this JID exists on #{broker}",
                      elapsed_ms: elapsed.call)
      end

      # Only retries/scheduled (or an unreadable state) reach the mutation.
      # Verify the business identity so a same-number job on the wrong broker or
      # wrong JID can never be acted on.
      unless business_identity_matches?(before, business_key, business_match)
        return build_result(
          status: :identity_mismatch, jid: jid, broker: broker, action: action,
          before: before, message: business_mismatch_message(business_key, before),
          elapsed_ms: elapsed.call
        )
      end

      mutation_target = if target
        target.to_sym
      elsif before.location == :unknown
        :retries
      else
        before.location.to_sym
      end
      filter = Faktory::Mutator::Filter.new
      filter.jids = [jid]
      filter.with_type(before.jobtype) if before.jobtype

      begin
        mutate(action.to_s, mutation_target.to_s, filter)
      rescue StandardError => error
        return build_result(status: :failed, jid: jid, broker: broker, action: action,
                      before: before, message: "#{error.class}: #{error.message}",
                      elapsed_ms: elapsed.call)
      end

      after = wait_for_state(inspector, jid, settle_timeout)
      status = classify_after(action, before, after, mutation_target)
      build_result(status: status, jid: jid, broker: broker, action: action,
                   before: before, after: after, elapsed_ms: elapsed.call)
    end

    # Current actual location of +jid+ on this broker.  The returned
    # Faktory::JobState is the queryable disposition used by operations tooling.
    def job_state(jid, inspector: nil)
      (inspector || Faktory::JobInspector.new(self)).state_for(jid)
    end

    # Poll the broker until +jid+ reaches a state other than +initial_location+
    # or the timeout elapses.  Returns the latest Faktory::JobState.
    def wait_for_job_state(jid, within: 2.0, interval: 0.05, inspector: nil,
                            initial_location: nil)
      reader = inspector || Faktory::JobInspector.new(self)
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + within
      state = reader.state_for(jid)
      while Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline
        return state if initial_location.nil? || state.location != initial_location.to_sym
        sleep(interval)
        state = reader.state_for(jid)
      end
      state
    end

    # Backwards-friendly operational alias: the disposition snapshot for a JID.
    def cancel_status(jid, inspector: nil)
      job_state(jid, inspector: inspector)
    end

    private

    def broker_identity
      endpoint = respond_to?(:location) ? self.location : @location
      return "unknown" unless endpoint
      port = endpoint.port || 7419
      "#{endpoint.hostname}:#{port}"
    end

    def business_identity_matches?(state, expected_key, matcher)
      return true if matcher.nil? && expected_key.nil?
      return false if state.location == :unknown
      return matcher.call(state) if matcher
      expected = expected_key.to_s
      return true if state.business_key.to_s == expected
      return true if state.custom.is_a?(Hash) && state.custom.value?(expected)
      return true if deep_contains?(state.args, expected)
      false
    end

    def business_mismatch_message(expected_key, state)
      if state.location == :unknown
        "could not read the job state to verify business_key=#{expected_key.inspect} (#{state.message})"
      else
        "resolved job on #{broker_identity} carries business identity #{state.business_key.inspect}, " \
          "expected #{expected_key.inspect}; cancellation refused"
      end
    end

    def deep_contains?(value, needle)
      case value
      when String then value.include?(needle)
      when Hash then value.values.any? { |item| deep_contains?(item, needle) }
      when Array then value.any? { |item| deep_contains?(item, needle) }
      else false
      end
    end

    def wait_for_state(inspector, jid, timeout)
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
      state = inspector.state_for(jid)
      while state.location == :unknown && Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline
        sleep(0.05)
        state = inspector.state_for(jid)
      end
      state
    end

    def classify_after(action, before, after, target)
      case after.location
      when :none
        action == :kill ? :uncertain : :canceled
      when :dead
        action == :kill ? :killed : :dead
      when :busy
        :running
      when :queue
        :queued
      when :retries, :scheduled
        if after.jid == before.jid && after.location == target
          :failed
        else
          after.location.to_sym
        end
      when :unknown
        :uncertain
      else
        after.location.to_sym
      end
    end

    def build_result(status:, jid:, broker:, action:, before:, elapsed_ms:, after: nil, message: nil)
      Faktory::CancellationResult.new(
        status: status,
        jid: jid,
        broker: broker,
        action: action,
        location_before: before&.location,
        location_after: after&.location,
        jobtype: before&.jobtype,
        queue: before&.queue,
        business_key: before&.business_key,
        message: message || after&.message,
        elapsed_ms: elapsed_ms
      )
    end
  end
end

Faktory::Client.include(Faktory::Cancellation)
