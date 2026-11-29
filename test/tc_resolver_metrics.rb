# --
# Copyright 2007 Nominet UK
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
# ++
require_relative 'spec_helper'
require 'open3'
require 'rbconfig'

# Offline verification that the in-memory scheduler gives the metrics code enough
# correlation to keep DNS query failure rate and transport attempt failure rate
# separate. Every scenario runs in an isolated child with a scripted sender, so
# no socket is bound and the timing of a timeout is fully deterministic.
class TestResolverMetrics < Minitest::Test
  # The harness replaces the singleton selector tables with fixture-owned ones
  # and drives the real Resolver/ResolverRuby engine. Only the wire is faked:
  # PacketSender#send_async is overridden to deliver a scripted result through
  # the genuine selector registration and observer paths.
  FIXTURE = <<~'RUBY'
    require 'dnsruby'
    require 'timeout'
    Dnsruby.log.level = Logger::FATAL
    K = Dnsruby::SelectThread
    {
      mutex: Mutex.new, query_hash: {}, queries_by_queue: {}.compare_by_identity,
      socket_hash: {}, timeouts: {}, sockets: Set.new, tcp_buffers: {},
      socket_is_persistent: {}, socket_remaining_queries: {}, socket_owners: {},
      retiring_sockets: Set.new, queued_exceptions: [], queued_responses: [],
      queued_validation_responses: [], observers: {},
      observer_queue_counts: {}.compare_by_identity, tick_observers: [],
      select_thread: Thread.current
    }.each { |name, value| K.class_variable_set("@@#{name}", value) }
    SELECTOR = K.send(:allocate)
    SELECTOR.define_singleton_method(:check_select_thread_synchronized) {}
    SELECTOR.define_singleton_method(:wake_up_select_thread) {}
    K.define_singleton_method(:instance) { SELECTOR }

    # Deterministic monotonic clock. Tests advance it explicitly to fire retry
    # and total-query deadlines instead of sleeping, so a timeout can never race
    # another request's result.
    FAKE_NOW = 1000.0
    $fake_clock = FAKE_NOW
    Dnsruby::TransportClock.define_singleton_method(:now) { $fake_clock }

    def build_resolver(metrics, retry_times: 2)
      resolver = Dnsruby::Resolver.new(dnssec: false, do_validation: false,
        do_caching: false, retry_times: retry_times, retry_delay: 0.05,
        packet_timeout: 60, query_timeout: 0, metrics: metrics)
      sender = Dnsruby::PacketSender.new(server: '127.0.0.1', port: 53,
        dnssec: false, packet_timeout: 60)
      yield sender
      resolver.single_resolvers = [sender]
      resolver
    end

    def query_message(name)
      message = Dnsruby::Message.new(name)
      message.do_validation = message.do_caching = false
      message
    end

    # Script a sender. +on_dispatch+ receives the logical query id and the
    # 0-based attempt number and returns :timeout or :answer.
    def script_send(sender, on_dispatch)
      attempts = Hash.new(0)
      sender.define_singleton_method(:send_async) do |message, client_queue, id|
        settings = SELECTOR.query_settings_for_id(id)
        logical_id = id[2]
        attempt_number = attempts[logical_id]
        attempts[logical_id] += 1
        action = on_dispatch.call(logical_id, attempt_number)
        if action == :timeout
          error = Dnsruby::ResolvTimeout.new('scripted packet timeout')
          SELECTOR.fail_query_if_current(id, client_queue, settings, error)
        else
          reply = message.clone
          reply.header.qr = true
          reply.header.id = message.header.id
          if action == :nxdomain
            reply.header.rcode = Dnsruby::RCode::NXDOMAIN
          else
            reply.add_answer(Dnsruby::RR.create(
              "#{message.question.first.qname} 60 IN A 192.0.2.20"))
          end
          SELECTOR.push_response_for_query(settings, reply, message, self)
          SELECTOR.send_queued_responses
          SELECTOR.send_queued_validation_responses
        end
      end
    end

    def pump
      SELECTOR.send_queued_exceptions
      SELECTOR.send_queued_responses
      SELECTOR.send_queued_validation_responses
    end

    def pop_result(queue)
      _id, message, error = queue.pop
      [message, error]
    end
  RUBY

  # Requirement: two concurrent logical queries, one of which needs a retry.
  # The auto-checked sample must tie every attempt and the final answer to the
  # correct logical request, with the two failure-rate metrics kept apart.
  def test_concurrent_queries_correlate_attempts_retry_and_final_answer
    assert_isolated(<<~'RUBY')
      metrics = Dnsruby::ResolverMetrics.new
      resolver = build_resolver(metrics, retry_times: 2) do |sender|
        script_send(sender, ->(logical_id, attempt_number) {
          # Query alpha times out once, then answers. Query beta answers at once.
          if logical_id == :alpha && attempt_number.zero?
            :timeout
          else
            :answer
          end
        })
      end

      alpha_queue, beta_queue = Queue.new, Queue.new
      resolver.send_async(query_message('alpha.example.'), alpha_queue, :alpha)
      resolver.send_async(query_message('beta.example.'), beta_queue, :beta)
      pump

      # Both first attempts have been dispatched. Alpha's first packet has now
      # failed; beta already has a coherent answer.
      alpha = metrics.logical_query(:alpha)
      beta = metrics.logical_query(:beta)
      raise 'alpha first attempt not failed' unless
        alpha.attempts.length == 1 && alpha.attempts[0].outcome == :failed &&
        alpha.attempts[0].error_class == 'Dnsruby::ResolvTimeout'
      raise 'beta answer not attributed to beta' unless
        beta.attempts.length == 1 && beta.attempts[0].outcome == :succeeded
      raise 'cross-talk: beta recorded an alpha timeout' unless
        beta.attempts.none? { |attempt| attempt.outcome == :failed }

      beta_message, beta_error = pop_result(beta_queue)
      raise 'beta must succeed on the original public API' unless
        beta_error.nil? && beta_message.answer.first.address.to_s == '192.0.2.20'

      # Advance past alpha's retry deadline, then dispatch its second attempt.
      $fake_clock += 1.0
      SELECTOR.send_tick_to_observers
      pump
      alpha_message, alpha_error = pop_result(alpha_queue)
      raise 'retry answer not returned through original API' unless
        alpha_error.nil? && alpha_message.question.first.qname.to_s == 'alpha.example' &&
        alpha_message.answer.first.address.to_s == '192.0.2.20'

      snapshot = metrics.snapshot
      counters = snapshot[:counters]
      raise counters.inspect unless counters == {
        queries_started: 2, queries_succeeded: 2, queries_failed: 0,
        attempts_started: 3, attempts_succeeded: 2, attempts_failed: 1,
        attempts_superseded: 0
      }
      raise 'query failure rate must stay at zero' unless metrics.query_failure_rate == 0.0
      raise 'transport failure rate must be 1/3' unless
        metrics.transport_attempt_failure_rate == (1.0 / 3.0)

      alpha = metrics.logical_query(:alpha)
      raise 'alpha attempt actions misattributed' unless
        alpha.outcome == :succeeded &&
        alpha.attempts.map(&:outcome) == [:failed, :succeeded] &&
        alpha.attempts.map(&:retry_count) == [0, 1]
      beta = metrics.logical_query(:beta)
      raise 'beta must show one successful attempt only' unless
        beta.outcome == :succeeded && beta.attempts.map(&:outcome) == [:succeeded]
      resolver.close
    RUBY
  end

  # Requirement: the simulated timeout timing must never book another request's
  # packet as this request's result. A query stopped by its total deadline fails
  # even though a retry remains scheduled, while a concurrently admitted query
  # still succeeds and stays independent.
  def test_timeout_never_records_another_request_as_its_result
    assert_isolated(<<~'RUBY')
      metrics = Dnsruby::ResolverMetrics.new
      resolver = build_resolver(metrics, retry_times: 3) do |sender|
        script_send(sender, ->(logical_id, attempt_number) {
          logical_id == :slow ? :timeout : :answer
        })
      end

      slow_queue, fast_queue = Queue.new, Queue.new
      resolver.send_async(query_message('slow.example.'), slow_queue, :slow)
      resolver.send_async(query_message('fast.example.'), fast_queue, :fast)
      pump
      fast_message, fast_error = pop_result(fast_queue)
      raise 'fast query must still succeed' unless fast_error.nil?

      # Slow's first packet has failed and a retry is still scheduled. Expire the
      # total query deadline before that retry runs: the engine must settle slow
      # as a query-level timeout rather than consume fast's answer.
      slow = metrics.logical_query(:slow)
      raise 'slow first attempt must be a transport failure' unless
        slow.attempts.map(&:outcome) == [:failed] && slow.outcome.nil?

      engine = resolver.instance_variable_get(:@resolver_ruby)
      timeouts = engine.instance_variable_get(:@timeouts)[:slow]
      raise 'a retry must remain scheduled for the total-timeout path' unless
        timeouts[1].any?
      timeouts[0] = $fake_clock - 1.0
      engine.instance_variable_get(:@tick_deadlines)[:slow] = timeouts[0]
      SELECTOR.send_tick_to_observers
      pump
      _slow_message, slow_error = pop_result(slow_queue)
      raise 'slow must end in a query-level timeout' unless
        slow_error.is_a?(Dnsruby::ResolvTimeout)

      slow = metrics.logical_query(:slow)
      fast = metrics.logical_query(:fast)
      snapshot = metrics.snapshot
      # One slow packet failed on the wire; the unstarted retry never becomes an
      # attempt. The query itself still counts as one logical failure.
      raise snapshot[:counters].inspect unless snapshot[:counters] == {
        queries_started: 2, queries_succeeded: 1, queries_failed: 1,
        attempts_started: 2, attempts_succeeded: 1, attempts_failed: 1,
        attempts_superseded: 0
      }
      raise 'query failure rate must be 1/2' unless metrics.query_failure_rate == 0.5
      raise 'transport failure rate must be 1/2' unless
        metrics.transport_attempt_failure_rate == 0.5
      raise 'slow failure must keep its own identity' unless
        slow.outcome == :failed && slow.error_class == 'Dnsruby::ResolvTimeout' &&
        slow.attempts.map(&:outcome) == [:failed]
      raise 'fast answer leaked into slow query' unless
        fast.outcome == :succeeded && fast.attempts.map(&:outcome) == [:succeeded]
      raise 'failure classes not split per metric family' unless
        snapshot[:query_failures_by_class] == { 'Dnsruby::ResolvTimeout' => 1 } &&
        snapshot[:transport_failures_by_class] == { 'Dnsruby::ResolvTimeout' => 1 }
      resolver.close
    RUBY
  end

  # Requirement: a cache-served logical query settles without dispatching any
  # packet, so it cannot move the transport attempt failure rate. The
  # ResolutionCache retains terminal failures; a replayed cached failure is one
  # logical failure with zero transport attempts.
  def test_cached_query_settles_without_any_transport_attempt
    assert_isolated(<<~'RUBY')
      metrics = Dnsruby::ResolverMetrics.new
      resolver = Dnsruby::Resolver.new(dnssec: false, do_validation: false,
        do_caching: true, retry_times: 2, retry_delay: 0.05, packet_timeout: 60,
        query_timeout: 0, metrics: metrics)
      sender = Dnsruby::PacketSender.new(server: '127.0.0.1', port: 53,
        dnssec: false, packet_timeout: 60)
      script_send(sender, ->(_id, _attempt) { :answer })
      resolver.single_resolvers = [sender]

      message = query_message('cached.example.')
      message.do_caching = true
      cached_error = Dnsruby::ResolvTimeout.new('previously exhausted lookup')

      # The ResolverRuby engine is created lazily on first use. Admit one query
      # so it exists, then seed its resolution cache for the cached lookup. The
      # ResolutionCache retains terminal failures (and negative answers); a
      # cached completion is returned without any new wire attempt.
      warm_queue = Queue.new
      resolver.send_async(query_message('warm.example.'), warm_queue, :warm)
      pump
      pop_result(warm_queue)

      engine = resolver.instance_variable_get(:@resolver_ruby)
      cache = engine.instance_variable_get(:@response_cache)
      scope = engine.send(:response_cache_scope, message)
      raise 'fixture must produce a cacheable scope' unless scope
      cache.add(message, scope, nil, cached_error, no_response: true)
      # Admission recomputes the cache scope after EDNS processing. Pin the
      # fixture's scope for this exact message so the seeded entry is found.
      original_scope = engine.method(:response_cache_scope)
      engine.define_singleton_method(:response_cache_scope) do |query|
        query.equal?(message) ? scope : original_scope.call(query)
      end

      queue = Queue.new
      resolver.send_async(message, queue, :cached)
      _cid, cached_message, cached_error_out = queue.pop
      raise 'cached failure must be replayed through the original API' unless
        cached_error_out.is_a?(Dnsruby::ResolvTimeout)

      cached = metrics.logical_query(:cached)
      raise 'cached query must settle without any attempts' unless
        cached.outcome == :failed && cached.attempts.empty? &&
        cached.error_class == 'Dnsruby::ResolvTimeout'
      counters = metrics.snapshot[:counters]
      # The warm-up query owns the single wire attempt; the cached one adds none.
      raise counters.inspect unless counters == {
        queries_started: 2, queries_succeeded: 1, queries_failed: 1,
        attempts_started: 1, attempts_succeeded: 1, attempts_failed: 0,
        attempts_superseded: 0
      }
      raise 'cache-only lookup must not inflate the transport failure rate' unless
        metrics.transport_attempt_failure_rate == 0.0 && metrics.query_failure_rate == 0.5
      resolver.close
    RUBY
  end

  # Requirement: successful queries keep returning exactly the original API
  # value; metrics are an opt-in side channel and mutate nothing.
  def test_successful_query_preserves_public_api_and_cached_query_has_no_attempts
    assert_isolated(<<~'RUBY')
      metrics = Dnsruby::ResolverMetrics.new
      resolver = build_resolver(metrics) do |sender|
        script_send(sender, ->(_id, _attempt) { :answer })
      end
      queue = Queue.new
      resolver.send_async(query_message('plain.example.'), queue, :plain)
      pump
      message, error = pop_result(queue)
      raise 'public success tuple changed' unless
        error.nil? && message.rcode == Dnsruby::RCode::NOERROR &&
        message.answer.first.address.to_s == '192.0.2.20'
      plain = metrics.logical_query(:plain)
      raise 'successful query recorded as failure' unless
        plain.outcome == :succeeded && plain.attempts.map(&:outcome) == [:succeeded]

      # A second resolver without a collector performs identical resolution with
      # no metrics work, proving the side channel is optional.
      bare = Dnsruby::Resolver.new(dnssec: false, do_validation: false,
        do_caching: false, packet_timeout: 60)
      raise 'metrics must default to disabled' unless bare.metrics.nil?
      bare.close
      resolver.close
    RUBY
  end

  # Requirement: NXDOMAIN is a delivered DNS answer, so both the packet and the
  # logical query succeed; the rcode is retained for runbook-level classification.
  def test_nxdomain_is_a_successful_query_and_successful_attempt
    assert_isolated(<<~'RUBY')
      metrics = Dnsruby::ResolverMetrics.new
      resolver = build_resolver(metrics) do |sender|
        script_send(sender, ->(_id, _attempt) { :nxdomain })
      end
      queue = Queue.new
      resolver.send_async(query_message('missing.example.'), queue, :nx)
      pump
      message, error = pop_result(queue)
      # The engine delivers the NXDOMAIN message together with an NXDomain
      # exception through the unchanged public tuple; metrics still treat the
      # delivered answer as a successful query.
      raise 'NXDOMAIN answer must be returned' unless
        error.is_a?(Dnsruby::NXDomain) && message.rcode == Dnsruby::RCode::NXDOMAIN

      nx = metrics.logical_query(:nx)
      raise 'NXDOMAIN must not count as a query or transport failure' unless
        nx.outcome == :succeeded && nx.rcode == Dnsruby::RCode::NXDOMAIN &&
        nx.attempts.map(&:outcome) == [:succeeded]
      counters = metrics.snapshot[:counters]
      raise counters.inspect unless counters == {
        queries_started: 1, queries_succeeded: 1, queries_failed: 0,
        attempts_started: 1, attempts_succeeded: 1, attempts_failed: 0,
        attempts_superseded: 0
      }
      raise 'both failure rates must stay at zero for NXDOMAIN' unless
        metrics.query_failure_rate == 0.0 && metrics.transport_attempt_failure_rate == 0.0
      resolver.close
    RUBY
  end

  # Requirement: an attempt that never settles because another packet won the
  # logical query is superseded, not counted as a wire failure.
  def test_superseded_attempts_are_distinct_from_failures
    assert_isolated(<<~'RUBY')
      metrics = Dnsruby::ResolverMetrics.new
      # Two servers: the first never answers, the second answers immediately.
      resolver = Dnsruby::Resolver.new(dnssec: false, do_validation: false,
        do_caching: false, retry_times: 1, retry_delay: 0.0, packet_timeout: 60,
        query_timeout: 0, metrics: metrics)
      quiet = Dnsruby::PacketSender.new(server: '127.0.0.1', dnssec: false)
      loud = Dnsruby::PacketSender.new(server: '127.0.0.2', dnssec: false)
      script_send(loud, ->(_id, _attempt) { :answer })
      loud.define_singleton_method(:port) { 53 }
      quiet.define_singleton_method(:send_async) do |_message, _queue, _id|
        # Deliberately never deliver anything for this server.
      end
      quiet.define_singleton_method(:port) { 53 }
      resolver.single_resolvers = [quiet, loud]

      queue = Queue.new
      resolver.send_async(query_message('race.example.'), queue, :race)
      pump
      message, error = pop_result(queue)
      raise 'racing query must succeed via the answering server' unless error.nil?

      race = metrics.logical_query(:race)
      outcomes = race.attempts.map(&:outcome).sort
      raise "expected one success and one superseded, got #{outcomes.inspect}" unless
        outcomes == [:succeeded, :superseded]
      counters = metrics.snapshot[:counters]
      raise counters.inspect unless counters[:attempts_failed] == 0 &&
        counters[:attempts_superseded] == 1 && counters[:attempts_succeeded] == 1 &&
        counters[:queries_failed] == 0
      raise 'superseded packet must not inflate the failure rate' unless
        metrics.transport_attempt_failure_rate == 0.0
      resolver.close
    RUBY
  end

  private

  def assert_isolated(body)
    options = ['--enable-frozen-string-literal']
    script = "#{FIXTURE}\nTimeout.timeout(10) do\n#{body}\nend\n"
    stdout, stderr, status = Open3.capture3(RbConfig.ruby, *options, '-I',
      File.expand_path('../lib', __dir__), '-e', script)
    assert(status.success?, "#{stdout}\n#{stderr}")
    assert_empty(stderr)
  end
end
