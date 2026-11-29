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
require 'dnsruby/transport_clock'
module Dnsruby
  # Opt-in side channel that correlates the two failure-rate families used by
  # the operations runbook:
  #
  # * logical DNS queries (one Resolver#send_async admission and its final
  #   answer or terminal error), and
  # * transport attempts (each packet the selector is asked to send for that
  #   logical query, including retries and UDP->TCP fallback).
  #
  # The collector only observes resolution. It never changes the message, the
  # queue tuple, the exception, or the value returned through the public API.
  # Every method is thread-safe: the Resolver engine calls it while holding its
  # own mutex, and snapshots may be read from any thread.
  #
  # A logical request is identified by the same +client_query_id+ the engine
  # assigns in ResolverRuby#send_async. That id is carried unchanged through
  # every attempt tuple +[sender, message, client_query_id, retry_count]+ and
  # the selector's QuerySettings, so an attempt, its outcome and the final
  # answer can always be joined back to one logical request. A timeout on one
  # request can therefore never be recorded against a concurrent request.
  class ResolverMetrics
    # One transport attempt: a single packet dispatch for one logical query.
    # +outcome+ is +:open+ while the packet is outstanding, then +:succeeded+
    # when a coherent reply is received, +:failed+ on a terminal packet error,
    # or +:superseded+ when the logical query settles (or the attempt is
    # cancelled) before this packet produces its own terminal event.
    Attempt = Struct.new(:sequence, :server, :port, :transport, :retry_count,
      :outcome, :error_class, keyword_init: true)

    # The full lifecycle of one logical DNS query, keyed by client_query_id.
    LogicalQuery = Struct.new(:id, :question, :started_at, :finished_at,
      :outcome, :error_class, :rcode, :attempts, keyword_init: true) do
      def initialize(*)
        super
        self.attempts ||= []
      end
    end

    Event = Struct.new(:kind, :logical_id, :sequence, :detail, keyword_init: true)

    def initialize
      @mutex = Mutex.new
      @logical = {}
      # Maps a selector packet id (the exact [sender, message, client_query_id,
      # retry_count] tuple) to its attempt sequence. Object identity of the
      # tuple is retained, so correlation never relies on retry_count alone and
      # cannot confuse two concurrent logical requests.
      @attempt_index = {}.compare_by_identity
      @events = []
      @attempts_started = 0
      @attempts_succeeded = 0
      @attempts_failed = 0
      @attempts_superseded = 0
      @queries_started = 0
      @queries_succeeded = 0
      @queries_failed = 0
      @transport_failures_by_class = Hash.new(0)
      @query_failures_by_class = Hash.new(0)
    end

    # Called once when the engine admits a logical query (after the cache
    # scope is computed, before any packet is sent). Cache hits are recorded
    # separately through record_cached_query and never reach this method.
    def record_query_start(client_query_id, question, started_at = TransportClock.now)
      @mutex.synchronize do
        return if @logical.key?(client_query_id)
        @queries_started += 1
        @logical[client_query_id] = LogicalQuery.new(
          id: client_query_id, question: question, started_at: started_at,
          finished_at: nil, outcome: nil, error_class: nil, rcode: nil, attempts: [])
        @events << Event.new(kind: :query_start, logical_id: client_query_id,
          sequence: nil, detail: question)
      end
    end

    # A response served from the resolution cache without any wire attempt.
    # It is still a complete logical query, but contributes zero attempts.
    def record_cached_query(client_query_id, question, rcode, at = TransportClock.now)
      @mutex.synchronize do
        return if @logical.key?(client_query_id)
        @queries_started += 1
        @queries_succeeded += 1
        @logical[client_query_id] = LogicalQuery.new(
          id: client_query_id, question: question, started_at: at, finished_at: at,
          outcome: :succeeded, error_class: nil, rcode: rcode, attempts: [])
        @events << Event.new(kind: :query_cached, logical_id: client_query_id,
          sequence: nil, detail: rcode)
      end
    end

    # Called as the engine hands a packet to a sender in ResolverRuby#tick.
    # +attempt_id+ is the exact selector packet tuple the engine created for
    # this dispatch; it is retained as the correlation key for the attempt's
    # later outcome. Returns the attempt's 0-based sequence in the query.
    def record_attempt_start(client_query_id, attempt_id, server, port, transport,
        at = TransportClock.now)
      @mutex.synchronize do
        query = @logical[client_query_id]
        unless query
          @queries_started += 1
          query = @logical[client_query_id] = LogicalQuery.new(
            id: client_query_id, question: nil, started_at: at, attempts: [])
        end
        retry_count = attempt_id[3]
        sequence = query.attempts.length
        query.attempts << Attempt.new(
          sequence: sequence, server: server, port: port, transport: transport,
          retry_count: retry_count, outcome: :open, error_class: nil)
        @attempt_index[attempt_id] = sequence
        @attempts_started += 1
        @events << Event.new(kind: :attempt_start, logical_id: client_query_id,
          sequence: sequence, detail: [server, port, transport, retry_count])
        sequence
      end
    end

    # A coherent response claimed this attempt.
    def record_attempt_response(client_query_id, attempt_id, at = TransportClock.now)
      @mutex.synchronize do
        attempt = find_attempt_locked(client_query_id, attempt_id)
        return unless attempt
        return if attempt.outcome == :succeeded
        @attempts_failed -= 1 if attempt.outcome == :failed
        if attempt.outcome == :failed
          decrement_failure_class(@transport_failures_by_class, attempt.error_class)
        end
        attempt.outcome = :succeeded
        attempt.error_class = nil
        @attempts_succeeded += 1
        @events << Event.new(kind: :attempt_response, logical_id: client_query_id,
          sequence: attempt.sequence, detail: at)
      end
    end

    # The attempt ended with an error (timeout, EOF, connection or write
    # failure). Retryable errors leave the logical query pending; the engine
    # starts another attempt, which gets its own record.
    def record_attempt_failure(client_query_id, attempt_id, error, at = TransportClock.now)
      @mutex.synchronize do
        attempt = find_attempt_locked(client_query_id, attempt_id)
        return unless attempt
        return if attempt.outcome == :failed
        if attempt.outcome == :succeeded
          @attempts_succeeded -= 1
        elsif attempt.outcome == :superseded
          @attempts_superseded -= 1
        end
        error_class = error.class.name
        attempt.outcome = :failed
        attempt.error_class = error_class
        @attempts_failed += 1
        @transport_failures_by_class[error_class] += 1
        @events << Event.new(kind: :attempt_failure, logical_id: client_query_id,
          sequence: attempt.sequence, detail: error_class)
      end
    end

    # Retire the given outstanding packet ids (or all open packets when
    # attempt_ids is nil) because the logical query has been settled,
    # cancelled, or moved into validation. They cannot publish a result.
    def mark_attempts_superseded(client_query_id, attempt_ids = nil)
      @mutex.synchronize do
        query = @logical[client_query_id]
        return unless query
        wanted = if attempt_ids.nil?
          nil
        else
          Array(attempt_ids).map { |attempt_id| @attempt_index[attempt_id] }.compact
        end
        query.attempts.each do |attempt|
          next unless attempt.outcome == :open
          next if wanted && !wanted.include?(attempt.sequence)
          attempt.outcome = :superseded
          @attempts_superseded += 1
          @events << Event.new(kind: :attempt_superseded, logical_id: client_query_id,
            sequence: attempt.sequence, detail: nil)
        end
      end
    end

    # Final answer for the logical query. A DNS response (including NXDOMAIN,
    # which is delivered with an NXDomain exception) is a successful query;
    # only a missing message is a query-level failure.
    def record_query_response(client_query_id, message, at = TransportClock.now)
      finish_query(client_query_id, :succeeded, nil, message && message.rcode, at)
    end

    # Terminal error for the logical query (total timeout, exhausted servers,
    # validation or encoding failure). The original exception is preserved and
    # reported unchanged through the public API.
    def record_query_failure(client_query_id, error, at = TransportClock.now)
      finish_query(client_query_id, :failed, error.class.name, nil, at)
    end

    def snapshot
      @mutex.synchronize do
        {
          logical_queries: deep_dup_logical(@logical),
          events: @events.dup,
          counters: {
            queries_started: @queries_started,
            queries_succeeded: @queries_succeeded,
            queries_failed: @queries_failed,
            attempts_started: @attempts_started,
            attempts_succeeded: @attempts_succeeded,
            attempts_failed: @attempts_failed,
            attempts_superseded: @attempts_superseded
          },
          query_failures_by_class: @query_failures_by_class.dup,
          transport_failures_by_class: @transport_failures_by_class.dup
        }
      end
    end

    # Failure rate of logical DNS queries: failed queries / started queries.
    def query_failure_rate
      @mutex.synchronize { ratio(@queries_failed, @queries_started) }
    end

    # Failure rate of transport attempts: failed packets / started packets.
    # Superseded (cancelled or never-settled) packets did not fail on the wire,
    # so they stay in the denominator but not the numerator.
    def transport_attempt_failure_rate
      @mutex.synchronize { ratio(@attempts_failed, @attempts_started) }
    end

    def logical_query(client_query_id)
      @mutex.synchronize do
        query = @logical[client_query_id]
        query && dup_logical(query)
      end
    end

    def reset!
      @mutex.synchronize do
        @logical.clear
        @attempt_index.clear
        @events.clear
        @attempts_started = @attempts_succeeded = @attempts_failed =
          @attempts_superseded = 0
        @queries_started = @queries_succeeded = @queries_failed = 0
        @transport_failures_by_class.clear
        @query_failures_by_class.clear
      end
    end

    private

    def finish_query(client_query_id, outcome, error_class, rcode, at)
      @mutex.synchronize do
        query = @logical[client_query_id]
        return unless query
        # Exactly-once: a late callback for an already-settled query is ignored.
        return unless query.outcome.nil?
        query.outcome = outcome
        query.error_class = error_class
        query.rcode = rcode
        query.finished_at = at
        if outcome == :succeeded
          @queries_succeeded += 1
        else
          @queries_failed += 1
          @query_failures_by_class[error_class] += 1
        end
        # Packets still open when the query settles can never own its result.
        query.attempts.each do |attempt|
          if attempt.outcome == :open
            attempt.outcome = :superseded
            @attempts_superseded += 1
          end
        end
        @events << Event.new(
          kind: outcome == :succeeded ? :query_response : :query_failure,
          logical_id: client_query_id, sequence: nil,
          detail: error_class || rcode)
      end
    end

    # The engine's packet id is the exact [sender, message, client_query_id,
    # retry_count] tuple registered at dispatch. The identity index resolves it
    # to one attempt, so a reconstructed or reused tuple cannot steal another
    # request's outcome.
    def find_attempt_locked(client_query_id, attempt_id)
      query = @logical[client_query_id]
      return nil unless query
      sequence = @attempt_index[attempt_id]
      sequence.nil? ? nil : query.attempts[sequence]
    end

    def decrement_failure_class(map, error_class)
      return unless error_class
      map[error_class] -= 1
      map.delete(error_class) if map[error_class] <= 0
    end

    def ratio(numerator, denominator)
      return 0.0 if denominator.zero?
      numerator.to_f / denominator
    end

    def dup_logical(query)
      copy = query.dup
      copy.attempts = query.attempts.map(&:dup)
      copy
    end

    def deep_dup_logical(logical)
      logical.each_with_object({}) { |(id, query), memo| memo[id] = dup_logical(query) }
    end
  end
end
