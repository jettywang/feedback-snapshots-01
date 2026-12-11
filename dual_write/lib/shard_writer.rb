# frozen_string_literal: true

require "securerandom"
require "digest"
require "thread"
require_relative "config"
require_relative "schema"

module DualWrite
  # Writes one batch into both shards.
  #
  # Membership is partitioned deterministically from the *stable* member_key,
  # so a given member always lives on the same home shard across retries and
  # across process restarts. The home shard owns execution; the peer receives
  # an idempotent shadow copy carrying the origin label. Job ids are
  # namespaced by origin, so a job numbered identically on the two databases
  # can never be mistaken for the same task.
  #
  # A terminal transition is a single upsert into `jobs`. Every insert and
  # every real update bumps the monotonic `change_seq`, which is the only
  # high-water mark the reconciler needs — there is no separate journal table,
  # so the member hot path stays at one write.
  class ShardWriter
    def initialize(async_mirror: true)
      @conns = Config.shards.transform_values { |host| Schema.connect(host) }
      @coord = @conns[Config.coordinator_shard]
      @async_mirror = async_mirror
      @mirror_queue = Queue.new
      @mirror_conns = {}
      start_mirror_thread if @async_mirror
    end

    def close
      if @async_mirror
        @mirror_queue << :stop
        @mirror_thread.join(5)
      end
      @mirror_conns.each_value { |conn| conn.close unless conn.finished? }
      @conns.each_value { |conn| conn.close unless conn.finished? }
    end

    # Block until all queued shadow copies have landed. Used by tests and
    # graceful shutdown; the member hot path never waits on mirroring.
    def flush_mirror
      return unless @async_mirror

      latch = Queue.new
      @mirror_queue << [:flush, latch]
      latch.pop
    end

    # members: array of Hash(member_key:, payload:)
    # Returns the membership manifest.
    def create_batch(batch_id, members)
      manifest = members.map do |m|
        home = home_shard(m[:member_key])
        {
          batch_id: batch_id,
          member_key: m[:member_key].to_s,
          home_shard: home,
          shadow_shard: peer(home),
          origin: home.to_s,
        }
      end

      manifest.group_by { |m| m[:home_shard] }.each do |_home, rows|
        write_rows(@conns[rows.first[:home_shard]], rows, "pending")
      end
      manifest.group_by { |m| m[:shadow_shard] }.each do |_shadow, rows|
        write_rows(@conns[rows.first[:shadow_shard]], rows, "shadow")
      end
      write_manifest(manifest)
      manifest
    end

    # Record a terminal transition for one member on its home shard. The home
    # commit is the whole critical path; the durability copy on the shadow shard
    # is dispatched asynchronously (or inline only when async_mirror is off), so
    # a cross-shard round-trip never extends ordinary-batch latency.
    #
    # Pass terminal: false (or use #record_retry_scheduled) when the failure has
    # a retry queued: the member then stays open in the reconciler and the batch
    # cannot finish until the later attempt lands.
    def record_terminal(batch_id, member_key, home, attempt, status, error = nil, terminal: true)
      entry = { member_key: member_key, home: home.to_sym, attempt: attempt,
                status: status, error: error, terminal: terminal }
      now = Time.now.utc
      @conns[home.to_sym].transaction do |c|
        multi_upsert(c, batch_id, home.to_sym, [entry], now)
      end
      dispatch_mirror(batch_id, home.to_sym, [entry], now)
    end

    # A failed attempt that will be retried. The member is explicitly held open
    # (terminal=false) so an early failure receipt can never finalize the batch
    # before the retried result arrives.
    def record_retry_scheduled(batch_id, member_key, home, attempt, error)
      record_terminal(batch_id, member_key, home, attempt, "retrying", error, terminal: false)
    end

    # Terminal-write many members of one batch in a single round-trip per home
    # shard. The blocking part is #commit_home_terminal (one local upsert); the
    # shadow durability copy is then dispatched without blocking the caller.
    # entries: Array of Hash(member_key:, home:, attempt:, status:, error:, terminal:)
    def record_batch_terminal(batch_id, entries)
      entries.group_by { |e| e[:home].to_sym }.each do |home, group|
        now = commit_home_terminal(batch_id, home, group)
        dispatch_mirror(batch_id, home, group, now)
      end
    end

    # The member hot path: one multi-row upsert per home shard in a local
    # transaction. No cross-shard call, no extra table — this is the only work a
    # committing member waits on. Returns the timestamp used.
    def commit_home_terminal(batch_id, home, group)
      now = Time.now.utc
      @conns[home.to_sym].transaction do |c|
        multi_upsert(c, batch_id, home.to_sym, group, now)
      end
      now
    end

    # Stable, restart-safe assignment. No randomness: the same member always
    # resolves to the same home shard.
    def home_shard(member_key)
      digest = Digest::SHA256.digest(member_key.to_s).bytes.first(2).pack("C*").unpack1("n")
      digest.even? ? :old : :new
    end

    private

    def peer(shard)
      shard.to_sym == :old ? :new : :old
    end

    def write_manifest(manifest)
      @coord.transaction do |c|
        manifest.each do |row|
          c.exec_params(
            <<~SQL,
              INSERT INTO batch_manifests (batch_id, member_key, home_shard, origin)
              VALUES ($1, $2, $3, $4)
              ON CONFLICT (batch_id, member_key) DO NOTHING
            SQL
            [row[:batch_id], row[:member_key], row[:home_shard].to_s, row[:origin]]
          )
        end
      end
    end

    # Origin-namespaced, batch-scoped uuid. The same human sequence number on
    # two shards (or in two batches) yields distinct physical ids, and the id
    # itself encodes its origin so a worker can reject a foreign row without an
    # extra lookup.
    def job_id(origin, batch_id, member_key)
      raw = Digest::SHA256.digest("#{origin}:#{batch_id}:#{member_key}")
      ids = raw.bytes
      # RFC 4122 v5-style: set version/variant but keep determinism.
      ids[6] = (ids[6] & 0x0f) | 0x50
      ids[8] = (ids[8] & 0x3f) | 0x80
      ids.pack("C16").unpack("H8H4H4H4H12").join("-")
    end

    def write_rows(conn, rows, initial_status)
      width = 4
      values_sql = rows.each_with_index.map do |_, i|
        start = i * width + 1
        "(#{(start...start + width).map { |p| "$#{p}" }.join(", ")})"
      end.join(", ")
      status_param = "$#{rows.size * width + 1}"
      sql = <<~SQL
        INSERT INTO jobs (id, batch_id, origin, member_key, status, attempt, terminal, created_at, updated_at)
        SELECT id::uuid, batch_id::uuid, origin, member_key, #{status_param}::text, 0, false, now(), now()
        FROM (VALUES #{values_sql}) AS v (id, batch_id, origin, member_key)
        ON CONFLICT (origin, batch_id, member_key) DO NOTHING
      SQL
      params = rows.flat_map do |row|
        [job_id(row[:origin], row[:batch_id], row[:member_key]), row[:batch_id], row[:origin], row[:member_key]]
      end
      conn.exec_params(sql, params + [initial_status])
    end

    # Multi-row terminal upsert. Bumps change_seq on insert (column default) and
    # on every accepted conflict update, so each materialized version of a row
    # gets a strictly greater monotonic value the reconciler can page on.
    def multi_upsert(conn, batch_id, home, group, now)
      width = 9 # id, batch_id, origin, member_key, status, attempt, error, finished_at, terminal
      values_sql = group.each_with_index.map do |_, i|
        start = i * width + 1
        "(#{(start...start + width).map { |p| "$#{p}" }.join(", ")})"
      end.join(", ")
      sql = <<~SQL
        INSERT INTO jobs (id, batch_id, origin, member_key, status, attempt, error, finished_at, terminal, created_at, updated_at)
        SELECT id::uuid, batch_id::uuid, origin, member_key, status, attempt::int, error,
               finished_at::timestamptz, terminal::boolean, now(), now()
        FROM (VALUES #{values_sql}) AS v (id, batch_id, origin, member_key, status, attempt, error, finished_at, terminal)
        ON CONFLICT (origin, batch_id, member_key) DO UPDATE
          SET status      = EXCLUDED.status,
              attempt     = EXCLUDED.attempt,
              error       = EXCLUDED.error,
              finished_at = EXCLUDED.finished_at,
              terminal    = EXCLUDED.terminal,
              change_seq  = nextval('jobs_change_seq_seq'),
              updated_at  = EXCLUDED.updated_at
          WHERE EXCLUDED.attempt >= jobs.attempt
      SQL
      params = group.flat_map do |e|
        terminal = e.fetch(:terminal, true)
        [
          job_id(home.to_s, batch_id, e[:member_key]), batch_id, home.to_s, e[:member_key],
          e[:status], e[:attempt], e[:error], terminal ? now : nil, terminal,
        ]
      end
      conn.exec_params(sql, params)
    end

    # Hand the durability copy to the background mirror thread (non-blocking),
    # or write it inline when async mirroring was disabled.
    def dispatch_mirror(batch_id, home, group, now)
      if @async_mirror
        @mirror_queue << [:mirror, batch_id, home, group, now]
      else
        apply_mirror(batch_id, home, group, now)
      end
    end

    def start_mirror_thread
      @mirror_thread = Thread.new do
        loop do
          message = @mirror_queue.pop
          break if message == :stop

          if message.is_a?(Array) && message.first == :flush
            message.last << :done
            next
          end

          _, batch_id, home, group, now = message
          apply_mirror(batch_id, home, group, now)
        end
      end
      @mirror_thread.abort_on_exception = false
    end

    # Best-effort durability copy on the peer shard using a connection dedicated
    # to that target. Connections are keyed by target shard because batches can
    # be homed on either database and must never be mirrored to the wrong one.
    # A failure never affects the home commit; the home `jobs` table remains the
    # authoritative recovery source and a cutover can rebuild the peer from it.
    def apply_mirror(batch_id, home, group, now)
      target = peer(home)
      conn = (@mirror_conns ||= {})[target] ||= Schema.connect(Config.shards[target])
      conn.transaction do |c|
        multi_upsert(c, batch_id, home, group, now)
      end
    rescue PG::Error => e
      warn "[dual_write] shadow mirror failed for batch #{batch_id}: #{e.message}"
      begin
        @mirror_conns&.[](target)&.close
      rescue PG::Error
        nil
      end
      @mirror_conns&.delete(target)
    end
  end
end
