# frozen_string_literal: true

require 'securerandom'
require 'uri'
require 'pg'
require 'sequel'

# Cutover: device-granular locking and idempotent settlement that can be
# migrated live between two independent PostgreSQL clusters.
#
# Correctness primitives:
#   * Routing generation (old = odd, new = even) decides where NEW leases go.
#   * Every lease carries a cluster-monotonic fencing token (routing_seq).
#   * A partial unique index guarantees one active lease per device per cluster,
#     and acquire also checks the peer cluster so a device never has two active
#     holders across the two databases.
#   * Settlement is keyed by lease_id; ON CONFLICT makes a retried settle a
#     no-op, so a dropped connection never double-settles.
module Cutover
  class Busy < StandardError; end            # active lease on the target cluster
  class PeerBusy < StandardError; end        # active lease on the peer cluster
  class PeerUnavailable < StandardError; end # could not verify the peer
  class StaleLease < StandardError; end      # fencing check rejected the holder
  class AlreadySettled < StandardError; end

  # Connection-level failures that are safe to retry idempotently. Filtered by
  # name so the library works across pg gem versions with different constants.
  CONN_ERROR_NAMES = %w[
    ConnectionBad UnableToSend AdminShutdown CrashShutdown ConnectionFailure
    IoError ServerError
  ].freeze
  CONN_ERRORS = (CONN_ERROR_NAMES.filter_map { |n| PG.const_get(n) if PG.const_defined?(n) } + [IOError, EOFError]).freeze

  module Retry
    module_function

    # Yield with a small bounded retry on transient connection failures.
    def on_connection_fail(attempts: 3, base_sleep: 0.05)
      last = nil
      attempts.times do |i|
        return yield
      rescue *Cutover::CONN_ERRORS => e
        last = e
        sleep(base_sleep * (2**i))
      end
      raise last
    end
  end

  module Stats
    module_function

    # Nearest-rank percentile on an already collected sample.
    def percentile(samples, pct)
      return nil if samples.empty?

      ordered = samples.sort
      rank = (pct / 100.0 * ordered.length).ceil
      ordered[[rank - 1, 0].max]
    end
  end

  # Tracks which cluster owns NEW device work and mediates cross-container
  # coordination. Coordination state lives on the old cluster so both sides
  # always agree on the current generation.
  class Router
    ROLE_BY_GENERATION = { odd: 'old', even: 'new' }.freeze

    attr_reader :old_url, :new_url

    def initialize(old_url:, new_url:, max_connections: 6, statement_timeout_ms: 3000)
      @old_url = old_url
      @new_url = new_url
      @max_connections = max_connections
      @statement_timeout_ms = statement_timeout_ms
      @dbs = {}
    end

    def connect(role)
      @dbs[role] ||= Sequel.connect(
        url(role),
        max_connections: @max_connections,
        test: false,
        after_connect: proc { |conn|
          conn.exec("SET statement_timeout = #{@statement_timeout_ms.to_i}")
        },
      )
      @dbs[role]
    end

    def db(role)
      connect(role)
    end

    def url(role)
      role.to_s == 'old' ? @old_url : @new_url
    end

    def role_for_generation(gen)
      gen.odd? ? 'old' : 'new'
    end

    # Authoritative generation, read from the coordination database.
    def generation
      Retry.on_connection_fail do
        row = db('old')[:drill_control].where(key: 'generation').first
        row ? Integer(row[:value]) : 1
      end
    end

    def role
      role_for_generation(generation)
    end

    def store_generation(gen)
      Retry.on_connection_fail do
        db('old').execute(
          "INSERT INTO drill_control(key,value,updated_at) VALUES('generation',#{gen.to_i}::text,now()) " \
          "ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_at=now()",
        )
      end
      gen.to_i
    end

    # Bounded spin until the generation leaves `from_generation` (or equals
    # `to_generation` when given). Returns the observed generation.
    def wait_for_generation(from_generation:, to_generation: nil, timeout: 30)
      deadline = monotime + timeout
      loop do
        gen = generation
        return gen if to_generation.nil? ? gen != from_generation : gen == to_generation
        raise "timed out waiting for generation #{to_generation || "!= #{from_generation}"}" if monotime >= deadline

        sleep 0.1
      end
    end

    def set_flag(name, value)
      Retry.on_connection_fail do
        db('old').execute(
          "INSERT INTO drill_control(key,value,updated_at) VALUES(#{db('old').literal(name.to_s)}," \
          "#{db('old').literal(value.to_s)},now()) " \
          "ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_at=now()",
        )
      end
    end

    def flag(name, default = nil)
      Retry.on_connection_fail do
        row = db('old')[:drill_control].where(key: name.to_s).first
        row ? row[:value] : default
      end
    end

    # Barrier shared by all peer containers. Each peer posts one token and
    # then waits until the expected count is present. Keys are namespaced by
    # LAB_EXPERIMENT so re-runs never collide and the coordination table never
    # needs to be truncated (a truncate could erase a slow peer's barrier key).
    def barrier(name, peer, peers, timeout: 60)
      prefix = barrier_prefix(name)
      Retry.on_connection_fail do
        db('old').execute(
          "INSERT INTO drill_control(key,value,updated_at) VALUES(" \
          "#{db('old').literal("#{prefix}:#{peer.to_i}")},'1',now()) ON CONFLICT DO NOTHING",
        )
      end
      deadline = monotime + timeout
      loop do
        count = Retry.on_connection_fail do
          db('old').fetch(
            "SELECT count(*) c FROM drill_control WHERE key LIKE #{db('old').literal("#{prefix}:%")}",
          ).first[:c]
        end
        if count >= peers
          # Give slower peers a beat to observe quorum before anyone leaves and
          # mutates shared state; keys themselves are never deleted.
          sleep 0.3
          return true
        end
        raise "barrier #{name} timed out (got #{count}/#{peers})" if monotime >= deadline

        sleep 0.1
      end
    end

    def barrier_prefix(name)
      "barrier:#{ENV.fetch('LAB_EXPERIMENT', 'local')}:#{name}"
    end

    def record_metric(attrs)
      Retry.on_connection_fail(attempts: 2) do
        db('old')[:drill_metrics].insert(attrs)
      end
    rescue StandardError
      # Metrics must never break the business path.
      nil
    end

    def disconnect
      @dbs.each_value(&:disconnect)
      @dbs.clear
    end

    private

    def monotime
      Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end
  end

  # Device lease + settlement operations against one cluster, with fencing and
  # cross-cluster mutual exclusion enforced at acquisition time.
  class LeaseManager
    attr_reader :router, :cluster

    def initialize(router, cluster)
      @router = router
      @cluster = cluster.to_s
    end

    def db
      router.db(@cluster)
    end

    def peer_cluster
      @cluster == 'old' ? 'new' : 'old'
    end

    def peer_db
      router.db(peer_cluster)
    end

    # Acquire an active lease for the device. Raises Busy / PeerBusy /
    # PeerUnavailable instead of ever sharing the lock. Any exception rolls the
    # transaction back, so the advisory xact lock and token bump are undone on
    # the busy paths.
    def acquire(device_id:, holder:, app_name: nil)
      lease_id = SecureRandom.uuid
      token = nil
      db.transaction(rollback: :reraise) do
        db.execute("SELECT pg_advisory_xact_lock(hashtextextended(#{db.literal(device_id)},0))")
        db.execute("SELECT set_config('application_name', #{db.literal(app_name || holder)}, false)") if app_name

        raise Busy, "device #{device_id} already active on #{@cluster}" if local_active?(device_id)
        unless peer_clear?(device_id)
          raise PeerBusy, "device #{device_id} still active on peer #{peer_cluster}"
        end

        token = db.fetch('UPDATE routing_seq SET next_token = next_token + 1 RETURNING next_token - 1 AS token').first[:token]
        db.execute(
          "INSERT INTO device_leases(lease_id,device_id,holder,cluster,fencing_token) " \
          "VALUES(#{db.literal(lease_id)},#{db.literal(device_id)},#{db.literal(holder)}," \
          "#{db.literal(@cluster)},#{token.to_i})",
        )
      end
      { lease_id: lease_id, fencing_token: token, cluster: @cluster, device_id: device_id }
    end

    def local_active?(device_id)
      db[:device_leases].where(device_id: device_id, released_at: nil).any?
    end

    # Verify the peer cluster holds no active lease. Transient connection
    # failures are retried briefly; a peer that cannot be reached fails closed
    # (treated as not clear) so we never grant a second holder blindly.
    def peer_clear?(device_id)
      Retry.on_connection_fail(attempts: 3, base_sleep: 0.05) do
        !peer_db[:device_leases].where(device_id: device_id, released_at: nil).any?
      end
    rescue *CONN_ERRORS
      raise PeerUnavailable, "cannot verify peer cluster #{peer_cluster} for #{device_id}"
    end

    # Re-confirm ownership under the fencing token before doing work.
    def verify_ownership(lease_id, device_id)
      row = db[:device_leases].where(lease_id: lease_id, released_at: nil).first
      raise StaleLease, "lease #{lease_id} no longer active" unless row
      raise StaleLease, "lease #{lease_id} device mismatch" unless row[:device_id] == device_id

      row
    end

    def heartbeat(lease_id)
      db.execute(
        "UPDATE device_leases SET heartbeat_at=now() WHERE lease_id=#{db.literal(lease_id)} AND released_at IS NULL",
      )
    end

    # Idempotent settle. Keyed by lease_id; a retried call after a connection
    # drop returns the prior settlement instead of inserting a second one.
    def settle(lease_id:, device_id:, attempt_no:, holder:, amount:)
      row = verify_ownership(lease_id, device_id)
      existing = db[:settlements].where(lease_id: lease_id).first
      if existing
        mark_lease_settled(lease_id)
        raise AlreadySettled, "lease #{lease_id} already settled"
      end

      db.transaction do
        db.execute("SELECT set_config('application_name', #{db.literal("settle:#{holder}:#{lease_id}")}, false)")
        db.execute(settle_insert_sql(lease_id, device_id, attempt_no, holder, row[:fencing_token], amount))
        mark_lease_settled(lease_id)
      end
      db[:settlements].where(lease_id: lease_id).first
    rescue *CONN_ERRORS
      # Connection died mid-settle: reconnect and let the idempotent key decide.
      raise
    end

    # The idempotent settlement INSERT, reused by the raw-connection failure
    # injection so the exercised statement is byte-for-byte the same one.
    def settle_insert_sql(lease_id, device_id, attempt_no, holder, fencing_token, amount)
      "INSERT INTO settlements(settle_id,lease_id,device_id,attempt_no,holder,cluster,fencing_token,amount) " \
        "SELECT #{db.literal(lease_id)},#{db.literal(lease_id)},#{db.literal(device_id)}," \
        "#{attempt_no.to_i},#{db.literal(holder)},#{db.literal(@cluster)},#{fencing_token.to_i},#{amount.to_i} " \
        "WHERE NOT EXISTS (SELECT 1 FROM settlements WHERE lease_id=#{db.literal(lease_id)})"
    end

    def mark_lease_settled(lease_id)
      db.execute(
        "UPDATE device_leases SET status='settled', settle_id=#{db.literal(lease_id)} " \
        "WHERE lease_id=#{db.literal(lease_id)} AND released_at IS NULL",
      )
    end

    def release(lease_id, status: 'released')
      # Do not downgrade a settled lease: its terminal status and settle_id are
      # the evidence the ledger reconciliation joins against.
      db.execute(
        "UPDATE device_leases SET released_at=now(), " \
        "status = CASE WHEN status = 'settled' THEN 'settled' ELSE #{db.literal(status)} END " \
        "WHERE lease_id=#{db.literal(lease_id)} AND released_at IS NULL",
      )
    end

    def mark_aborted(lease_id, status)
      db.execute(
        "UPDATE device_leases SET released_at=now(), status=#{db.literal(status)} " \
        "WHERE lease_id=#{db.literal(lease_id)} AND released_at IS NULL",
      )
    end

    # A dedicated, long-lived connection holding a session-level advisory lock
    # for the whole time a device is processed. Returns [conn, pg_pid].
    def open_session_lock(device_id, holder)
      conn = build_pg_connection
      conn.exec("SET application_name = '#{conn.escape_string("lock:#{holder}:#{device_id}")}'")
      conn.exec("SELECT pg_advisory_lock(hashtextextended('#{conn.escape_string(device_id)}',0))")
      [conn, conn.backend_pid]
    rescue StandardError => e
      conn&.close
      raise e
    end

    # A raw pg connection to this cluster, independent of the Sequel pool.
    def build_pg_connection
      u = URI(router.url(@cluster))
      PG.connect(
        host: u.host, port: u.port, dbname: u.path.sub('/', ''),
        user: URI.decode_www_form_component(u.user),
        password: URI.decode_www_form_component(u.password),
      )
    end

    def close_session_lock(conn)
      return unless conn

      conn.exec('SELECT pg_advisory_unlock_all()')
    ensure
      conn&.close
    end

    # Capture concrete pg_locks rows for the session-lock connection, matched
    # by its application_name so bigint advisory locks (classid/objid/objsubid)
    # are recorded with their full identity.
    def snapshot_locks!(device_id:, holder_app:, cluster: @cluster)
      target = router.db(cluster)
      rows = target.fetch(
        "SELECT locktype, classid, objid, objsubid, granted, mode, pid FROM pg_locks " \
        "WHERE locktype = 'advisory' AND pid IN " \
        "(SELECT pid FROM pg_stat_activity WHERE application_name = #{target.literal(holder_app)}) " \
        "ORDER BY pid",
      ).all
      rows.each do |r|
        target[:lock_snapshots].insert(
          cluster: cluster, device_id: device_id, holder_app: holder_app,
          locktype: r[:locktype], classid: r[:classid], objid: r[:objid],
          objsubid: r[:objsubid], granted: r[:granted],
          mode: r[:mode], pid: r[:pid],
        )
      end
      rows
    end
  end
end
