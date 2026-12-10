# frozen-string-literal: true

require 'fiddle'
require 'json'
require 'securerandom'
require 'tmpdir'

module Sequel
  module SQLite
    # Base class for snapshot-pager failures.
    class SnapshotError < Sequel::Error
    end

    # Raised when the snapshot bridge cannot be loaded or used. The pager can
    # still provide one-snapshot consistency for a single process run, but it
    # cannot mint or reopen the cross-process view tokens used for recovery.
    class SnapshotBridgeUnavailable < SnapshotError
    end

    # Raised when the transaction view recorded in export progress can no
    # longer be reopened after a restart (the WAL frames holding the snapshot
    # were checkpointed and the WAL restarted). +last_confirmed+ identifies
    # the final page whose delivery was durably recorded. Callers must report
    # this terminal state instead of continuing from a freshly opened
    # snapshot.
    class SnapshotViewUnavailable < Sequel::Error
      attr_reader :run_id, :last_confirmed, :sqlite_code

      def initialize(message, run_id: nil, last_confirmed: nil, sqlite_code: nil)
        super(message)
        @run_id = run_id
        @last_confirmed = last_confirmed
        @sqlite_code = sqlite_code
      end
    end

    # Fiddle binding to a SQLite shared library that exports the snapshot
    # API. The sqlite3 Ruby gem does not bind sqlite3_snapshot_get/open and
    # hides the symbols of the SQLite amalgamation it statically compiles,
    # so a small bridge library built from the amalgamation is loaded (see
    # vendor/sqlite-snapshot/build_bridge.sh).
    class SnapshotBridge
      SNAPSHOT_SIZE = 48
      OPEN_READWRITE_CREATE = 0x06
      SQLITE_OK = 0
      SQLITE_ROW = 100
      COLUMN_INTEGER = 1
      COLUMN_FLOAT = 2
      COLUMN_TEXT = 3
      COLUMN_BLOB = 4
      COLUMN_NULL = 5

      VOIDP = Fiddle::TYPE_VOIDP
      INT = Fiddle::TYPE_INT
      INT64 = Fiddle::TYPE_LONG_LONG
      SIZE_T = Fiddle::TYPE_SIZE_T
      DOUBLE = Fiddle::TYPE_DOUBLE

      # Candidate bridge libraries, in preference order.
      def self.default_path
        vendor = File.expand_path('../../../../vendor/sqlite-snapshot', __dir__)
        candidates = []
        candidates << ENV['SEQUEL_W38_SNAPSHOT_BRIDGE'] if ENV['SEQUEL_W38_SNAPSHOT_BRIDGE']
        candidates.concat([
          File.join(vendor, 'libw38sqlite.dylib'),
          File.join(vendor, 'libw38sqlite.so'),
          File.join(vendor, "libw38sqlite-#{RUBY_PLATFORM}.dylib"),
          File.join(vendor, "libw38sqlite-#{RUBY_PLATFORM}.so"),
          'libsqlite3.dylib',
          'libsqlite3.so.0',
          'libsqlite3.so'
        ])
        candidates.compact.find { |path| File.exist?(path) } || candidates.last
      end

      def initialize(path = nil)
        @path = path || self.class.default_path
        @functions = {}
        @handle = Fiddle::Handle.new(@path)
      rescue Fiddle::DLError => e
        raise SnapshotBridgeUnavailable, "unable to load SQLite snapshot bridge #{@path.inspect}: #{e.message}"
      end

      attr_reader :path, :handle

      def function(name, arguments, returns)
        @functions[name] ||= Fiddle::Function.new(@handle[name], arguments, returns)
      end

      def call(name, arguments, returns, *args)
        function(name, arguments, returns).call(*args)
      end

      # True when the loaded library actually implements the snapshot API
      # (some system SQLite builds export stub symbols that always fail).
      def functional?
        @functional ||= begin
          Dir.mktmpdir('w38-bridge-probe') do |dir|
            probe = File.join(dir, 'probe.db')
            reader = SnapshotReader.open(probe, bridge: self)
            begin
              reader.exec('PRAGMA journal_mode=WAL')
              reader.exec('CREATE TABLE probe(x)')
              reader.exec('INSERT INTO probe VALUES(1)')
              reader.mint_token_hex
              true
            rescue SnapshotError, SnapshotViewUnavailable, Fiddle::DLError
              false
            ensure
              reader.close
            end
          end
        end
      rescue StandardError
        false
      end
    end

    # A streaming, read-only SQLite connection driven through the bridge.
    # One instance owns the pinned snapshot for an entire export attempt.
    class SnapshotReader
      def self.open(database_path, bridge_path: nil, bridge: nil)
        new(bridge || SnapshotBridge.new(bridge_path), database_path)
      end

      def initialize(bridge, database_path)
        @bridge = bridge
        output = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP)
        rc = bridge.call('sqlite3_open_v2', [SnapshotBridge::VOIDP, SnapshotBridge::VOIDP, SnapshotBridge::INT, SnapshotBridge::VOIDP], SnapshotBridge::INT,
                         database_path, output, SnapshotBridge::OPEN_READWRITE_CREATE, nil)
        raise SnapshotError, "sqlite3_open_v2 failed (#{rc}) for #{database_path}" unless rc == SnapshotBridge::SQLITE_OK
        @db = output.ptr
        bridge.call('sqlite3_busy_timeout', [SnapshotBridge::VOIDP, SnapshotBridge::INT], SnapshotBridge::INT, @db, 10_000)
        @restore_buffer = nil
        b = SnapshotBridge
        @fn = {
          prepare: bridge.function('sqlite3_prepare_v2', [b::VOIDP, b::VOIDP, b::INT, b::VOIDP, b::VOIDP], b::INT),
          step: bridge.function('sqlite3_step', [b::VOIDP], b::INT),
          finalize: bridge.function('sqlite3_finalize', [b::VOIDP], b::INT),
          column_count: bridge.function('sqlite3_column_count', [b::VOIDP], b::INT),
          column_name: bridge.function('sqlite3_column_name', [b::VOIDP, b::INT], b::VOIDP),
          column_type: bridge.function('sqlite3_column_type', [b::VOIDP, b::INT], b::INT),
          column_int64: bridge.function('sqlite3_column_int64', [b::VOIDP, b::INT], b::INT64),
          column_double: bridge.function('sqlite3_column_double', [b::VOIDP, b::INT], b::DOUBLE),
          column_text: bridge.function('sqlite3_column_text', [b::VOIDP, b::INT], b::VOIDP),
          column_bytes: bridge.function('sqlite3_column_bytes', [b::VOIDP, b::INT], b::INT)
        }
      end

      attr_reader :db, :bridge

      def exec(sql)
        error_pointer = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP)
        rc = @bridge.call('sqlite3_exec',
                          [SnapshotBridge::VOIDP, SnapshotBridge::VOIDP, SnapshotBridge::VOIDP, SnapshotBridge::VOIDP, SnapshotBridge::VOIDP],
                          SnapshotBridge::INT, @db, sql, nil, nil, error_pointer)
        raise SnapshotError, "SQLite exec failed (#{rc}): #{error_message} -- #{sql}" unless rc == SnapshotBridge::SQLITE_OK
      end

      def error_message
        pointer = @bridge.call('sqlite3_errmsg', [SnapshotBridge::VOIDP], SnapshotBridge::VOIDP, @db)
        pointer.null? ? '' : pointer.to_s
      end

      def extended_code
        @bridge.call('sqlite3_extended_errcode', [SnapshotBridge::VOIDP], SnapshotBridge::INT, @db)
      end

      # Execute a SELECT and return its rows as an array of symbol-keyed
      # hashes. Only the current page is materialized.
      def fetch_rows(sql)
        statement_pointer = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP)
        tail_pointer = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP)
        rc = @fn[:prepare].call(@db, sql, -1, statement_pointer, tail_pointer)
        raise SnapshotError, "sqlite3_prepare_v2 failed (#{rc}): #{error_message} -- #{sql}" unless rc == SnapshotBridge::SQLITE_OK
        statement = statement_pointer.ptr
        begin
          column_count = @fn[:column_count].call(statement)
          names = column_count.times.map do |index|
            name_pointer = @fn[:column_name].call(statement, index)
            name_pointer.to_s.to_sym
          end
          rows = []
          while @fn[:step].call(statement) == SnapshotBridge::SQLITE_ROW
            row = {}
            names.each_with_index do |name, index|
              row[name] = read_column(statement, index)
            end
            rows << row
          end
          rows
        ensure
          @fn[:finalize].call(statement)
        end
      end

      # Capture the wal-index header that identifies the connection's current
      # read view. The caller must have committed at least one WAL frame first
      # (the export run row insert provides it). The connection stays inside
      # the resulting read transaction so subsequent page queries share it.
      def mint_token_hex
        exec('BEGIN')
        snapshot_pointer_slot = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP)
        rc = @bridge.call('sqlite3_snapshot_get',
                          [SnapshotBridge::VOIDP, SnapshotBridge::VOIDP, SnapshotBridge::VOIDP],
                          SnapshotBridge::INT, @db, 'main', snapshot_pointer_slot)
        raise SnapshotError, "sqlite3_snapshot_get failed (#{rc}): #{error_message}" unless rc == SnapshotBridge::SQLITE_OK
        snapshot = snapshot_pointer_slot.ptr
        token = snapshot.to_str(SnapshotBridge::SNAPSHOT_SIZE)
        @bridge.call('sqlite3_snapshot_free', [SnapshotBridge::VOIDP], SnapshotBridge::VOIDP, snapshot)
        token.unpack1('H*')
      end

      # Reopen the historical view named by a hex token. Raises
      # SnapshotViewUnavailable when the WAL no longer contains the snapshot.
      def reopen_token!(token_hex, run_id: nil, last_confirmed: nil)
        token = [token_hex].pack('H*')
        exec('BEGIN')
        # Prime the read transaction; sqlite3_snapshot_open then swaps the
        # connection onto the recorded snapshot.
        fetch_rows('SELECT 1')
        @restore_buffer = Fiddle::Pointer.malloc(SnapshotBridge::SNAPSHOT_SIZE)
        @bridge.call('memcpy',
                     [SnapshotBridge::VOIDP, SnapshotBridge::VOIDP, SnapshotBridge::SIZE_T],
                     SnapshotBridge::VOIDP, @restore_buffer, token, SnapshotBridge::SNAPSHOT_SIZE)
        rc = @bridge.call('sqlite3_snapshot_open',
                           [SnapshotBridge::VOIDP, SnapshotBridge::VOIDP, SnapshotBridge::VOIDP],
                           SnapshotBridge::INT, @db, 'main', @restore_buffer)
        return if rc == SnapshotBridge::SQLITE_OK
        code = extended_code
        raise SnapshotViewUnavailable.new(
          "recorded SQLite transaction view is no longer available (snapshot_open rc=#{rc}, extended=#{code})",
          run_id: run_id, last_confirmed: last_confirmed, sqlite_code: code
        )
      end

      def close
        @bridge.call('sqlite3_close_v2', [SnapshotBridge::VOIDP], SnapshotBridge::INT, @db) if @db
      rescue Fiddle::DLError
        nil
      ensure
        @db = nil
      end

      private

      def read_column(statement, index)
        type = @fn[:column_type].call(statement, index)
        case type
        when SnapshotBridge::COLUMN_INTEGER
          @fn[:column_int64].call(statement, index)
        when SnapshotBridge::COLUMN_FLOAT
          @fn[:column_double].call(statement, index)
        when SnapshotBridge::COLUMN_TEXT, SnapshotBridge::COLUMN_BLOB
          pointer = @fn[:column_text].call(statement, index)
          bytes = @fn[:column_bytes].call(statement, index)
          pointer.null? ? nil : pointer.to_str(bytes)
        when SnapshotBridge::COLUMN_NULL
          nil
        else
          nil
        end
      end
    end

    # Durable per-page progress. Every delivered page gets one row carrying
    # the cursor boundary, the business identities on the page and the
    # snapshot token of the transaction view the page was published from.
    class ProgressStore
      RUNS_TABLE = :sequel_w38_export_runs
      PAGES_TABLE = :sequel_w38_export_pages

      def initialize(db)
        @db = db
      end

      def create_tables!
        @db.create_table?(RUNS_TABLE) do
          String :run_id, primary_key: true
          String :source_table
          String :order_columns
          Integer :page_size
          String :token
          String :token_info
          String :status, null: false, default: 'active'
          Integer :pages_delivered, default: 0
          Integer :rows_delivered, default: 0
          Integer :last_page_seq
          String :last_cursor
          String :last_business_ids
          String :created_at
          String :updated_at
        end
        @db.create_table?(PAGES_TABLE) do
          primary_key :id
          String :run_id, null: false
          Integer :page_seq, null: false
          String :cursor_json
          String :business_ids_json
          Integer :row_count
          String :token
          String :status, null: false, default: 'delivered'
          String :delivered_at
          index [:run_id, :page_seq], unique: true, name: :sequel_w38_pages_run_seq
          index [:run_id], name: :sequel_w38_pages_run
        end
      end

      def create_run!(run_id, source_table, order_columns, page_size, timestamp)
        @db[RUNS_TABLE].insert(
          run_id: run_id, source_table: source_table, order_columns: order_columns,
          page_size: page_size, status: 'active', pages_delivered: 0, rows_delivered: 0,
          created_at: timestamp, updated_at: timestamp
        )
      end

      def attach_token!(run_id, token, token_info, timestamp)
        @db[RUNS_TABLE].where(run_id: run_id).update(token: token, token_info: token_info, updated_at: timestamp)
      end

      def get_run(run_id)
        @db[RUNS_TABLE].where(run_id: run_id).first
      end

      def latest_run_id
        row = @db[RUNS_TABLE].order(Sequel.desc(:created_at), Sequel.desc(:run_id)).first
        row && row[:run_id]
      end

      def last_page(run_id)
        @db[PAGES_TABLE].where(run_id: run_id).order(Sequel.desc(:page_seq)).first
      end

      def record_page!(run_id, page_seq, cursor, business_ids, row_count, token, timestamp)
        @db[PAGES_TABLE].insert(
          run_id: run_id, page_seq: page_seq, cursor_json: JSON.generate(cursor),
          business_ids_json: JSON.generate(business_ids), row_count: row_count,
          token: token, status: 'delivered', delivered_at: timestamp
        )
      end

      def advance_run!(run_id, page_seq, cursor, business_ids, row_count, timestamp)
        @db[RUNS_TABLE].where(run_id: run_id).update(
          pages_delivered: page_seq, last_page_seq: page_seq,
          last_cursor: JSON.generate(cursor), last_business_ids: JSON.generate(business_ids),
          rows_delivered: Sequel[:rows_delivered] + row_count, updated_at: timestamp
        )
      end

      def mark_status!(run_id, status, timestamp)
        @db[RUNS_TABLE].where(run_id: run_id).update(status: status, updated_at: timestamp)
      end

      def health(run_id: nil)
        run_id ||= latest_run_id
        run = run_id && get_run(run_id)
        page_count = run_id ? @db[PAGES_TABLE].where(run_id: run_id).count : 0
        {
          status: run ? run[:status].to_sym : :unknown,
          run_id: run_id,
          pages_recorded: page_count,
          pages_delivered: run && run[:pages_delivered],
          rows_delivered: run && run[:rows_delivered],
          last_page_seq: run && run[:last_page_seq],
          token_present: !!(run && run[:token])
        }
      end
    end

    # Resumable, snapshot-bound paged delivery for SQLite history tables.
    #
    # A run keeps one SQLite read transaction (identified by the WAL
    # wal-index header token persisted on every progress row) for all of its
    # pages, so concurrent updates to the ordering columns cannot move rows
    # between pages. After a crash, +resume+ reopens the recorded view with
    # the snapshot API and continues at the last confirmed cursor; if the
    # view is gone it returns +:view_expired+ with the last confirmed
    # position instead of silently switching snapshots.
    class SnapshotPager
      Page = Struct.new(:seq, :rows, :cursor, :identity_values, :token, keyword_init: true)
      Result = Struct.new(:status, :run_id, :pages_delivered, :rows_delivered, :token, :last_confirmed, :error, keyword_init: true)

      # +db+:: Sequel SQLite Database owning the progress tables.
      # +dataset+:: Dataset describing the source rows (filters/columns).
      # +order+:: Array of ordering column symbols; the last one must be a
      #           unique tie-breaker (typically the primary key).
      # +identity+:: Column whose values identify delivered business records
      #              in page manifests (defaults to the last order column).
      # +page_size+:: Rows per page.
      # +store+:: Optional custom ProgressStore.
      # +bridge_path+:: Explicit path to the snapshot bridge library.
      # +crash_after_page+:: Test hook: SIGKILL the process after durably
      #                      recording this page (used by recovery drills).
      def initialize(db, dataset:, order:, identity: nil, page_size: 500, store: nil,
                    bridge_path: nil, crash_after_page: nil, now: nil)
        raise ArgumentError, 'SnapshotPager requires a non-empty :order array' if order.nil? || Array(order).empty?
        @db = db
        @dataset = dataset
        @order = Array(order).map(&:to_sym)
        @identity = (identity || @order.last).to_sym
        @page_size = page_size.to_i
        @store = store || ProgressStore.new(db)
        @bridge_path = bridge_path
        @crash_after_page = crash_after_page
        @now = now || -> { Time.now.utc.iso8601(6) }
      end

      attr_reader :db, :dataset, :order, :identity, :page_size, :store

      # Start a new export run pinned to a fresh snapshot and deliver every
      # page through +publish+ (a callable receiving a Page). Progress is
      # committed per page after the publish call returns.
      def run(run_id = nil, &publish)
        run_id ||= "w38-#{Time.now.utc.strftime('%Y%m%d%H%M%S')}-#{SecureRandom.hex(4)}"
        @store.create_tables!
        ensure_wal_mode!
        timestamp = @now.call
        @store.create_run!(run_id, source_table, @order.to_json, @page_size, timestamp)
        reader = open_reader
        begin
          token = reader.mint_token_hex
          @store.attach_token!(run_id, token, token_info(token).to_json, @now.call)
          stats = deliver_pages(reader, run_id, first_seq: 1, cursor: nil, token: token, &publish)
          @store.mark_status!(run_id, 'complete', @now.call)
          Result.new(status: :complete, run_id: run_id, token: token, **stats)
        ensure
          reader.close
        end
      end

      # Resume a run after a restart. Returns a Result with status
      # :continued (remaining pages delivered), :complete (nothing left) or
      # :view_expired (recorded snapshot no longer reopenable; last_confirmed
      # carries the final durable position).
      def resume(run_id, &publish)
        @store.create_tables!
        ensure_wal_mode!
        run = @store.get_run(run_id)
        raise Sequel::Error, "unknown snapshot export run: #{run_id.inspect}" unless run
        if run[:status] == 'complete'
          return Result.new(status: :complete, run_id: run_id, token: run[:token],
                            pages_delivered: run[:pages_delivered] || 0,
                            rows_delivered: run[:rows_delivered] || 0)
        end

        last_page = @store.last_page(run_id)
        cursor = last_page ? JSON.parse(last_page[:cursor_json]) : nil
        first_seq = last_page ? last_page[:page_seq] + 1 : 1
        last_confirmed = last_page ? {
          run_id: run_id,
          page_seq: last_page[:page_seq],
          cursor: JSON.parse(last_page[:cursor_json]),
          business_ids: JSON.parse(last_page[:business_ids_json])
        } : nil

        reader = open_reader
        begin
          reader.reopen_token!(run[:token], run_id: run_id, last_confirmed: last_confirmed)
        rescue SnapshotViewUnavailable => e
          @store.mark_status!(run_id, 'view_expired', @now.call)
          reader.close
          return Result.new(status: :view_expired, run_id: run_id, token: run[:token],
                            last_confirmed: last_confirmed, error: e.message)
        end

        begin
          stats = deliver_pages(reader, run_id, first_seq: first_seq, cursor: cursor,
                                token: run[:token], &publish)
          @store.mark_status!(run_id, 'complete', @now.call)
          Result.new(status: :continued, run_id: run_id, token: run[:token],
                     last_confirmed: last_confirmed, **stats)
        ensure
          reader.close
        end
      end

      # Indexed health/progress lookup used by the health-page latency check.
      def health(run_id: nil)
        @store.health(run_id: run_id)
      end

      # Decode the 48-byte WalIndexHdr token for diagnostics and for the
      # progress record's view explanation.
      def token_info(token_hex)
        words = [token_hex].pack('H*').unpack('V12')
        {
          wal_index_version: words[0],
          change_counter: words[2],
          initialized: words[3] & 0xff,
          page_size: (words[3] >> 16) & 0xffff,
          mx_frame: words[4],
          db_pages: words[5],
          salt: [words[8], words[9]]
        }
      rescue ArgumentError
        { raw: token_hex }
      end

      private

      # Snapshot tokens and cross-process view reopening require WAL mode.
      # The journal mode is a persistent database property, so setting it
      # here is idempotent and harmless on databases already in WAL mode.
      def ensure_wal_mode!
        @db.run('PRAGMA journal_mode=WAL')
      end

      def open_reader
        database_path = @db.opts[:database]
        raise SnapshotBridgeUnavailable, 'SnapshotPager requires a file-based SQLite database' if database_path.nil? || database_path.to_s.empty? || database_path.to_s == ':memory:'
        SnapshotReader.open(File.expand_path(database_path.to_s), bridge_path: @bridge_path)
      end

      def source_table
        from = @dataset.opts[:from]
        source = from.is_a?(Array) ? from.first : from
        return nil if source.nil?
        source.respond_to?(:value) ? source.value.to_s : source.to_s
      end

      def deliver_pages(reader, run_id, first_seq:, cursor:, token:, &publish)
        raise ArgumentError, 'SnapshotPager#run/#resume require a delivery block' unless block_given?
        seq = first_seq
        pages = 0
        rows_total = 0
        loop do
          rows = reader.fetch_rows(page_sql(cursor))
          break if rows.empty?

          current_cursor = @order.map { |column| row_value(rows.last, column) }
          identity_values = rows.map { |row| row_value(row, @identity) }
          page = Page.new(seq: seq, rows: rows, cursor: current_cursor,
                          identity_values: identity_values, token: token)
          publish.call(page)

          timestamp = @now.call
          @store.record_page!(run_id, seq, current_cursor, identity_values, rows.size, token, timestamp)
          @store.advance_run!(run_id, seq, current_cursor, identity_values, rows.size, timestamp)

          if @crash_after_page && seq == @crash_after_page
            $stdout.flush
            $stderr.flush
            Process.kill('KILL', Process.pid)
          end

          pages += 1
          rows_total += rows.size
          break if rows.size < @page_size

          cursor = current_cursor
          seq += 1
        end
        { pages_delivered: pages, rows_delivered: rows_total }
      end

      def page_sql(cursor)
        # Pagination owns ORDER BY/LIMIT/OFFSET; preserve filters and columns
        # from the caller's dataset.
        dataset = @dataset.clone(order: nil, limit: nil, offset: nil)
        if cursor
          identifiers = @order.map { |column| @db.quote_identifier(column) }
          values = cursor.map { |value| @db.literal(value) }
          tuple = "(#{identifiers.join(', ')})"
          dataset = dataset.where(Sequel.lit("#{tuple} > (#{values.join(', ')})"))
        end
        dataset.order(*@order).limit(@page_size).sql
      end

      def row_value(row, column)
        row.fetch(column) { row[column.to_s] }
      end
    end
  end
end
