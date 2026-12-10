# frozen-string-literal: true
#
# The sqlite_collation extension adds support for safely changing the
# collating sequences (collations) used by an SQLite database.  SQLite stores
# the order of every index that uses a collation inside the index itself.  If
# the rules of a collation are changed, or a collation becomes unavailable,
# existing indexes keep using the old ordering, so ORDER BY and uniqueness
# checks can disagree about which values are equal until the indexes are
# rebuilt with REINDEX.
#
# To load the extension:
#
#   Sequel.extension :sqlite_collation
#
# Then enable it for an SQLite database:
#
#   DB.extension :sqlite_collation
#
# The extension keeps track of the collations registered through
# Database#register_collation, applies them to every connection in the pool
# (including connections opened later), and provides methods for the
# cutover workflow:
#
#   # Rebuild every index so ordering and uniqueness use the current
#   # collations.  Accepts an optional table, index, or collation name.
#   DB.reindex
#   DB.reindex(table: :items)
#
#   # Cheap check that all indexes are backed by a collation that is
#   # registered on the current connection.  The result is cached until the
#   # registered collations change or an index is rebuilt, so it can be
#   # polled from a health check without adding overhead to regular queries.
#   DB.indexes_consistent?
#
#   # Full check, which also detects a collation whose comparison rules have
#   # changed while keeping the same name.  Runs PRAGMA integrity_check.
#   DB.indexes_consistent?(full: true)
#
# Related module: Sequel::SQLite::Collation

module Sequel
  module SQLite
    module Collation
      # Error raised when an index references a collation that is not
      # registered on the connection, or when an index is not ordered
      # according to the currently registered collations.
      class InconsistentIndexError < Sequel::Error
      end

      # Raise an InconsistentIndexError unless all indexes are consistent
      # with the currently registered collations.  See #indexes_consistent?
      # for the supported options.
      def assert_indexes_consistent!(**opts)
        unless indexes_consistent?(**opts)
          raise InconsistentIndexError, "SQLite indexes are not consistent with the registered collations, run Database#reindex"
        end
      end

      # Whether all indexes are ordered using collations that are available
      # and consistent with the current connection.
      #
      # Options:
      # :table :: Only check the indexes of the given table.  Views are not
      #           supported and raise an Error, since an index whose
      #           collation has been adjusted but not rebuilt must not be
      #           reported as available.
      # :full :: Run PRAGMA integrity_check in addition to the collation
      #          availability check.  This is the only way to detect a
      #          collation whose comparison rules have changed while keeping
      #          the same name, but it scans the whole database and is not
      #          cached.
      # :server :: Use the given shard.
      def indexes_consistent?(table: nil, full: false, server: nil)
        if full
          return false unless collation_indexes_consistent?(table, server)
          integrity_check_ok?(table, server)
        else
          synchronize(server) do
            @collation_index_consistency ||= {}
            key = table ? input_identifier_meth.call(table) : nil
            # Only healthy results are cached.  Reading the metadata of an
            # index with an unregistered collation makes SQLite lazily
            # register a placeholder collation on the connection, so a failed
            # check must be recomputed rather than pinned into the cache.
            next @collation_index_consistency[key] if @collation_index_consistency.key?(key)
            result = collation_indexes_consistent?(table, server)
            @collation_index_consistency[key] = true if result
            result
          end
        end
      end

      # Register a custom collation on every connection of the pool.  The
      # comparator must respond to +compare+, taking two strings and
      # returning an integer less than, equal to, or greater than zero.  A
      # block can be given instead of a comparator object.
      #
      # After changing the rules of an existing collation, call #reindex so
      # that stored indexes are rebuilt with the new rules.
      def register_collation(name, comparator=nil, &block)
        comparator ||= block
        if comparator.nil?
          raise Error, "must provide a comparator object or block to register_collation"
        end
        comparator = CollationComparator.new(comparator) unless comparator.respond_to?(:compare)

        (@collation_registry ||= {})[name.to_s] = comparator
        clear_collation_consistency_cache

        pool.all_connections do |conn|
          conn.collation(name.to_s, comparator) if conn.respond_to?(:collation)
        end
        nil
      end

      # Rebuild indexes using REINDEX so that they use the currently
      # registered collations.  With no arguments, every index in the
      # database is rebuilt.
      #
      # Options:
      # :table :: Rebuild the indexes of the given table.
      # :index :: Rebuild the given index.  This is resolved through the
      #           table that owns the index, since recent SQLite versions
      #           only accept table and collation names in REINDEX.
      # :collation :: Rebuild all indexes using the given collation.
      # :server :: Execute on the given shard.
      def reindex(table: nil, index: nil, collation: nil, server: nil)
        target = reindex_target(table: table, index: index, collation: collation, server: server)
        execute_ddl(target ? "REINDEX #{target}" : "REINDEX", server: server)
        clear_collation_consistency_cache
        nil
      end

      # Reopen the database after a collation cutover: rebuild every index
      # with the registered collations and verify the result before the
      # database is reported as usable.  Raises InconsistentIndexError if
      # the rebuilt indexes still do not match the registered collations.
      # Returns nil when the database is consistent and ready to serve.
      #
      # Options:
      # :full :: Also run PRAGMA integrity_check after rebuilding.  This
      #          detects every form of index corruption but can be slow for
      #          large databases that use Ruby-based collations, whose
      #          comparison callbacks run for every indexed row.  The
      #          default only verifies collation availability, which stays
      #          proportional to the number of indexes rather than rows.
      # :server :: Execute on the given shard.
      def reindex_for_collation_change!(full: false, server: nil)
        reindex(server: server)
        assert_indexes_consistent!(full: full, server: server)
        nil
      end

      # Apply registered collations when the extension is enabled on a
      # database whose connections are already open, and ensure connections
      # opened later receive them as well.
      def self.extended(db)
        db.instance_variable_set(:@collation_registry, {})
        db.singleton_class.prepend(ConnectionSetup) unless db.singleton_class.include?(ConnectionSetup)
        db.pool.all_connections do |conn|
          db.send(:setup_registered_collations, conn)
        end
      end

      # Warm the consistency cache before freezing so the cached health
      # result remains readable on a frozen database.
      def freeze
        indexes_consistent?
        @collation_index_consistency.freeze
        @collation_registry.freeze
        super
      end

      # Prepended into the database singleton so connections opened after
      # the extension is enabled receive every registered collation.
      module ConnectionSetup
        private

        def connect(server)
          conn = super
          setup_registered_collations(conn)
          conn
        end
      end

      private

      # Wrap a callable object in an object exposing the compare method
      # expected by the sqlite3 driver.
      class CollationComparator
        def initialize(callable)
          @callable = callable
        end

        def compare(a, b)
          @callable.call(a, b)
        end
      end

      # Drop cached consistency results, used after collations are registered
      # or indexes rebuilt.
      def clear_collation_consistency_cache
        @collation_index_consistency = nil
      end

      # Apply all collations registered through the extension to a connection.
      def setup_registered_collations(conn)
        return unless conn.respond_to?(:collation)
        (@collation_registry ||= {}).each do |name, comparator|
          conn.collation(name, comparator)
        end
      end

      # Resolve the supported reindex options to an identifier that SQLite
      # accepts in a REINDEX statement.
      def reindex_target(table: nil, index: nil, collation: nil, server: nil)
        if collation
          if table || index
            raise Error, "cannot specify :collation together with :table or :index to reindex"
          end
          return quote_identifier(collation)
        end

        if index
          if table
            raise Error, "cannot specify both :table and :index to reindex"
          end
          return quote_identifier(index_owner_table(index, server))
        end

        table ? quote_identifier(table) : nil
      end

      # Return the table owning the given index.
      def index_owner_table(index, server)
        name = input_identifier_meth.call(index)
        row = metadata_dataset.server(server).
          from(:sqlite_master).
          where(type: 'index', name: name).
          select(:tbl_name).
          first
        unless row
          raise Error, "index #{index.inspect} does not exist"
        end
        row[:tbl_name]
      end

      # Check that every collation referenced by a table or index DDL is
      # registered on a connection.  The required names are parsed from
      # sqlite_master SQL text rather than PRAGMA index_list/index_xinfo,
      # because those pragmas make SQLite lazily register a placeholder for a
      # missing collation, which would make a later check report the index as
      # healthy on the same connection.  File databases use a throwaway
      # connection so probing never pollutes the connections used by the
      # application; in-memory databases fall back to a pooled connection and
      # only cache successful results.
      def collation_indexes_consistent?(table, server)
        check_indexed_table(table, server) if table
        if sqlite_memory_database?(server)
          registered = registered_collation_names(server)
          (required_collation_names(table, server) - registered).empty?
        else
          probe_collation_consistency(table && input_identifier_meth.call(table), server)
        end
      end

      # Open a short-lived SQLite connection and compare the collations the
      # schema requires against the collations the extension has registered.
      def probe_collation_consistency(table, server)
        path = server_opts(server)[:database].to_s
        ::SQLite3::Database.open(path) do |conn|
          apply_registered_collations(conn)
          registered = conn.execute("PRAGMA collation_list").map { |row| row[1].to_s.downcase }
          wanted = required_collation_names_sql(conn, table)
          (wanted - registered).empty?
        end
      end

      # Register every extension-managed collation on a probe connection.
      def apply_registered_collations(conn)
        (@collation_registry ||= {}).each do |name, comparator|
          conn.collation(name, comparator)
        end
      end

      # Whether the shard's database lives only in memory, in which case a
      # separate connection would see an empty database.
      def sqlite_memory_database?(server)
        database = server_opts(server)[:database]
        database.nil? || blank_object?(database) || database.to_s == ':memory:'
      end

      # Collation names referenced by schema DDL, using a pooled connection.
      def required_collation_names(table, server)
        ddl_rows(table, server).flat_map { |sql| collations_in_ddl(sql) }.uniq
      end

      # Collation names referenced by schema DDL on a probe connection.
      def required_collation_names_sql(conn, table)
        sql = String.new("SELECT sql FROM sqlite_master WHERE type IN ('table', 'index') AND sql IS NOT NULL")
        params = []
        if table
          sql << " AND tbl_name = ?"
          params << table
        end
        conn.execute(sql, params).map { |row| row[0] }.
          flat_map { |ddl| collations_in_ddl(ddl) }.uniq
      end

      # DDL statements of the objects covered by a consistency check.
      def ddl_rows(table, server)
        ds = metadata_dataset.server(server).
          from(:sqlite_master).
          where(type: %w[table index]).
          exclude(sql: nil)
        ds = ds.where(tbl_name: table) if table
        ds.map(:sql)
      end

      # Extract collation names from CREATE TABLE/CREATE INDEX SQL text,
      # handling quoted identifiers and SQLite's bracket quoting.
      def collations_in_ddl(sql)
        sql.to_s.scan(/COLLATE\s+(?:"([^"]+)"|`([^`]+)`|\[([^\]]+)\]|([A-Za-z_][A-Za-z0-9_]*))/i).
          map { |match| match.compact.first.downcase }
      end

      # Confirm the given object is a table, rejecting views so a partially
      # migrated view is never reported as available.
      def check_indexed_table(table, server)
        name = input_identifier_meth.call(table)
        type = metadata_dataset.server(server).
          from(:sqlite_master).
          where(name: name).
          get(:type)
        unless type == 'table'
          raise Error, "#{table.inspect} is #{type ? "a #{type}" : "not an existing table"}, only tables can be checked for index collation consistency"
        end
        name
      end

      # Collation names available on the current connection, lowercased
      # because SQLite matches collation names case-insensitively.
      def registered_collation_names(server)
        metadata_dataset.server(server).
          with_sql("PRAGMA collation_list").
          map { |row| row[:name].to_s.downcase }
      end

      # Run PRAGMA integrity_check, treating anything other than a single
      # "ok" row as inconsistent.
      def integrity_check_ok?(table, server)
        check_indexed_table(table, server) if table
        metadata_dataset.server(server).
          with_sql("PRAGMA integrity_check").
          map(:integrity_check) == ['ok']
      end
    end
  end

  Database.register_extension(:sqlite_collation) do |db|
    unless db.database_type == :sqlite
      raise Error, "sqlite_collation extension is only supported on SQLite databases"
    end
    db.extend(SQLite::Collation)
  end
end
