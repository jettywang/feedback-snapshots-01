# frozen_string_literal: true

# A minimal, real SQLite database for specs, driven through Fiddle against
# the system libsqlite3 (the sqlite3 gem is not available in the pinned
# bundle).  It implements just enough of Sequel's adapter surface to run
# real, in-memory SQL: DDL, DML, selects, transactions, schema parsing and
# bound literals.  Every executed statement is counted so specs can assert
# on the number of round trips without stubbing any result sets.

require "sequel"
require "sequel/adapters/utils/unmodified_identifiers"
Sequel.extension :identifier_mangling
Sequel::Database.send(:include, Sequel::IdentifierMangling::DatabaseMethods)
Sequel::Dataset.send(:include, Sequel::IdentifierMangling::DatasetMethods)

begin
  require "fiddle"
  require "fiddle/import"
rescue LoadError
  # Fiddle is not available through the active gem activation list; the
  # loader below resolves it directly from the system gem paths.
end

# Ruby 4.0 moved Fiddle out of the default gems and the pinned test bundle
# does not include it, so under Bundler the ordinary `require "fiddle"` is
# intercepted and fails.  Load the system Fiddle gem straight from its
# installed paths: the native bundle first, then the Ruby support files in
# the same order fiddle.rb uses, with Fiddle::Types promoted to the
# top-level TYPE_* constants.  On older Rubies where Fiddle is a default
# gem, the plain requires above already succeeded and this is a no-op.
module FiddleSQLite
  module Loader
    def self.ensure_fiddle!
      return if defined?(@loaded)
      @loaded = true
      return if defined?(::Fiddle) && ::Fiddle.const_defined?(:TYPE_VOIDP) && ::Fiddle.respond_to?(:dlopen)

      root = Gem.default_dir
      gem_dir = Dir.glob(File.join(root, "gems", "fiddle-*")).max
      bundle = Dir.glob(File.join(root, "extensions", "**", "fiddle-*", "fiddle.bundle")).max
      raise LoadError, "could not locate a system Fiddle gem under #{root}" unless gem_dir && bundle

      lib = File.join(gem_dir, "lib")
      require_relative bundle
      $LOADED_FEATURES << File.join(lib, "fiddle.so")
      $LOADED_FEATURES << File.join(lib, "fiddle.rb")
      $LOAD_PATH.unshift(lib)

      ::Fiddle::Types.constants.each do |type|
        ::Fiddle.const_set("TYPE_#{type}", ::Fiddle::Types.const_get(type)) unless ::Fiddle.const_defined?("TYPE_#{type}")
      end

      %w[
        fiddle/version fiddle/closure fiddle/function
        fiddle/value fiddle/pack fiddle/types fiddle/cparser
        fiddle/struct fiddle/import
      ].each { |feature| require_relative File.join(lib, "#{feature}.rb") }

      unless ::Fiddle.respond_to?(:dlopen)
        ::Fiddle.module_eval { def self.dlopen(library); ::Fiddle::Handle.new(library); end }
      end

      unless ::Fiddle.respond_to?(:last_error=)
        ::Fiddle.module_eval do
          def self.last_error
            Thread.current[:__FIDDLE_LAST_ERROR__]
          end

          def self.last_error=(error)
            Thread.current[:__DL2_LAST_ERROR__] = error
            Thread.current[:__FIDDLE_LAST_ERROR__] = error
          end
        end
      end
    end
  end
end

FiddleSQLite::Loader.ensure_fiddle!

module FiddleSQLite
  extend Fiddle::Importer

  dlload "/usr/lib/libsqlite3.dylib"

  OK = 0
  ROW = 100
  DONE = 101

  INTEGER = 1
  FLOAT = 2
  TEXT = 3
  BLOB = 4
  NULL = 5

  OPEN_READWRITE = 0x00000002
  OPEN_CREATE = 0x00000004
  OPEN_FULLMUTEX = 0x00010000
  TRANSIENT = Fiddle::Pointer.new(-1)

  typealias "sqlite3_destructor_type", "void*"

  extern "int sqlite3_open_v2(const char*, void**, int, const char*)"
  extern "int sqlite3_close_v2(void*)"
  extern "int sqlite3_prepare_v2(void*, const char*, int, void**, const char**)"
  extern "int sqlite3_step(void*)"
  extern "int sqlite3_reset(void*)"
  extern "int sqlite3_finalize(void*)"
  extern "int sqlite3_column_count(void*)"
  extern "const char* sqlite3_column_name(void*, int)"
  extern "const char* sqlite3_column_decltype(void*, int)"
  extern "int sqlite3_column_type(void*, int)"
  extern "long long sqlite3_column_int64(void*, int)"
  extern "double sqlite3_column_double(void*, int)"
  extern "const unsigned char* sqlite3_column_text(void*, int)"
  extern "int sqlite3_bind_int64(void*, int, long long)"
  extern "int sqlite3_bind_double(void*, int, double)"
  extern "int sqlite3_bind_text(void*, int, const char*, int, sqlite3_destructor_type)"
  extern "int sqlite3_bind_null(void*, int)"
  extern "long long sqlite3_last_insert_rowid(void*)"
  extern "int sqlite3_changes(void*)"
  extern "const char* sqlite3_errmsg(void*)"

  class Error < ::Sequel::DatabaseError; end

  # One open :memory: database, wrapping the raw sqlite3 pointer.
  class Connection
    attr_reader :handle

    def initialize
      handle_ptr = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP, Fiddle::RUBY_FREE)
      flags = OPEN_READWRITE | OPEN_CREATE | OPEN_FULLMUTEX
      rc = FiddleSQLite.sqlite3_open_v2(":memory:", handle_ptr, flags, nil)
      raise Error, "sqlite3_open failed (#{rc})" unless rc == OK
      @handle = handle_ptr.ptr
      @statements = []
    end

    def close
      @statements.each do |stmt|
        FiddleSQLite.sqlite3_finalize(stmt)
      rescue StandardError
        nil
      end
      @statements.clear
      FiddleSQLite.sqlite3_close_v2(@handle)
    end

    # Compile + run a statement.  Yields a row reader for each result row.
    def run(sql)
      stmt = prepare(sql)
      begin
        while (rc = FiddleSQLite.sqlite3_step(stmt)) == ROW
          yield Reader.new(stmt) if block_given?
        end
        unless rc == DONE
          raise Error, "sqlite3_step failed (#{rc}): #{error_message} for #{sql}"
        end
      ensure
        FiddleSQLite.sqlite3_finalize(stmt)
        @statements.delete(stmt)
      end
      nil
    end

    def execute_batch(sql)
      run(sql)
    end

    def last_insert_row_id
      FiddleSQLite.sqlite3_last_insert_rowid(@handle)
    end

    def changes
      FiddleSQLite.sqlite3_changes(@handle)
    end

    def error_message
      FiddleSQLite.sqlite3_errmsg(@handle).to_s
    end

    private

    def prepare(sql)
      stmt_ptr = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP, Fiddle::RUBY_FREE)
      rc = FiddleSQLite.sqlite3_prepare_v2(@handle, sql, sql.bytesize, stmt_ptr, nil)
      unless rc == OK
        raise Error, "sqlite3_prepare failed (#{rc}): #{error_message} for #{sql}"
      end
      stmt = stmt_ptr.ptr
      @statements << stmt
      stmt
    end
  end

  # Reads column metadata and values off an active statement.
  class Reader
    def initialize(stmt)
      @stmt = stmt
      @count = FiddleSQLite.sqlite3_column_count(stmt)
    end

    def columns
      @count.times.map { |i| FiddleSQLite.sqlite3_column_name(@stmt, i).to_s }
    end

    def types
      @count.times.map { |i| FiddleSQLite.sqlite3_column_decltype(@stmt, i).to_s }
    end

    def to_hash
      row = {}
      columns.each_with_index do |name, i|
        row[name.to_sym] = value_at(i)
      end
      row
    end

    private

    def value_at(i)
      case FiddleSQLite.sqlite3_column_type(@stmt, i)
      when INTEGER
        FiddleSQLite.sqlite3_column_int64(@stmt, i)
      when FLOAT
        FiddleSQLite.sqlite3_column_double(@stmt, i)
      when TEXT, BLOB
        FiddleSQLite.sqlite3_column_text(@stmt, i).to_s
      when NULL
        nil
      end
    end
  end

  class Database < Sequel::Database
    include Sequel::UnmodifiedIdentifiers::DatabaseMethods
    set_adapter_scheme :fiddle_sqlite

    # Number of statements executed against this database since the last
    # reset.  Each statement step counts once, including DDL/DML.
    attr_reader :query_count

    # Match the real sqlite adapter, which stores booleans as 1/0 by default.
    attr_accessor :integer_booleans

    def adapter_initialize
      @query_count = 0
      @query_mutex = Mutex.new
      @integer_booleans = @opts.has_key?(:integer_booleans) ? typecast_value_boolean(@opts[:integer_booleans]) : true
      @quote_identifiers = false
      @identifier_input_method = nil
      @identifier_output_method = nil
      reset_default_dataset
    end

    # Keep identifiers unquoted, like the real sqlite adapter's default
    # unmodified identifiers; SQLite folds unquoted names to lower case.
    def quote_identifiers_default
      false
    end

    def identifier_input_method_default
      nil
    end

    def identifier_output_method_default
      nil
    end

    def reset_query_count
      @query_mutex.synchronize { @query_count = 0 }
    end

    def database_type
      :sqlite
    end

    def connect(_server)
      Connection.new
    end

    def disconnect_connection(conn)
      conn.close
    end

    def execute(sql, _opts = OPTS, &block)
      synchronize do |conn|
        log_connection_yield(sql, conn) do
          count_query
          conn.run(sql, &block)
        end
      end
    end

    def execute_dui(sql, _opts = OPTS)
      synchronize do |conn|
        log_connection_yield(sql, conn) do
          count_query
          conn.run(sql)
          conn.changes
        end
      end
    end

    def execute_insert(sql, _opts = OPTS)
      synchronize do |conn|
        log_connection_yield(sql, conn) do
          count_query
          conn.run(sql)
          conn.last_insert_row_id
        end
      end
    end

    def execute_ddl(sql, opts = OPTS, &block)
      execute(sql, opts, &block)
    end

    def dataset_class_default
      Dataset
    end

    def supports_savepoints?
      true
    end

    private

    def count_query
      @query_mutex.synchronize { @query_count += 1 }
    end

    def begin_transaction(conn, _opts)
      log_connection_yield("BEGIN", conn) do
        count_query
        conn.run("BEGIN")
      end
    end

    def commit_transaction(conn, _opts)
      log_connection_yield("COMMIT", conn) do
        count_query
        conn.run("COMMIT")
      end
    end

    def rollback_transaction(conn, _opts)
      log_connection_yield("ROLLBACK", conn) do
        count_query
        conn.run("ROLLBACK")
      end
    end

    def schema_parse_table(table_name, _opts)
      m = input_identifier_meth
      metadata_dataset.with_sql("PRAGMA table_info(?)", m.call(table_name)).map do |row|
        db_type = row[:type].to_s
        [
          output_identifier_meth.call(row[:name]),
          {
            :allow_null => row[:notnull].to_i.zero?,
            :default => row[:dflt_value],
            :primary_key => row[:pk].to_i > 0,
            :db_type => db_type,
            :type => schema_column_type(db_type),
            :ruby_default => nil
          }
        ]
      end
    end
  end

  class Dataset < Sequel::Dataset
    include Sequel::UnmodifiedIdentifiers::DatasetMethods

    # SQLite folds unquoted identifiers to lower case, and this adapter keeps
    # identifiers unquoted.
    def folds_unquoted_identifiers_to_uppercase?
      false
    end

    def quote_identifiers?
      @opts.fetch(:quote_identifiers, db.quote_identifiers?)
    end

    def identifier_input_method
      @opts.fetch(:identifier_input_method, nil)
    end

    def identifier_output_method
      @opts.fetch(:identifier_output_method, nil)
    end

    def supports_window_functions?
      true
    end

    def literal_true
      db.integer_booleans ? "1" : "'t'"
    end

    def literal_false
      db.integer_booleans ? "0" : "'f'"
    end

    def fetch_rows(sql)
      execute(sql) do |reader|
        cols = reader.columns
        self.columns = cols.map { |c| output_identifier(c) }
        values = reader.to_hash
        row = {}
        cols.each do |col|
          row[output_identifier(col)] = values[col.to_sym]
        end
        yield row
      end
      self
    end
  end
end

# Convenience constructor mirroring Sequel.sqlite.
module Sequel
  def self.fiddle_sqlite(opts = OPTS)
    FiddleSQLite::Database.connect(
      opts.merge(
        :adapter_class => FiddleSQLite::Database,
        :test => false,
        :single_threaded => true,
        :quote_identifiers => false,
        :identifier_input_method => nil,
        :identifier_output_method => nil
      )
    )
  end
end
