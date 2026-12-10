require "sqlite3/constants"

module SQLite3
  class Exception < ::StandardError
    # A convenience for accessing the error code for this exception.
    attr_reader :code

    # The extended result code reported by SQLite for the failure, when the
    # native layer could determine it. Unlike #code, this always carries the
    # detailed cause (for example 517 for SQLITE_BUSY_SNAPSHOT) even when the
    # connection did not enable extended result codes.
    attr_reader :extended_code

    # If the error is associated with a SQL query, this is the query
    attr_reader :sql

    # If the error is associated with a particular offset in a SQL query, this is the non-negative
    # offset. If the offset is not available, this will be -1.
    attr_reader :sql_offset

    def message
      [super, sql_error].compact.join(":\n")
    end

    private def sql_error
      return nil unless @sql
      return @sql.chomp unless @sql_offset >= 0

      offset = @sql_offset
      sql.lines.flat_map do |line|
        if offset >= 0 && line.length > offset
          blanks = " " * offset
          offset = -1
          [line.chomp, blanks + "^"]
        else
          offset -= line.length if offset
          line.chomp
        end
      end.join("\n")
    end
  end

  class SQLException < Exception; end

  class InternalException < Exception; end

  class PermissionException < Exception; end

  class AbortException < Exception; end

  # Raised for SQLITE_BUSY (primary code 5) and its waitable extended codes
  # such as SQLITE_BUSY_RECOVERY (261) and SQLITE_BUSY_TIMEOUT (773). The
  # database or a lock is temporarily held by another connection; the busy
  # handler / busy timeout is the intended recovery path, and retrying the
  # statement or transaction after the lock is released can succeed.
  class BusyException < Exception
    # Returns +true+ only for SQLITE_BUSY_SNAPSHOT, which is raised as the
    # dedicated BusySnapshotException subclass.
    def busy_snapshot?
      false
    end

    # Returns +true+ when waiting on the busy handler or retrying can make
    # progress. An expired read snapshot is the one busy condition that cannot
    # be waited out; see BusySnapshotException.
    def waitable_lock?
      !busy_snapshot?
    end

    # The primary result code (low eight bits) of the SQLite error.
    def primary_code
      code.is_a?(Integer) ? code & 0xff : code
    end
  end

  # Raised for the extended code SQLITE_BUSY_SNAPSHOT (517), which only occurs
  # in WAL mode. The connection holds an open read transaction whose snapshot
  # is no longer the latest committed snapshot because another connection wrote
  # (or a checkpoint advanced the WAL) after the read transaction started.
  #
  # This condition is reported immediately and does not invoke the busy
  # handler: waiting for the write lock cannot upgrade a transaction whose
  # snapshot has expired. The only correct recovery is to roll the read
  # transaction back and start a new transaction so it acquires a fresh
  # snapshot, then re-apply the intended write with a stable idempotency key.
  #
  # Because it is a subclass of BusyException, existing
  # <tt>rescue SQLite3::BusyException</tt> handlers still catch it; rescue this
  # class first to choose the restart strategy. Database#transaction_with_retry
  # implements the restart-and-retry loop.
  class BusySnapshotException < BusyException
    def busy_snapshot?
      true
    end

    def waitable_lock?
      false
    end

    # The precise extended code (517), even when extended result codes were not
    # enabled on the connection and the generic +code+ would be the primary 5.
    def code
      extended_code.is_a?(Integer) && extended_code > 0 ? extended_code : super
    end
  end

  class LockedException < Exception; end

  class MemoryException < Exception; end

  class ReadOnlyException < Exception; end

  class InterruptException < Exception; end

  class IOException < Exception; end

  class CorruptException < Exception; end

  class NotFoundException < Exception; end

  class FullException < Exception; end

  class CantOpenException < Exception; end

  class ProtocolException < Exception; end

  class EmptyException < Exception; end

  class SchemaChangedException < Exception; end

  class TooBigException < Exception; end

  class ConstraintException < Exception; end

  class MismatchException < Exception; end

  class MisuseException < Exception; end

  class UnsupportedException < Exception; end

  class AuthorizationException < Exception; end

  class FormatException < Exception; end

  class RangeException < Exception; end

  class NotADatabaseException < Exception; end
end
