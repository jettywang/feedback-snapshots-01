# frozen_string_literal: true

module Zip
  # PermissionRestore gives offline backup restorations a per-path
  # permission-restoration decision point.
  #
  # When a backup ZIP is restored, operations often approve applying the
  # archive's Unix permission bits only for a subset of paths (for example
  # an approved `bin/` directory), while every other path must keep the mode
  # it was written with. A PermissionRestore is handed to
  # {Zip::File#extract} or {Zip::File#extract_all} via the `permission_restore:`
  # keyword (a plain callable is accepted too and is wrapped automatically).
  #
  # For every extracted file or directory, and only after its bytes have been
  # written to disk, the decider callable receives a {Context} describing the
  # entry, the archive mode and the mode observed immediately after writing.
  # It returns a {Decision}:
  #
  # * `Decision.restore` (or `:restore` / `true`) -- apply the archive mode.
  #   The mode is chmod'ed and then read back with `File.stat`; a record is
  #   registered only when the observed mode matches the requested one.
  # * `Decision.keep` (or `:keep` / `false`) -- leave the written mode alone.
  # * `Decision.unconfirmed`, `nil`, or any unrecognised result -- the safe
  #   default: leave the written mode alone and record the state as
  #   unconfirmed.
  #
  # Errors raised by the decider, by the mode applier (by default
  # `File.chmod`) or by the read-back verification are captured on the
  # entry's {Record} as `:failed`; the file keeps whatever mode it has. The
  # batch is not aborted unless `raise_on_error: true` is given, so every
  # entry gets an auditable record that can be reconciled against the
  # archive and the real files afterwards.
  #
  # @example Approving an operations allow-list and auditing the result
  #   restore = Zip::PermissionRestore.new do |ctx|
  #     if ctx.name.start_with?('bin/') || ctx.name == 'conf/app.conf'
  #       Zip::PermissionRestore::Decision.restore('ops approved')
  #     else
  #       Zip::PermissionRestore::Decision.keep('not approved')
  #     end
  #   end
  #
  #   Zip::File.open('backup.zip') do |zip|
  #     zip.extract_all('/srv/restore', permission_restore: restore)
  #   end
  #
  #   restore.records.each do |record|
  #     puts [record.name, record.decision, record.status,
  #           format('%04o', record.actual_mode || 0)].join(' ')
  #   end
  class PermissionRestore
    # The decision handed to the policy for one entry, after the write.
    Context = Struct.new(
      :entry,         # the Zip::Entry being extracted
      :name,          # archive entry name, e.g. `bin/tool.sh`
      :path,          # absolute destination path on disk
      :ftype,         # `:file` or `:directory`
      :archive_mode,  # archive Unix mode bits (0o0000..0o7777), or nil
      :current_mode,  # mode observed right after writing, before any chmod
      keyword_init: true
    ) do
      # Archive mode rendered as four octal digits, or `----` when the entry
      # carries no Unix permission bits.
      def archive_mode_octal
        archive_mode ? format('%04o', archive_mode & 0o7777) : '----'
      end

      # Post-write mode rendered as four octal digits.
      def current_mode_octal
        format('%04o', current_mode & 0o7777)
      end
    end

    # A policy's verdict for one entry. Prefer the `.restore` / `.keep` /
    # `.unconfirmed` constructors; raw symbols and booleans are coerced by
    # {Decision.coerce}.
    Decision = Struct.new(:action, :reason, keyword_init: true)

    class Decision
      RESTORE     = :restore
      KEEP        = :keep
      UNCONFIRMED = :unconfirmed

      def self.restore(reason = nil)
        new(action: RESTORE, reason: reason)
      end

      def self.keep(reason = nil)
        new(action: KEEP, reason: reason)
      end

      def self.unconfirmed(reason = nil)
        new(action: UNCONFIRMED, reason: reason)
      end

      def restore?
        action == RESTORE
      end

      # Normalises a decider result into a Decision. Anything that is not an
      # explicit restore/keep is treated as unconfirmed, because an unverified
      # approval must never change a file's permissions.
      def self.coerce(result)
        case result
        when Decision
          result
        when Symbol
          case result
          when RESTORE
            restore
          when KEEP
            keep
          else
            unconfirmed("unknown decision #{result.inspect}")
          end
        when true
          restore
        when false
          keep
        when nil
          unconfirmed('decider returned no decision')
        else
          unconfirmed("unsupported decision #{result.inspect}")
        end
      end
    end

    # The auditable outcome of one entry. `status` is one of:
    # `:restored` (mode applied and verified), `:kept` (explicit keep),
    # `:unconfirmed` (no usable decision), `:uncontrolled` (the archive entry
    # has no usable mode), or `:failed` (decider/applier/verification error).
    Record = Struct.new(
      :name,            # archive entry name
      :path,            # absolute destination path
      :ftype,           # `:file` or `:directory`
      :archive_mode,    # mode bits read from the archive, or nil
      :requested_mode,  # sanitised mode handed to the applier
      :before_mode,     # mode observed immediately after the write
      :actual_mode,     # mode observed after the permission step
      :decision,        # normalised decision action
      :reason,          # human-readable reason from the decider/library
      :status,          # outcome status (see class docs)
      :verified,        # true only when a restore was read back and matched
      :changed,         # true when the verified mode differs from before
      :error,           # `ExceptionClass: message` for failures
      keyword_init: true
    ) do
      def restored?
        status == :restored
      end

      def failed?
        status == :failed
      end

      def preserved?
        %i[kept unconfirmed uncontrolled].include?(status)
      end

      # The final on-disk mode as four octal digits, or `----` if it could
      # not be observed.
      def actual_mode_octal
        actual_mode ? format('%04o', actual_mode & 0o7777) : '----'
      end

      # The archive mode as four octal digits, or `----`.
      def archive_mode_octal
        archive_mode ? format('%04o', archive_mode & 0o7777) : '----'
      end
    end

    # Builds a decider that implements an operations approval list.
    #
    # `approved_paths` are exact entry names (for example
    # `['conf/app.conf']`). `approved_prefixes` are directory prefixes matched
    # on a path boundary, so `['bin/']` approves `bin/` itself and
    # `bin/tool.sh` but not `bin-evil/tool.sh`.
    def self.approval_decider(approved_paths: [], approved_prefixes: [])
      paths    = Array(approved_paths).map(&:to_s)
      prefixes = Array(approved_prefixes).map do |prefix|
        prefix.to_s.end_with?('/') ? prefix.to_s : "#{prefix}/"
      end

      lambda do |context|
        name = context.name.to_s
        if paths.include?(name)
          Decision.restore("'#{name}' is explicitly approved")
        elsif (prefix = prefixes.find { |candidate| name.start_with?(candidate) })
          Decision.restore("'#{name}' is under approved prefix '#{prefix}'")
        else
          Decision.keep("'#{name}' is not on the approved permission list")
        end
      end
    end

    # @param decider [#call] callable receiving a {Context} and returning a
    #   {Decision}-compatible value. Ignored when a block is supplied.
    # @param applier [#call] optional callable invoked as
    #   `applier.call(path, mode)` to apply the approved mode. Defaults to
    #   `File.chmod`; inject a faulty applier to exercise the failure path.
    # @param raise_on_error [Boolean] re-raise after recording a failure
    #   instead of keeping the record and continuing the batch.
    def initialize(decider: nil, applier: nil, raise_on_error: false, &block)
      @decider          = block || decider
      @applier          = applier || ->(path, mode) { ::File.chmod(mode, path) }
      @raise_on_error   = raise_on_error
      @records          = []

      unless @decider.respond_to?(:call)
        raise ArgumentError, 'PermissionRestore requires a decider callable'
      end
    end

    # One {Record} per processed entry, in extraction order.
    attr_reader :records

    # Records whose approved mode was applied and verified on disk.
    def verified_records
      @records.select(&:restored?)
    end

    # Records for which the decision, application or verification failed.
    def failed_records
      @records.select(&:failed?)
    end

    # Records where the written mode was deliberately left in place.
    def preserved_records
      @records.select(&:preserved?)
    end

    # True when every entry reached a verified-restore or preserved outcome
    # and no failure was recorded.
    def completed_without_failures?
      failed_records.empty? && @records.all? { |record| record.restored? || record.preserved? }
    end

    # Invoked by {Zip::Entry} after an entry's content or directory has been
    # written. Returns the {Record} registered for the entry.
    def handle(entry, dest_path)
      before_mode = observe_mode(dest_path)
      context     = build_context(entry, dest_path, before_mode)
      record      = build_record(entry, dest_path, before_mode)

      begin
        decision = Decision.coerce(@decider.call(context))
        record.decision = decision.action
        record.reason   = decision.reason
        dispatch_decision(record, entry, dest_path, decision)
      rescue StandardError => error
        record.status      = :failed
        record.error       = "#{error.class}: #{error.message}"
        record.actual_mode = observe_mode_if_possible(dest_path)
        raise if @raise_on_error
      ensure
        @records << record
      end

      record
    end

    private

    def build_context(entry, dest_path, before_mode)
      Context.new(
        entry:        entry,
        name:         entry.name,
        path:         dest_path,
        ftype:        entry.ftype,
        archive_mode: entry.unix_perms,
        current_mode: before_mode
      )
    end

    def build_record(entry, dest_path, before_mode)
      Record.new(
        name:           entry.name,
        path:           dest_path,
        ftype:          entry.ftype,
        archive_mode:   entry.unix_perms,
        requested_mode: nil,
        before_mode:    before_mode,
        actual_mode:    before_mode,
        decision:       nil,
        reason:         nil,
        status:         nil,
        verified:       false,
        changed:        false,
        error:          nil
      )
    end

    def dispatch_decision(record, entry, dest_path, decision)
      case decision.action
      when Decision::RESTORE
        if entry.unix_perms.nil?
          mark_uncontrolled(record, dest_path)
        else
          apply_approved(record, entry, dest_path)
        end
      when Decision::KEEP
        record.status = :kept
        record.actual_mode = observe_mode(dest_path)
      else
        record.status = :unconfirmed
        record.actual_mode = observe_mode(dest_path)
      end
    end

    def mark_uncontrolled(record, dest_path)
      record.status = :uncontrolled
      record.reason = "#{record.reason}; archive entry carries no Unix permission bits"
      record.actual_mode = observe_mode(dest_path)
    end

    # Applies the approved mode and only marks the record verified after a
    # read-back stat confirms the bits landed.
    def apply_approved(record, entry, dest_path)
      requested = entry.unix_perms & unix_permissions_mask(entry)
      record.requested_mode = requested

      @applier.call(dest_path, requested)

      actual = observe_mode(dest_path)
      record.actual_mode = actual

      if (actual & 0o7777) == requested
        record.status   = :restored
        record.verified = true
        record.changed  = record.before_mode != actual
      else
        record.status = :failed
        record.error  = verification_mismatch_error(requested, actual)
      end
    end

    def verification_mismatch_error(requested, actual)
      "permission verification mismatch: requested #{format('%04o', requested)}, " \
        "observed #{format('%04o', actual & 0o7777)}"
    end

    # Mirrors Entry's own masking: setuid/setgid bits are dropped unless the
    # entry was explicitly configured to restore ownership metadata.
    def unix_permissions_mask(entry)
      entry.restore_ownership ? 0o7777 : 0o1777
    end

    def observe_mode(path)
      ::File.stat(path).mode & 0o7777
    end

    def observe_mode_if_possible(path)
      observe_mode(path)
    rescue StandardError
      nil
    end
  end
end
