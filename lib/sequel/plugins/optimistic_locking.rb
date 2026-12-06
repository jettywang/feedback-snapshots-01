# frozen-string-literal: true

module Sequel
  module Plugins
    # This plugin implements a simple database-independent locking mechanism
    # to ensure that concurrent updates do not override changes. This is
    # best implemented by a code example:
    # 
    #   class Person < Sequel::Model
    #     plugin :optimistic_locking
    #   end
    #   p1 = Person[1]
    #   p2 = Person[1]
    #   p1.update(name: 'Jim') # works
    #   p2.update(name: 'Bob') # raises Sequel::NoExistingObject
    #
    # In order for this plugin to work, you need to make sure that the database
    # table has a +lock_version+ column that defaults to 0. To change the column
    # used, provide a +:lock_column+ option when loading the plugin:
    #
    #     plugin :optimistic_locking, lock_column: :version
    #
    # By default, the plugin allows using the lock column setter method to
    # either increase or decrease the lock column value. To prevent increases,
    # which could potentially be used to skip an update when it update should
    # be made, you can use the +:prevent_increase+ plugin option:
    #
    #     plugin :optimistic_locking, prevent_increase: true
    #
    # In cases where two parties edit disjoint sets of columns of the same
    # record (such as a customer service configuration both sides maintain),
    # a conflict does not have to be fatal. The +:conflict_retries+ plugin
    # option enables a bounded number of retries after an optimistic locking
    # conflict:
    #
    #     plugin :optimistic_locking, conflict_retries: 1
    #
    # On a conflict, the record is refreshed to read the correct version, and
    # the original input is only applied if the columns changed by the
    # concurrent edit do not intersect the columns the original input
    # modifies. If the edits overlap, or the lock version changed again
    # before the retried update is committed, the usual
    # Sequel::Plugins::OptimisticLocking::Error is raised. Retries are
    # bounded by the +:conflict_retries+ value; they are never attempted
    # indefinitely. Without this option (or with a value of 0), behavior is
    # unchanged and conflicts raise immediately.
    #
    # An additional +:conflict_retry_guard+ option accepts a callable that is
    # invoked with the refreshed instance and the columns changed by the
    # concurrent edit before a retry is attempted. This can enforce
    # application rules, such as an approval still covering the record or
    # the record's ownership being unchanged. If the callable returns a
    # falsey value, the retry is aborted and the conflict error is raised:
    #
    #     plugin :optimistic_locking, conflict_retries: 1,
    #       conflict_retry_guard: lambda{|obj, other_changed| obj.approval_status == 'approved'}
    #
    # This plugin relies on the instance_filters plugin.
    module OptimisticLocking
      # Exception class raised when trying to update or destroy a stale object.
      Error = Sequel::NoExistingObject

      def self.apply(model, opts=OPTS)
        model.plugin(:optimistic_locking_base)
      end

      # Set the lock column
      def self.configure(model, opts=OPTS)
        model.lock_column = opts[:lock_column] || model.lock_column || :lock_version
        # SEQUEL6: Make prevent_increase true by default
        model.send(:prevent_lock_column_increase!) if opts[:prevent_increase]
        model.optimistic_locking_conflict_retries = opts[:conflict_retries] || model.optimistic_locking_conflict_retries || 0
        model.optimistic_locking_conflict_retry_guard = opts[:conflict_retry_guard] || model.optimistic_locking_conflict_retry_guard
      end

      module ClassMethods
        # The maximum number of times an update is retried after an
        # optimistic locking conflict. 0 (the default) disables retries.
        attr_accessor :optimistic_locking_conflict_retries

        # A callable evaluated with the refreshed instance and the columns
        # changed by the concurrent edit before a conflict retry is
        # attempted. A falsey return value aborts the retry.
        attr_accessor :optimistic_locking_conflict_retry_guard

        Plugins.inherited_instance_variables(self, :@optimistic_locking_conflict_retries=>nil, :@optimistic_locking_conflict_retry_guard=>nil)
      end

      module InstanceMethods
        # Snapshot the values loaded from the database, so a conflict retry
        # can tell which columns a concurrent edit changed.
        def initialize_from_db(values)
          @optimistic_locking_base_values = values.dup
          super
        end

        private

        # Only update the row if it has the same lock version, and increment the
        # lock version. If conflict retries are enabled, refresh the record on
        # conflict and retry the original input when it does not overlap the
        # concurrent edit, at most the configured number of times.
        def _update_columns(columns)
          lc = model.lock_column
          retries = model.optimistic_locking_conflict_retries || 0
          attempts = 0
          begin
            lcv = get_column_value(lc)
            new_lcv = columns[lc] = lcv + 1
            super
            set_column_value("#{lc}=", nil)
            set_column_value("#{lc}=", new_lcv)
            changed_columns.delete(lc)
            @optimistic_locking_base_values = @values.dup
            nil
          rescue Sequel::NoExistingObject
            attempts += 1
            raise if attempts > retries
            columns = _optimistic_locking_retry_columns(columns)
            retry
          end
        end

        # Refresh the receiver to read the correct version after a conflict,
        # and return the columns to retry with if the original input does not
        # overlap the columns changed by the concurrent edit and the conflict
        # retry guard (if any) allows the retry. Raises
        # Sequel::NoExistingObject if the retry is not allowed.
        def _optimistic_locking_retry_columns(columns)
          lc = model.lock_column
          input = columns.reject{|k,| k == lc}
          base = @optimistic_locking_base_values
          unless base
            raise Sequel::NoExistingObject, "optimistic locking conflict cannot be retried without a known base version"
          end
          refresh
          lock_column_instance_filter
          other_changed = @values.keys.select{|k| k != lc && (!base.key?(k) || base[k] != @values[k])}
          overlap = input.keys & other_changed
          unless overlap.empty?
            raise Sequel::NoExistingObject, "optimistic locking conflict on column(s) modified by a concurrent edit: #{overlap.join(', ')}"
          end
          if (guard = model.optimistic_locking_conflict_retry_guard) && !guard.call(self, other_changed)
            raise Sequel::NoExistingObject, "optimistic locking conflict retry rejected by conflict retry guard"
          end
          input.each{|k, v| @values[k] = v}
          input
        end

        # Snapshot the values after refreshing, so a conflict retry can tell
        # which columns a concurrent edit changed.
        def _refresh_set_values(h)
          @optimistic_locking_base_values = h.dup
          super
        end

        # Snapshot the values after inserting, so a conflict retry can tell
        # which columns a concurrent edit changed.
        def _save_set_values(h)
          @optimistic_locking_base_values = h.dup
          super
        end
      end
    end
  end
end
