# frozen-string-literal: true

require 'securerandom'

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
    # This plugin relies on the instance_filters plugin.
    #
    # == Lock Generations
    #
    # When records are copied between independent databases (for example,
    # separate PostgreSQL shards during an online cutover), the copied row
    # keeps the same +lock_version+ value even though it is a different
    # logical generation of the record.  A +lock_version+ check alone cannot
    # tell these apart, so an update based on an object read before the
    # cutover can overwrite a newer generation with the same version number.
    #
    # To tie a write-back to the exact logical generation it was read from,
    # pass a +:lock_generation_column+ plugin option.  The column should
    # hold a stable identifier for the origin generation of the row (for
    # example, a UUID assigned when the row is created or copied):
    #
    #     plugin :optimistic_locking, lock_generation_column: :lock_generation
    #
    # With this option, an update or delete only succeeds if both the lock
    # version and the generation are unchanged.  A row whose version number
    # is equal but whose generation differs (a bare same-number row from an
    # independent database) will not be overwritten, and neither will a
    # late write-back from an object that read an older generation.  This
    # keeps the guarantee in place even when the object is routed to a
    # different shard between read and write.  To keep write-back latency
    # low, index the generation column (in addition to the lock column).
    #
    # Sequel detects the generation mismatch the same way as a stale
    # version: it raises Sequel::NoExistingObject.  The model's
    # +lock_generation_column+ class accessor returns the configured column
    # (or nil if generations are not used).
    #
    # New rows get a fresh generation automatically.  Rows copied or moved
    # between databases must get a fresh generation for each new authority
    # (see OptimisticLocking#regenerate_lock_generation!).  Objects that
    # have no known generation (for example, rows backfilled without one)
    # cannot be written back, because there is no way to prove they read
    # the current logical generation.
    module OptimisticLocking
      # Exception class raised when trying to update or destroy a stale object.
      Error = Sequel::NoExistingObject

      # The default column holding the logical generation of a record,
      # used if :lock_generation_column=>true is given.
      DEFAULT_LOCK_GENERATION_COLUMN = :lock_generation

      def self.apply(model, opts=OPTS)
        model.plugin(:optimistic_locking_base)
      end

      # Set the lock column and optional lock generation column
      def self.configure(model, opts=OPTS)
        model.lock_column = opts[:lock_column] || model.lock_column || :lock_version
        if opts.has_key?(:lock_generation_column)
          column = opts[:lock_generation_column]
          model.lock_generation_column = column == true ? DEFAULT_LOCK_GENERATION_COLUMN : column
          model.create_lock_generation = opts.fetch(:assign_lock_generation, true) if model.lock_generation_column
        end
        if opts.has_key?(:assign_lock_generation) && model.lock_generation_column
          model.create_lock_generation = opts[:assign_lock_generation]
        end
        # SEQUEL6: Make prevent_increase true by default
        model.send(:prevent_lock_column_increase!) if opts[:prevent_increase]
      end

      module ClassMethods
        Plugins.inherited_instance_variables(self, :@create_lock_generation=>nil)

        # Whether to assign a new random lock generation when inserting new
        # records (default: true if a lock generation column is configured).
        attr_accessor :create_lock_generation

        # Return the value to use as the lock generation for a newly created
        # record.  Override this to use a different generation scheme.
        def new_lock_generation
          SecureRandom.uuid
        end

        # Return a dataset where every row uses a fresh generation for the
        # copy, suitable for copying rows into an independent database or
        # shard.  The copy keeps the original lock version and business values,
        # but gets a new generation, so a later write-back based on an object
        # that read the source generation cannot match the copied row.  The
        # existing generation column is removed from the select, so the result
        # has a single row of columns that can be inserted directly.  All rows
        # from this dataset share the new generation; generations are compared
        # per row, so that is safe.
        #
        #   target[:items].insert(@model.dataset_with_new_lock_generation(source_dataset))
        def dataset_with_new_lock_generation(ds=self.dataset)
          column = lock_generation_column
          raise(Error, "#{self} does not use lock generations") unless column
          columns = db_schema.keys - [column] if db_schema
          columns ||= (ds.columns - [column] rescue nil)
          unless columns && !columns.empty?
            raise(Error, "#{self} does not know the table columns, cannot safely copy rows with a new lock generation")
          end
          ds.select(*columns).select_append(Sequel.cast(new_lock_generation, String).as(column))
        end

        # Assign fresh lock generations to all rows in the given dataset, for
        # rows already copied to the target without a distinct generation.
        # This is a bulk update and should be run while writes are quiesced.
        def regenerate_lock_generation(ds=self.dataset)
          column = lock_generation_column
          raise(Error, "#{self} does not use lock generations") unless column
          ds.update(column=>new_lock_generation)
        end
      end

      module InstanceMethods
        # A fresh generation for the records operation being performed.  See
        # OptimisticLocking for details.
        def regenerate_lock_generation!
          column = model.lock_generation_column
          raise(Error, "model #{model} does not use lock generations") unless column
          set_column_value("#{column}=", model.new_lock_generation)
          self
        end

        # Assign a lock generation to this object if it has none and
        # generation assignment is enabled.  Unlike #regenerate_lock_generation!,
        # this leaves an existing generation untouched, so it does not make a
        # stale object current.
        def ensure_lock_generation!
          column = model.lock_generation_column
          return self unless column && model.create_lock_generation
          if get_column_value(column).nil?
            set_column_value("#{column}=", model.new_lock_generation)
          end
          self
        end

        private

        # Assign a lock generation to new objects before validation, so it is
        # included in the insert and does not count as a business change.
        def before_validation
          ensure_lock_generation! if new?
          super
        end

        # Only update the row if it has the same lock version, and increment the
        # lock version.  If a lock generation column is configured, also only
        # update when the row still has the generation the object read.
        def _update_columns(columns)
          lc = model.lock_column
          lcv = get_column_value(lc)
          new_lcv = columns[lc] = lcv + 1
          super
          set_column_value("#{lc}=", nil)
          set_column_value("#{lc}=", new_lcv)
          changed_columns.delete(lc)
          nil
        end
      end
    end
  end
end
