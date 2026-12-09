# frozen-string-literal: true

module Sequel
  module Plugins
    # Base for other optimistic locking plugins
    module OptimisticLockingBase
      # Load the instance_filters plugin into the model.
      def self.apply(model)
        model.plugin :instance_filters
      end

      module ClassMethods
        # The column holding the version of the lock
        attr_accessor :lock_column

        # The column holding the logical generation of the record, or nil
        # if the model does not use lock generations
        attr_accessor :lock_generation_column

        private

        # Prevent increasing the value of the lock column. If the lock column
        # has an existing value, do not allow setting a value that is higher
        # than it.
        def prevent_lock_column_increase!
          lc = lock_column
          define_method(:"#{lc}=") do |v|
            unless v && (lv = send(lc)) && v > lv
              super(v)
            end
          end
        end
        
        Plugins.inherited_instance_variables(self, :@lock_column=>nil, :@lock_generation_column=>nil)
      end
    
      module InstanceMethods
        # The generation value that was read from the database, used as the
        # filter value for updates and deletes even if the generation has
        # since been regenerated.  Returns nil if no generation was read.
        def lock_generation_from_database
          column = model.lock_generation_column
          @lock_generation_from_database[column] if column && @lock_generation_from_database
        end

        # Add the lock column instance filter to the object before destroying it.
        def before_destroy
          lock_column_instance_filter
          super
        end

        # Add the lock column instance filter to the object before updating it.
        def before_update
          lock_column_instance_filter
          super
        end

        # After a successful update, the generation written to the database is
        # the object's current generation.  Track that value so a subsequent
        # update matches the row that was just written.
        def after_update
          if column = model.lock_generation_column
            @lock_generation_from_database = {column=>get_column_value(column)}
          end
          super
        end

        # Remember the generation read from the database when loading, so
        # #regenerate_lock_generation! can change the written value without
        # losing the value the update must match.  This is called by
        # Model.call when retrieving rows, so it cannot be private.
        def initialize_from_db(values)
          super
          if (column = model.lock_generation_column) && values.has_key?(column)
            @lock_generation_from_database = {column=>values[column]}
          end
          self
        end

        private

        # Add the lock column instance filter to the object.
        def lock_column_instance_filter
          instance_filter(model.lock_column=>lock_column_instance_filter_value)
          if generation_column = model.lock_generation_column
            generation = lock_generation_instance_filter_value(generation_column)
            if generation.nil?
              raise(Sequel::NoExistingObject, "record has no lock generation, cannot verify logical generation")
            end
            instance_filter(generation_column=>generation)
          end
        end

        # Use the generation that was read from the database, not the
        # object's current value, which may have been regenerated.
        def lock_generation_instance_filter_value(column)
          if @lock_generation_from_database && @lock_generation_from_database.has_key?(column)
            @lock_generation_from_database[column]
          else
            get_column_value(column)
          end
        end

        # Reset the tracked generation when refreshing from the database.
        def _refresh_set_values(values)
          if (column = model.lock_generation_column) && values.has_key?(column)
            @lock_generation_from_database = {column=>values[column]}
          end
          super
        end

        # Use the current value of the lock column
        def lock_column_instance_filter_value
          public_send(model.lock_column)
        end

        # Clear the instance filters when refreshing, so that attempting to
        # refresh after a failed save removes the previous lock column filter
        # (the new one will be added before updating).
        def _refresh(ds)
          clear_instance_filters
          super
        end
      end
    end
  end
end

