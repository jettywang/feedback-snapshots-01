# frozen_string_literal: true

module PaperTrail
  module Queries
    module Versions
      # For public API documentation, see `where_object_changes_from` in
      # `paper_trail/version_concern.rb`.
      # @api private
      class WhereObjectChangesFrom
        # - version_model_class - The class that VersionConcern was mixed into.
        # - attributes - A `Hash` of attributes and values. See the public API
        #   documentation for details.
        # - visibility - An optional policy name or `Visibility::Policy`.
        # @api private
        def initialize(version_model_class, attributes, visibility = nil)
          @version_model_class = version_model_class
          @attributes = attributes
          @policy = PaperTrail::Visibility.policy(visibility)
        end

        # @api private
        def execute
          return @version_model_class.none if hidden_attribute_in_attributes?
          if PaperTrail.config.object_changes_adapter.respond_to?(:where_object_changes_from)
            return PaperTrail.config.object_changes_adapter.where_object_changes_from(
              @version_model_class, @attributes
            )
          end
          column_type = @version_model_class.columns_hash["object_changes"].type
          case column_type
          when :jsonb, :json
            json
          else
            raise UnsupportedColumnType.new(
              method: "where_object_changes_from",
              expected: "json or jsonb",
              actual: column_type
            )
          end
        end

        private

        # @api private
        def json
          predicates = []
          values = []
          @attributes.each do |field, value|
            predicates.push(
              "(object_changes->>? #{operator} ?)"
            )
            values.push(field, "[#{value.to_json},%")
          end
          sql = predicates.join(" and ")
          @version_model_class.where(sql, *values)
        end

        # @api private
        def hidden_attribute_in_attributes?
          @attributes.any? do |field, value|
            PaperTrail::Visibility.suppress_value?(@policy, field, value)
          end
        end

        # SQLite has no `ILIKE`. Its `LIKE` is ASCII case-insensitive by
        # default.
        # @api private
        def operator
          adapter = @version_model_class.connection.adapter_name.to_s.downcase
          adapter.include?("sqlite") ? "LIKE" : "ILIKE"
        end
      end
    end
  end
end
