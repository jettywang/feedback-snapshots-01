# frozen_string_literal: true

module PaperTrail
  # Optional disclosure policy for version queries and version reads.
  #
  # A policy answers two separate questions:
  #
  # 1. Which fields may this reader see? Restricted fields are removed from
  #    `object`, `object_changes`, `attributes`, and `changeset`, whether the
  #    version is stored in a JSON column or a serialized text column.
  # 2. Which values may this reader use in a query? A restricted field can
  #    still be queried with a value explicitly authorized for that field,
  #    which keeps `where_object_changes_from` and `..._to` useful. Any other
  #    predicate on a restricted field becomes a deterministic empty result,
  #    so hit counts cannot reveal old values.
  #
  # Policies are registered globally because a versions table can be shared by
  # many models. `:internal` is the default and means "no restrictions".
  #
  # @api public
  module Visibility
    # Query option accepted by the `where_*` methods.
    OPTION = :visibility

    # A single, immutable reader policy.
    #
    # @api public
    class Policy
      attr_reader :name, :restricted, :visible, :authorized_values

      # - name - Symbol (or String) identifying this policy.
      # - restricted - Array of attribute names that are not disclosed.
      # - visible - Optional Array of attribute names. When given, only these
      #   attributes are disclosed and every other attribute is hidden. When
      #   nil, every attribute except `restricted` is disclosed.
      # - authorized_values - Hash mapping a restricted attribute to the values
      #   this reader may use in `from`/`to`/value predicates.
      #
      # @api public
      def initialize(name:, restricted: [], visible: nil, authorized_values: {})
        @name = name.to_sym
        @restricted = Array(restricted).map(&:to_s).freeze
        @visible = visible.nil? ? nil : Array(visible).map(&:to_s).freeze
        @authorized_values = authorized_values.each_with_object({}) do |(field, values), acc|
          acc[field.to_s] = Array(values).freeze
        end.freeze
        freeze
      end

      # @api public
      def internal?
        false
      end

      # @api public
      def public?
        true
      end

      # Is `field` hidden from this reader's output?
      # @api public
      def hidden?(field)
        field = field.to_s
        restricted.include?(field) || (!visible.nil? && !visible.include?(field))
      end

      # May this reader use `value` in a predicate on `field`?
      # @api public
      def authorized_value?(field, value)
        field = field.to_s
        authorized_values.fetch(field, []).any? { |allowed| same_value?(allowed, value) }
      end

      # May this reader ask whether `field` changed at all? Existence is
      # deliberately separate from value selection: knowing that a hidden
      # field changed is already a disclosure, even to a reader authorized to
      # use one particular value of it.
      # @api public
      def queryable_existence?(field)
        !hidden?(field)
      end

      # May this reader use a value predicate on `field`?
      # @api public
      def queryable_value?(field, value)
        return true unless hidden?(field)
        authorized_value?(field, value)
      end

      # Remove hidden attributes from a deserialized object hash. The input
      # hash is not mutated.
      # @api public
      def project_object(object)
        project_hash(object)
      end

      # Remove hidden attributes from a deserialized changes hash.
      # @api public
      def project_changes(changes)
        project_hash(changes)
      end

      private

      # @api private
      def project_hash(hash)
        return hash unless hash.is_a?(Hash)
        result = if defined?(ActiveSupport::HashWithIndifferentAccess) &&
          hash.is_a?(ActiveSupport::HashWithIndifferentAccess)
          ActiveSupport::HashWithIndifferentAccess.new
        else
          {}
        end
        hash.each_with_object(result) do |(field, value), acc|
          next if hidden?(field.to_s)
          acc[field] = value
        end
      end

      # @api private
      def same_value?(allowed, value)
        return true if allowed == value
        allowed.to_s == value.to_s
      end
    end

    # The default policy: everything is visible and every predicate is allowed.
    #
    # @api public
    module InternalPolicy
      extend self

      def name
        :internal
      end

      def restricted
        [].freeze
      end

      def visible
        nil
      end

      def authorized_values
        {}.freeze
      end

      def internal?
        true
      end

      def public?
        false
      end

      def hidden?(_field)
        false
      end

      def authorized_value?(_field, _value)
        true
      end

      def queryable_existence?(_field)
        true
      end

      def queryable_value?(_field, _value)
        true
      end

      def project_object(object)
        object
      end

      def project_changes(changes)
        changes
      end
    end

    class << self
      # Return the policy registered under `name`.
      # @api public
      def policy(name)
        return InternalPolicy if name.nil? || name.equal?(InternalPolicy)
        return name if name.class <= Policy
        key = name.to_sym
        return InternalPolicy if key == :internal
        registry.fetch(key) do
          raise InvalidOption,
            "Unknown visibility policy: #{name.inspect}. " \
            "Register it with PaperTrail::Visibility.define."
        end
      end
      alias resolve policy

      # Register a policy.
      #
      # ```ruby
      # PaperTrail::Visibility.define(
      #   :partner,
      #   restricted: %i[secret_note],
      #   authorized_values: { secret_note: %w[approved_old] }
      # )
      # ```
      #
      # @api public
      def define(name, **options)
        policy = Policy.new(name: name, **options)
        mutex.synchronize { registry[policy.name] = policy }
        policy
      end

      # Replace the registry. Intended for tests.
      # @api private
      def reset!
        mutex.synchronize { @registry = {} }
      end

      # @api private
      def registry
        @registry ||= {}
      end

      # @api private
      def mutex
        @mutex ||= Mutex.new
      end

      # Extract the visibility policy from a query's arguments and return
      # the attributes hash to use.
      #
      # Accepted forms:
      #
      # ```ruby
      # where_object(name: "Joan")
      # where_object(name: "Joan", visibility: :partner)
      # where_object({ name: "Joan", visibility: :partner })
      # where_object({ name: "Joan" }, { visibility: :partner })
      # where_object({ name: "Joan" }, visibility: :partner)
      # ```
      #
      # The reserved key wins over the positional option. Unknown option keys
      # are rejected so a typo cannot silently disable a policy.
      # @api private
      def extract_option(args, attributes)
        args = Array(args)
        attributes = (attributes || {}).dup
        visibility = nil
        base = {}

        if args.length == 1 && !args.first.is_a?(Hash)
          return [args.first, nil]
        end

        if args.empty?
          base = {}
        elsif args.length == 1
          base = args.first.dup
          visibility = extract_reserved_visibility!(base)
        else
          first, *rest = args
          unless first.is_a?(Hash)
            return [first, extract_positional_visibility!(rest)]
          end
          base = first.dup
          visibility = extract_reserved_visibility!(base)
          visibility ||= extract_positional_visibility!(rest)
        end

        keyword_visibility = extract_reserved_visibility!(attributes)
        visibility ||= keyword_visibility
        unless attributes.empty?
          base = base.merge(attributes)
        end
        [base, visibility]
      end

      # Visibility option for `where_attribute_changes`, which has a non-hash
      # first argument.
      # @api private
      def extract_policy(options, attributes)
        attributes = (attributes || {}).dup
        visibility = extract_reserved_visibility!(attributes)
        unless attributes.empty?
          raise InvalidOption, "Invalid visibility option(s): #{attributes.keys.join(", ")}"
        end
        visibility ||= extract_positional_visibility!(Array(options))
        visibility
      end

      # Build a relation (or array) whose records carry the policy. Query
      # predicates are already enforced by the query classes, so this method
      # is only responsible for output projection.
      # @api private
      def attach(result, visibility)
        policy = policy(visibility)
        return result unless policy.public?
        if result.is_a?(::ActiveRecord::Relation)
          result.extending(RelationMethods).tap do |relation|
            relation.instance_variable_set(:@paper_trail_visibility_policy, policy)
          end
        elsif result.is_a?(Array)
          result.each { |record| apply_to_record(record, policy) }
          result
        else
          result
        end
      end

      # Attach a policy to a single version record.
      #
      # @api public
      def apply_to_record(record, policy)
        policy = policy(policy) unless policy.class <= Policy || policy.equal?(InternalPolicy)
        return record unless policy.public?
        record.instance_variable_set(:@paper_trail_visibility_policy, policy)
        record.instance_variable_set(:@changeset, nil)
        record
      end

      # True when a policy hides `field` and the caller did not supply a value
      # authorized for that field.
      # @api private
      def suppress_value?(policy, field, value)
        policy.public? && !policy.queryable_value?(field, value)
      end

      # True when a policy hides `field` and an existence predicate cannot be
      # answered without disclosing that the field changed.
      # @api private
      def suppress_existence?(policy, field)
        policy.public? && !policy.queryable_existence?(field)
      end

      # Project a value returned by `Relation#pluck`, which bypasses the
      # per-record readers.
      # @api private
      def project_plucked(version_model_class, column, value, policy)
        name = column.to_s
        return value unless %w[object object_changes].include?(name)
        return value unless policy.public? && !value.nil?
        column_type = version_model_class.columns_hash[name]&.type
        if %i[json jsonb].include?(column_type)
          name == "object" ? policy.project_object(value) : policy.project_changes(value)
        else
          raw = ::PaperTrail.serializer.load(value)
          projected = name == "object" ? policy.project_object(raw) : policy.project_changes(raw)
          ::PaperTrail.serializer.dump(projected)
        end
      end

      private

      # @api private
      def extract_reserved_visibility!(attributes)
        return nil unless attributes.is_a?(Hash)
        visibility = nil
        [:visibility, "visibility"].each do |key|
          next unless attributes.key?(key)
          visibility ||= attributes.delete(key)
        end
        visibility
      end

      # A second positional hash may only contain the `:visibility` key.
      # A bare Symbol/String is treated as the policy name.
      # @api private
      def extract_positional_visibility!(options)
        case options.length
        when 0
          nil
        when 1
          option = options.first
          if option.is_a?(Hash)
            option = option.dup
            unknown = option.keys.map(&:to_sym) - [OPTION]
            unless unknown.empty?
              raise InvalidOption, "Invalid visibility option(s): #{unknown.join(", ")}"
            end
            option[:visibility] || option["visibility"]
          elsif option.is_a?(Symbol) || option.is_a?(String)
            option
          else
            raise InvalidOption, "Visibility must be a policy name or Hash"
          end
        else
          raise InvalidOption, "Too many visibility options"
        end
      end

    end

    # Added to relations produced by a public `where_*` query. The policy is
    # carried as an instance variable so spawning (`where`, `limit`, ...)
    # keeps it, and `records` applies it before any reader sees the rows.
    # @api private
    module RelationMethods
      # @api private
      def records
        super.tap do |loaded|
          policy = instance_variable_get(:@paper_trail_visibility_policy)
          loaded.each { |record| Visibility.apply_to_record(record, policy) } if policy
        end
      end

      # `pluck` reads columns without instantiating records, so project the
      # two history columns explicitly.
      # @api private
      def pluck(*column_names)
        values = super
        policy = instance_variable_get(:@paper_trail_visibility_policy)
        return values unless policy
        names = column_names.map(&:to_s)
        return values unless names.any? { |name| %w[object object_changes].include?(name) }
        values.map do |row|
          if column_names.size == 1
            Visibility.project_plucked(model, column_names.first, row, policy)
          else
            row.each_with_index.map do |value, index|
              Visibility.project_plucked(model, column_names[index], value, policy)
            end
          end
        end
      end
    end
  end
end
