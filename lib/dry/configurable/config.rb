# frozen_string_literal: true

module Dry
  module Configurable
    # Config exposes setting values through a convenient API
    #
    # @api public
    class Config
      include Dry::Equalizer(:values)

      # A single, externally-shareable setting captured by {Config#public_excerpt}.
      #
      # The `source` distinguishes how the value came to be in effect:
      #
      # - `:explicit` means the setting was assigned (on this config or inherited from an
      #   ancestor), even when the assigned value happens to equal the setting's default.
      # - `:default` means no assignment ever took place and the setting's default is in effect.
      #
      # Instances are frozen value objects: an excerpt stays a truthful point-in-time snapshot
      # even after the originating config changes later.
      #
      # @api public
      ExcerptEntry = Data.define(:value, :source) do
        def initialize(value:, source:)
          super(value: value, source: source.to_sym)
        end
      end

      # @api private
      attr_reader :_settings

      # @api private
      attr_reader :_values

      # @api private
      attr_reader :_configured
      protected :_configured

      # @api private
      def initialize(settings, values: {})
        @_settings = settings
        @_values = values
        @_configured = Set.new
      end

      # @api private
      private def initialize_copy(source)
        super
        @_values = source.__send__(:dup_values)
        @_configured = source._configured.dup
      end

      # @api private
      def dup_for_settings(settings)
        dup.tap { |config| config.instance_variable_set(:@_settings, settings) }
      end

      # Get config value by a key
      #
      # @param [String,Symbol] name
      #
      # @return Config value
      def [](name)
        name = name.to_sym

        unless (setting = _settings[name])
          raise ArgumentError, "+#{name}+ is not a setting name"
        end

        _values.fetch(name) {
          # Mutable settings may be configured after read
          _configured.add(name) if setting.cloneable?

          setting.to_value.tap { |value|
            _values[name] = value
          }
        }
      end

      # Set config value.
      # Note that finalized configs cannot be changed.
      #
      # @param [String,Symbol] name
      # @param [Object] value
      def []=(name, value)
        raise FrozenConfigError, "Cannot modify frozen config" if frozen?

        name = name.to_sym

        unless (setting = _settings[name])
          raise ArgumentError, "+#{name}+ is not a setting name"
        end

        _configured.add(name)

        _values[name] = setting.constructor.(value)
      end

      # Update config with new values
      #
      # @param values [Hash, #to_hash] A hash with new values
      #
      # @return [Config]
      #
      # @api public
      def update(values)
        values.each do |key, value|
          if self[key].is_a?(self.class)
            unless value.respond_to?(:to_hash)
              raise ArgumentError, "#{value.inspect} is not a valid setting value"
            end

            self[key].update(value.to_hash)
          else
            self[key] = value
          end
        end
        self
      end

      # Returns true if the value for the given key has been set on this config.
      #
      # For simple values, this returns true if the value has been explicitly assigned.
      #
      # For cloneable (mutable) values, since these are captured on read, returns true if the value
      # does not compare equally to its corresdponing default value. This relies on these objects
      # having functioning `#==` checks.
      #
      # @return [Bool]
      #
      # @api public
      def configured?(key)
        if _configured.include?(key) && _settings[key].cloneable?
          return _values[key] != _settings[key].to_value
        end

        _configured.include?(key)
      end

      # Returns the current config values.
      #
      # Nested configs remain in their {Config} instances.
      #
      # @return [Hash]
      #
      # @api public
      def values
        # Ensure all settings are represented in values
        _settings.each { |setting| self[setting.name] unless _values.key?(setting.name) }

        _values
      end

      # Returns config values as a hash, with nested values also converted from {Config} instances
      # into hashes.
      #
      # @return [Hash]
      #
      # @api public
      def to_h
        values.transform_values { |value| value.is_a?(self.class) ? value.to_h : value }
      end

      # Builds a sanitized, externally-shareable snapshot of the config's effective values.
      #
      # Only the settings named in the given whitelist are included, so credentials and other
      # non-approved settings never leave the process. The full config remains available
      # internally through the regular readers.
      #
      # The whitelist is provided per section, mirroring the (possibly nested) structure of the
      # settings:
      #
      #   config.public_excerpt(
      #     db: [:host],                 # leaf settings within a nested section
      #     queue: { settings: [:name] } # nested section with its own whitelist
      #   )
      #
      # Each whitelisted setting is returned as an {ExcerptEntry}, carrying the effective value
      # together with its `:default` or `:explicit` source. An explicit value is reported as
      # `:explicit` even when it equals the setting's default, and explicit assignments made on
      # an ancestor remain `:explicit` on a descendant.
      #
      # The result is a frozen, detached hash: values are copied and frozen where mutable, so it
      # keeps describing the config as it was at export time regardless of later changes.
      #
      # @param sections [Hash{Symbol, String => Array<Symbol, String>, Hash}] per-section
      #   whitelists of allowed setting names
      #
      # @return [Hash{Symbol => Hash, ExcerptEntry}]
      #
      # @raise [ArgumentError] if a whitelisted section or setting is not defined
      #
      # @api public
      def public_excerpt(**sections)
        build_excerpt(self, sections).freeze
      end

      # @api private
      alias_method :_dry_equalizer_hash, :hash

      # @api public
      def hash
        return @__hash__ if instance_variable_defined?(:@__hash__)

        _dry_equalizer_hash
      end

      # Returns a frozen {Data} representation of the config's resolved values.
      #
      # The Data exposes each setting as a real method, sidestepping the {method_missing}
      # dispatch on the read path. Intended for performance-sensitive code that reads the same
      # config repeatedly (e.g. per-request render hot paths). A new object is returned per call,
      # so consumers should memoize the result.
      #
      # Only available on a finalized config. Nested configs are converted recursively to nested
      # Data instances. Values are captured by reference, so in-place mutation of a captured
      # value remains visible through the Data; finalize with `freeze_values: true` if you want
      # to prevent that.
      #
      # The returned Data uses Ruby's default structural `==`/`eql?`/`hash`. If you want to use
      # it as an identity-based cache key (e.g. to skip walking N members on every lookup),
      # memoize the reference yourself and either:
      #
      #   1. key it by `object_id` directly:
      #
      #        @cached = view_class.config.to_data
      #        cache[@cached.object_id] = ...
      #
      #   2. use a `compare_by_identity` cache:
      #
      #        cache = {}.compare_by_identity
      #        cache[@cached] = ...
      #
      # Either avoids the contract-breaking `hash = object_id` override and keeps Data's
      # structural equality available for general use.
      #
      # @return [Data]
      #
      # @raise [FrozenConfigError] if the config is not yet finalized
      #
      # @api public
      def to_data
        unless frozen?
          raise FrozenConfigError, "config must be finalized before #to_data can be called"
        end

        _settings.data_class.new(**to_data_attrs)
      end

      # @api public
      def finalize!(freeze_values: false)
        return self if frozen?

        values.each_value do |value|
          if value.is_a?(self.class)
            value.finalize!(freeze_values: freeze_values)
          elsif freeze_values
            value.freeze
          end
        end

        # Memoize the hash for the object when finalizing (regardless of whether values themselves
        # are to be frozen; the intention of finalization is that no further changes should be
        # made). The benefit of freezing the hash at this point is that it saves repeated expensive
        # computation (through Dry::Equalizer's hash implementation) if that hash is to be used
        # later in performance-sensitive situations, such as when serving as a cache key or similar.
        @__hash__ = _dry_equalizer_hash

        freeze
      end

      # @api private
      def pristine
        self.class.new(_settings)
      end

      private

      def build_excerpt(nested_config, whitelist)
        whitelist.each_with_object({}) do |(section, allowed), excerpt|
          name = section.to_sym
          setting = nested_config._settings[name]

          unless setting
            raise ArgumentError, "+#{name}+ is not a setting name"
          end

          value = nested_config[name]

          unless value.is_a?(self.class)
            raise ArgumentError,
              "+#{name}+ is not a nested setting: whitelists are provided per section"
          end

          excerpt[name] = build_section_excerpt(name, value, allowed)
        end
      end

      def build_section_excerpt(name, section_config, allowed)
        case allowed
        when Hash
          build_excerpt(section_config, allowed).freeze
        when Array
          build_leaf_excerpt(name, section_config, allowed)
        else
          raise ArgumentError, "whitelist for section +#{name}+ must be an array or a hash"
        end
      end

      def build_leaf_excerpt(section_name, section_config, leaf_names)
        leaf_names.each_with_object({}) do |leaf, excerpt|
          name = leaf.to_sym

          unless section_config._settings.key?(name)
            raise ArgumentError, "+#{name}+ is not a setting name in section +#{section_name}+"
          end

          value = section_config[name]

          if value.is_a?(self.class)
            raise ArgumentError,
              "+#{name}+ is a nested setting in section +#{section_name}+; pass a whitelist hash"
          end

          excerpt[name] = ExcerptEntry.new(
            value: excerpt_value(value),
            source: section_config.configured?(name) ? :explicit : :default
          )
        end.freeze
      end

      def excerpt_value(value)
        case value
        when Hash
          value.transform_values { |item| excerpt_value(item) }.freeze
        when Array
          value.map { |item| excerpt_value(item) }.freeze
        when Set
          value.map { |item| excerpt_value(item) }.to_set.freeze
        when Config
          value.to_h
        else
          value.dup.freeze
        end
      rescue TypeError
        value
      end

      def to_data_attrs
        _values.each_with_object({}) do |(name, value), hsh|
          hsh[name] = value.is_a?(self.class) ? value.to_data : value
        end
      end

      def method_missing(name, *args)
        setting_name = setting_name_from_method(name)
        setting = _settings[setting_name]

        super unless setting

        if name.end_with?("=")
          self[setting_name] = args[0]
        else
          self[setting_name]
        end
      end

      def respond_to_missing?(meth, include_private = false)
        _settings.key?(setting_name_from_method(meth)) || super
      end

      def setting_name_from_method(method_name)
        method_name.to_s.tr("=", "").to_sym
      end

      def dup_values
        _values.each_with_object({}) { |(key, val), dup_hsh|
          dup_hsh[key] = _settings[key].cloneable? ? val.dup : val
        }
      end
    end
  end
end
