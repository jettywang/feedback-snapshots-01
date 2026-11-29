# frozen_string_literal: true

require "fileutils"
require "json"

module Dry
  module Validation
    module Approval
      # A serializable record of the rules effective for a contract
      #
      # Manifests are intentionally deterministic: building the same contract
      # twice produces the same document, so saved evidence can be compared
      # with a live contract without noise.
      #
      # @api public
      class Manifest
        # Manifest format version
        FORMAT_VERSION = 1

        # @return [Integer]
        attr_reader :format_version

        # @return [String, nil]
        attr_reader :contract_name

        # @return [String, nil]
        attr_reader :schema_fingerprint

        # @return [Array<Hash>]
        attr_reader :checks

        # Build a manifest for a contract class or instance
        #
        # @param [Dry::Validation::Contract, Class] contract
        #
        # @return [Manifest]
        #
        # @api public
        def self.build(contract)
          new(
            contract_name: contract_name_for(contract),
            schema_fingerprint: schema_fingerprint_for(contract),
            checks: build_checks(contract)
          )
        end

        # Load a manifest from a hash, JSON string or file path
        #
        # @param [Manifest, Hash, String, nil] source
        #
        # @return [Manifest, nil]
        #
        # @api public
        def self.load(source)
          case source
          when nil
            nil
          when self
            source
          when ::Hash
            from_h(source)
          when ::String
            from_json_file_or_string(source)
          else
            raise ::ArgumentError, "Manifest source must be a Manifest, Hash or String"
          end
        end

        # Read a manifest from a file
        #
        # @param [String, Pathname] path
        #
        # @return [Manifest]
        #
        # @api public
        def self.read(path)
          from_h(::JSON.parse(::File.read(path)))
        end

        # Build a manifest from a hash
        #
        # @param [Hash] hash
        #
        # @return [Manifest]
        #
        # @api public
        def self.from_h(hash)
          hash = stringify_keys(hash)
          new(
            contract_name: hash["contract"],
            schema_fingerprint: hash["schema_fingerprint"],
            checks: hash.fetch("checks", []),
            format_version: hash.fetch("version", FORMAT_VERSION)
          )
        end

        # @api private
        def self.from_json_file_or_string(source)
          if file?(source)
            read(source)
          else
            from_h(::JSON.parse(source))
          end
        end

        # @api private
        def self.file?(source)
          ::File.file?(source)
        rescue ::SystemCallError
          false
        end

        # @api private
        def self.stringify_keys(hash)
          hash.each_with_object({}) { |(key, value), result| result[key.to_s] = value }
        end

        # @api private
        def self.contract_name_for(contract)
          klass = contract.is_a?(::Class) ? contract : contract.class
          klass.name || "<anonymous>"
        end

        # @api private
        def self.schema_fingerprint_for(contract)
          schema = contract.is_a?(::Class) ? contract.__schema__ : contract.schema
          return if schema.nil?

          Fingerprint.digest(schema: schema.to_ast.inspect)
        end

        # @api private
        def self.build_checks(contract)
          klass = contract.is_a?(::Class) ? contract : contract.class
          rules = contract.rules
          local_macros = contract.macros
          global_macros = contract.is_a?(::Class) ? Macros.container : contract.global_macros

          counters = ::Hash.new(0)

          rules.flat_map { |rule|
            owner = rule.owner || klass
            rule_label = "rule#{format_keys(rule.usage_keys)}"
            counter_key = [owner.name || "<anonymous>", rule_label]
            counters[counter_key] += 1
            index = counters[counter_key]
            base_id = "#{counter_key[0]}##{rule_label}[#{index}]"

            build_rule_checks(
              rule,
              base_id: base_id,
              rule_owner: owner,
              rule_label: rule_label,
              rule_index: index,
              contract_class: klass,
              local_macros: local_macros,
              global_macros: global_macros
            )
          }
        end

        # @api private
        def self.build_rule_checks(rule, base_id:, rule_owner:, rule_label:, rule_index:,
                                   contract_class:, local_macros:, global_macros:)
          macros = rule.usage_macros
          block = rule.usage_block
          checks = []

          unless block.nil?
            checks << base_check(
              id: "#{base_id}/rule",
              rule_owner: rule_owner,
              rule_label: rule_label,
              rule_index: rule_index,
              component: "rule",
              fingerprint: Fingerprint.call(block, owner: rule_owner)
            )
          end

          macro_counts = ::Hash.new(0)

          macros.each do |spec|
            spec = Array(spec)
            name = spec[0]
            args = spec[1..] || []
            args = args.length == 1 && args[0].is_a?(::Array) ? args[0] : args
            macro_counts[name] += 1
            occurrence = macro_counts[name]
            macro_id = "macro:#{name}"
            macro_id = "#{macro_id}[#{occurrence}]" if occurrence > 1

            scope = local_macros.key?(name) ? :local : :global
            macro = resolve_macro(local_macros, global_macros, name, args)

            checks << base_check(
              id: "#{base_id}/#{macro_id}",
              rule_owner: rule_owner,
              rule_label: rule_label,
              rule_index: rule_index,
              component: "macro",
              macro: name,
              macro_owner: macro.owner,
              origin: origin_for(macro, contract_class, scope),
              overridden_owner: macro.overridden_owner,
              args: args,
              fingerprint: Fingerprint.call(macro.block, owner: macro.owner)
            )
          end

          checks
        end

        # @api private
        def self.resolve_macro(local_macros, global_macros, name, args)
          if local_macros.key?(name)
            local_macros[name].with(args)
          elsif global_macros.key?(name)
            global_macros[name].with(args)
          else
            raise ::Dry::Core::Container::KeyError,
                  "Macro #{name.inspect} is not registered"
          end
        end

        # @api private
        def self.origin_for(macro, contract_class, scope)
          owner = macro.owner
          return "global" if scope == :global

          if owner.nil?
            "instance"
          elsif owner.equal?(contract_class)
            "local"
          elsif contract_class.ancestors.include?(owner)
            "inherited"
          else
            "external"
          end
        end

        # @api private
        def self.base_check(id:, rule_owner:, rule_label:, rule_index:, component:, **attributes)
          {
            "id" => id,
            "rule_owner" => rule_owner.name || "<anonymous>",
            "rule" => rule_label,
            "rule_index" => rule_index,
            "component" => component,
            "macro" => nil,
            "macro_owner" => nil,
            "origin" => nil,
            "overridden" => false,
            "overridden_owner" => nil,
            "args" => [],
            "fingerprint" => nil
          }.merge(attributes.transform_keys(&:to_s)).tap do |check|
            check["macro"] = check["macro"]&.to_s
            check["macro_owner"] = check["macro_owner"]&.name
            check["overridden_owner"] = check["overridden_owner"]&.name
            check["overridden"] = !check["overridden_owner"].nil?
            check["args"] = serialize_args(check["args"])
          end
        end

        # @api private
        def self.serialize_args(args)
          args.map { |arg| Fingerprint.stable_value(arg) }
        end

        # @api private
        def self.format_keys(keys)
          "(#{keys.map(&:inspect).join(", ")})"
        end

        # @api private
        def initialize(contract_name:, schema_fingerprint:, checks:, format_version: FORMAT_VERSION)
          @contract_name = contract_name
          @schema_fingerprint = schema_fingerprint
          @checks = checks.map { |check| deep_freeze(stringify_nested(check)) }.freeze
          @format_version = format_version
          freeze
        end

        # @api private
        def initialize_copy(source)
          super
          @checks = @checks.map { |check| deep_freeze(check) }
        end

        # Return the manifest as a hash
        #
        # @return [Hash]
        #
        # @api public
        def to_h
          {
            "version" => format_version,
            "contract" => contract_name,
            "schema_fingerprint" => schema_fingerprint,
            "checks" => checks
          }
        end

        # Return the manifest as JSON
        #
        # @return [String]
        #
        # @api public
        def to_json(*args)
          ::JSON.generate(to_h, *args)
        end

        # Write the manifest to a file
        #
        # @param [String, Pathname] path
        #
        # @return [self]
        #
        # @api public
        def write(path)
          path = ::File.expand_path(path.to_s)
          ::FileUtils.mkdir_p(::File.dirname(path))
          ::File.write(path, ::JSON.pretty_generate(to_h))
          self
        end
        alias_method :save, :write

        # Read a check by its usage point id
        #
        # @return [Hash, nil]
        #
        # @api public
        def [](id)
          checks.find { |check| check["id"] == id }
        end

        # Build a report comparing this manifest with a contract
        #
        # @param [Dry::Validation::Contract, Class] contract
        #
        # @return [Report]
        #
        # @api public
        def report_for(contract)
          Report.new(self, contract)
        end

        # @api public
        def ==(other)
          other.is_a?(self.class) && other.to_h == to_h
        end

        # @api public
        def inspect
          %(#<#{self.class} contract=#{contract_name.inspect} checks=#{checks.size}>)
        end

        private

        # @api private
        def deep_freeze(value)
          case value
          when ::Hash
            value.each_value { |val| deep_freeze(val) }
          when ::Array
            value.each { |item| deep_freeze(item) }
          end
          value.freeze
        end

        # @api private
        def stringify_nested(value)
          case value
          when ::Hash
            value.each_with_object({}) { |(key, val), result|
              result[key.to_s] = stringify_nested(val)
            }
          when ::Array
            value.map { |item| stringify_nested(item) }
          else
            value
          end
        end
      end
    end
  end
end
