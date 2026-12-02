require "representable/xml"
require "representable/xml/namespace"

module Representable
  module XML
    # Optional, opt-in public-output convention for namespaced XML representers.
    #
    # A cooperation partner is only allowed to see the fields registered in the
    # {Policy} approval table. Every approval is identified by the triple
    #
    #   [namespace URI, node position, field definition]
    #
    # * the namespace is the URI assigned to the property definition (never the
    #   output prefix, which each partner may choose freely for the same URI);
    # * the node position is `:element`, `:attribute` or `:content` -- an element
    #   and an attribute sharing the same local name are distinct approvals;
    # * the field definition is the representer property (its definition name), so
    #   two definitions that render the same qualified name are still separate.
    #
    # The convention is activated per render with `public: true` (or
    # {#to_public_xml}) and does not change plain `#to_xml` output. Plain JSON /
    # Hash rendering never consults the policy.
    #
    # @example
    #   class PartnerDocument < Representable::Decorator
    #     feature Representable::XML
    #     feature Representable::XML::Namespace
    #     feature Representable::XML::PublicOutput
    #
    #     namespace "urn:partner:common"
    #     namespace_def partner: "urn:partner:common"
    #     namespace_def ledger: "urn:partner:ledger"
    #
    #     public_output do
    #       allow field: :published_code, uri: "urn:partner:common", position: :element
    #       allow field: :ledger_ref,     uri: "urn:partner:ledger", position: :attribute
    #     end
    #
    #     property :published_code, as: "code", namespace: "urn:partner:common"
    #     property :internal_code,  as: "code", namespace: "urn:partner:ledger"
    #     property :ledger_ref,     as: "ref",  attribute: true, namespace: "urn:partner:ledger"
    #   end
    #
    #   PartnerDocument.new(doc).to_xml          # internal/raw XML: every field
    #   PartnerDocument.new(doc).to_public_xml   # public XML: approved fields only
    #   PartnerDocument.new(doc).to_xml(public: policy) # ad-hoc approval table
    module PublicOutput
      POSITIONS = [:element, :attribute, :content].freeze

      class PublicPolicyMissing < RuntimeError
      end

      # One entry of the public approval table. Equality/matching is based on the
      # resolved `(uri, position, field)` identity, not on rendered prefixes or
      # string spelling.
      class Rule
        attr_reader :field, :uri, :position

        def initialize(field:, uri:, position: :element)
          @field    = field.to_sym
          @uri      = uri.to_s
          @position = normalize_position(position)
        end

        def key
          [@uri, @position, @field].freeze
        end

        def matches?(binding)
          binding.name.to_sym == @field &&
            binding_namespace(binding) == @uri &&
            position_of(binding) == @position
        end

        def inspect
          "#<#{self.class} uri=#{@uri.inspect} position=#{@position.inspect} field=#{@field.inspect}>"
        end

        # Coerces a rule declared as a Rule, a Hash (`field`/`:field`, `uri`/
        # `:uri`, `position`/`:position`) or a `[field, uri, position]` array.
        def self.coerce(entry)
          return entry if entry.is_a?(Rule)

          if entry.is_a?(::Array)
            field, uri, position = entry
            return new(field: field, uri: uri, position: position || :element)
          end

          if entry.is_a?(::Hash)
            field    = entry[:field] || entry["field"] || entry[:definition] || entry["definition"]
            uri      = entry[:uri] || entry["uri"] || entry[:namespace] || entry["namespace_uri"] || entry["namespace"]
            position = entry[:position] || entry["position"] || entry[:node] || entry["node_position"] || :element
            return new(field: field, uri: uri, position: position)
          end

          raise ArgumentError, "Cannot coerce #{entry.inspect} into a PublicOutput::Rule"
        end

        def self.normalize_position(position)
          position = position.to_sym
          return position if POSITIONS.include?(position)

          raise ArgumentError, "Unknown node position #{position.inspect}; expected one of #{POSITIONS.inspect}"
        end

        private

        def normalize_position(position)
          self.class.normalize_position(position)
        end

        def binding_namespace(binding)
          namespace = binding[:namespace]
          namespace.nil? ? "" : namespace.to_s
        end

        def position_of(binding)
          return :attribute if binding[:attribute] || binding.is_a?(XML::Binding::Attribute)
          return :content    if binding[:content] || binding.is_a?(XML::Binding::Content)

          :element
        end
      end

      # The public attribute table: an allow-list of {Rule}s. Any object
      # responding to `allows?(binding)` is accepted as a policy by the render
      # option.
      class Policy
        attr_reader :rules

        def initialize(rules = [])
          rules = [rules] if rules.is_a?(Rule) || rules.is_a?(::Hash)
          @rules = Array(rules).flat_map { |entry| Rule.coerce(entry) }
        end

        def allows?(binding)
          @rules.any? { |rule| rule.matches?(binding) }
        end

        def empty?
          @rules.empty?
        end
      end

      # Builds a {Policy} with the `public_output do allow(...) end` DSL.
      class Builder
        def initialize
          @rules = []
        end

        def allow(entry)
          @rules << Rule.coerce(entry)
          self
        end

        def policy
          Policy.new(@rules)
        end
      end

      def self.included(base)
        base.extend(DSL)
      end

      # Class-side DSL mixed into representer classes that include this feature.
      module DSL
        # Declares the approval table used by `to_xml(public: true)` and
        # {Representable::XML::PublicOutput#to_public_xml}. Accepts a {Policy},
        # an array of rule descriptors, or a block evaluated by {Builder}.
        def public_output(rules = nil, &block)
          policy =
            if block_given?
              builder = Builder.new
              builder.instance_eval(&block)
              builder.policy
            elsif rules.is_a?(Policy)
              rules
            elsif rules.nil?
              Policy.new([])
            else
              Policy.new(rules)
            end

          representable_attrs.options[:public_policy] = policy
          policy
        end

        alias_method :public_fields, :public_output
        alias_method :public_allowlist, :public_output
        alias_method :public_table, :public_output

        # The stock Namespace DSL only injects the URI -> prefix mapping into
        # definitions while walking typed/nested properties. Flat scalar
        # properties still need the mapping on their definition for the
        # namespace naming layer, so inject it here for every property. The
        # mapping hash is shared with `namespace_def` and stays live when a
        # partner profile changes prefixes at runtime.
        def property(name, options = {}, &block)
          definition = super

          if respond_to?(:namespace_defs)
            definition.merge!(namespace_defs: namespace_defs)
          end

          definition
        end
      end

      # Renders the public document using the class-declared approval table.
      def to_public_xml(options = {})
        to_xml(options.merge(public: true))
      end

      def to_public_node(options = {})
        to_node(options.merge(public: true))
      end

      # Only the XML binding map is filtered. Hash/JSON rendering uses a
      # different binding builder and is delegated untouched.
      def representable_map(options, format)
        return super unless xml_binding_format?(format)

        public_option = options[:options] && options[:options][:public]
        return super unless public_option

        policy   = resolve_public_policy(public_option)
        bindings = representable_attrs.collect { |definition| format.build(definition) }

        approved = bindings.select { |binding| policy.allows?(binding) }
        # Fresh per-render bindings are extended (never the cached class map),
        # and attributes participate in URI prefixing for the public document so
        # their namespace URI is physically checkable by an XML reader.
        approved.each { |binding| binding.extend(Namespace::AsWithNamespace) }

        ::Representable::Binding::Map.new(approved)
      end

      private

      def resolve_public_policy(public_option)
        case public_option
        when Policy
          public_option
        when true
          policy = self.class.representable_attrs.options[:public_policy]
          raise PublicPolicyMissing,
                "No public approval table declared. Declare one with `public_output do ... end` " \
                "or pass a Policy via `to_xml(public: policy)`." if policy.nil?

          policy
        when ::Hash, ::Array
          Policy.new(public_option)
        else
          return public_option if public_option.respond_to?(:allows?)

          raise ArgumentError,
                "Invalid public output convention #{public_option.inspect}: pass true, a Policy, " \
                "rule descriptors, or an object responding to #allows?(binding)."
        end
      end

      def xml_binding_format?(format)
        format.is_a?(Class) && format.ancestors.include?(XML::Binding)
      end
    end

    # Short alias for `Representable::XML::PublicOutput`.
    Public = PublicOutput
  end
end
