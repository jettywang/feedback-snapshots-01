# frozen_string_literal: true

require "set"
require "crass"

module Loofah
  #
  #  CSS approval policy shared by the two style entry points:
  #
  #  * the standalone CSS helper +Loofah::Helpers.sanitize_css+ (for example a
  #    theme maintenance page that stores a CSS declaration field), and
  #  * the HTML node cleanup path +Loofah::HTML5::Scrub.scrub_attributes+
  #    (for example the report editor's inline +style+ attributes).
  #
  #  A +Policy+ carries the site's approved property names and per-property
  #  value ranges for one output channel. It is always applied *on top of*
  #  Loofah's built-in safety rules: the library's property/function/URL
  #  checks, token rebuilding, parse/stringify round-trip validation and
  #  unsafe-token recheck all still run. A policy can therefore only narrow
  #  what the default scrubber would emit; it can never relax a default
  #  restriction.
  #
  #  Policies are per-call value objects: passing a different policy to the
  #  other entry point (or to the next publish) never changes the rules used
  #  by another channel.
  #
  module CSS
    #
    #  A site-approved CSS scope for one output channel.
    #
    #  Build a policy with the properties the site allows for this channel
    #  and, optionally, the value ranges allowed for each property:
    #
    #    palette = %w[#1f6feb #da3633 #2da44e #ffffff #d0d7de]
    #    theme_policy = Loofah::CSS::Policy.new(
    #      properties: %w[color background-color border-color border],
    #      values: {
    #        "color" => palette,
    #        "background-color" => palette,
    #        "border-color" => palette,
    #        "border" => [/\A\d+px\z/, "solid", *palette],
    #      }
    #    )
    #
    #    Loofah::Helpers.sanitize_css(theme_css, theme_policy)
    #
    #  For the HTML channel, pass the same kind of policy to a built-in
    #  sanitizing scrubber:
    #
    #    editor_policy = Loofah::CSS::Policy.new(
    #      properties: %w[font-weight font-style text-decoration],
    #      values: {
    #        "font-weight" => %w[normal bold 400 700],
    #        "font-style" => %w[normal italic],
    #        "text-decoration" => %w[none underline],
    #      }
    #    )
    #    fragment = Loofah.html5_fragment(report_html)
    #    fragment.scrub!(Loofah::Scrubbers::Strip.new(css_policy: editor_policy))
    #
    #  Value matchers for +values[property]+ are applied to every significant
    #  token of the final re-parsed declaration (the same tokens a browser
    #  will see after Loofah rebuilds and re-validates the property). A token
    #  is accepted when it matches at least one matcher for that property:
    #
    #  * a +String+ is an exact token, compared case-insensitively (so hex
    #    colors and CSS keywords match regardless of case);
    #  * a +Regexp+ is matched against the token text;
    #  * a +Range+ compares the token's numeric value (for example
    #    +400..700+ for font weights or +1..24+ for pixel widths).
    #
    #  Punctuation separators such as commas and the +/+ in
    #  +font: 14px/1.5+ carry no value of their own and are not matched.
    #  A declaration is kept only when its property is approved and every
    #  value token is in range; otherwise the whole declaration is dropped.
    #  A property listed in +properties+ without a +values+ rule is gated by
    #  name only, leaving Loofah's default value safety in charge.
    #
    class Policy
      # Crass child nodes that are separators rather than value tokens.
      STRUCTURAL_CHILD_NODES = %i[whitespace comma delim].freeze

      # The approved property names as a downcased set, or +nil+ when the
      # policy does not narrow the property-name gate.
      attr_reader :properties

      # The per-property value rules as a downcased-property => matcher array
      # hash.
      attr_reader :values

      def initialize(properties: nil, values: nil, allowed_properties: nil, allowed_values: nil)
        property_names = properties || allowed_properties
        value_rules = values || allowed_values

        @properties = normalize_property_set(property_names)
        @values = normalize_value_rules(value_rules)

        freeze
      end

      # Coerce a policy-like argument: a +Policy+ is returned unchanged, a
      # +Hash+ is passed to +new+, and +nil+ stays +nil+ (meaning "use the
      # default rules only").
      def self.coerce(policy)
        case policy
        when nil
          nil
        when Policy
          policy
        when Hash
          new(**symbolize_keys(policy))
        else
          raise ArgumentError, "CSS policy must be a Loofah::CSS::Policy or a Hash, got #{policy.class}"
        end
      end

      # Whether the declaration named +property_name+ (any case) is approved
      # for this channel.
      def allows_property?(property_name)
        @properties.nil? || @properties.include?(normalize_name(property_name))
      end

      # Whether every value token of the final re-parsed +property_node+ is
      # within the property's approved value ranges. Properties without a
      # value rule always pass.
      def allows_values?(property_name, property_node)
        rules = @values[normalize_name(property_name)]
        return true if rules.nil? || rules.empty?

        property_node[:children].each do |child|
          next if STRUCTURAL_CHILD_NODES.include?(child[:node])

          return false unless token_allowed?(child, rules)
        end
        true
      end

      private

      def normalize_property_set(names)
        return nil if names.nil?

        set = Set.new
        Array(names).each { |name| set.add(normalize_name(name)) }
        set.freeze
      end

      def normalize_value_rules(rules)
        return {}.freeze if rules.nil?

        unless rules.is_a?(Hash)
          raise ArgumentError, "CSS policy :values must be a Hash of property names to value matchers"
        end

        rules.each_with_object({}) do |(property, matchers), memo|
          memo[normalize_name(property)] = Array(matchers).map { |matcher| normalize_matcher(matcher) }.freeze
        end.freeze
      end

      def normalize_matcher(matcher)
        case matcher
        when String
          matcher.downcase.freeze
        when Regexp, Range
          matcher
        else
          raise ArgumentError, "CSS value matcher must be a String, Regexp, or Range, got #{matcher.class}"
        end
      end

      def normalize_name(name)
        name.to_s.downcase.strip
      end

      def token_allowed?(child, rules)
        token = token_text(child)
        rules.any? { |matcher| matcher_matches?(matcher, child, token) }
      end

      def token_text(child)
        if child[:node] == :function
          Crass::Parser.stringify(child)
        else
          child[:raw] || Crass::Parser.stringify(child)
        end
      end

      def matcher_matches?(matcher, child, token)
        case matcher
        when String
          token.downcase == matcher
        when Regexp
          matcher.match?(token)
        when Range
          number = numeric_token_value(child, token)
          !number.nil? && matcher.include?(number)
        end
      end

      def numeric_token_value(child, token)
        if %i[number percentage dimension].include?(child[:node]) && child[:value].is_a?(Numeric)
          return child[:value]
        end

        match = token[/\A-?\d+(?:\.\d+)?/, 0]
        match&.to_f
      end

      def self.symbolize_keys(hash)
        hash.each_with_object({}) do |(key, value), memo|
          memo[key.is_a?(String) ? key.to_sym : key] = value
        end
      end
      private_class_method :symbolize_keys
    end
  end
end
