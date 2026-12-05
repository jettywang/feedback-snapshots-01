class Mustache
  module Notification
    # Renders notification templates under a switchable escaping policy.
    #
    # Policies:
    #
    # :legacy  - the historical convention. Escaped tags escape plain
    #            strings and unescaped tags emit raw text, exactly like
    #            stock Mustache. Provenance is not consulted, so every
    #            existing template keeps producing the same output.
    #
    # :strict  - the migrated convention. User supplied report text and
    #            unproven legacy data are always emitted as visible text,
    #            while registered layout fragments keep their layout role
    #            and can contribute markup.
    #
    # The active policy is read at render time, not when the template is
    # compiled. A compiled and cached template therefore follows the
    # current policy whenever the setting is switched or rolled back.
    class Renderer
      POLICIES = [:legacy, :strict].freeze
      DEFAULT_TEMPLATE_EXTENSION = 'mustache'.freeze

      attr_reader :registry, :partial_registry, :template_extension

      def initialize(policy: nil,
                     registry: Notification.registry,
                     partial_registry: nil,
                     template_extension: DEFAULT_TEMPLATE_EXTENSION)
        validate_policy!(policy) unless policy.nil?
        @policy = policy
        @registry = registry
        @partial_registry = partial_registry || LayoutRegistry.new
        @template_extension = template_extension
        @compiled_templates = {}
      end

      # Per-renderer override of the global default policy.
      def policy=(policy)
        validate_policy!(policy)
        @policy = policy
      end

      # A nil per-renderer policy falls back to the global default, so the
      # setting in force at render time is always the effective one.
      def policy
        @policy || Notification.default_policy
      end

      def strict?
        policy == :strict
      end

      def legacy?
        policy == :legacy
      end

      # Normal output entry: the final HTML produced for a notification.
      #
      # @param template [String, Symbol, Mustache::Template] template
      #        source, a registered template name, or a compiled template
      # @param data [Hash] notification input values; plain strings are
      #        tagged by source while Snippets keep their provenance
      # @param sources [Hash] map of data key to :report, :layout or
      #        :unknown for values supplied as plain strings
      # @param partials [Hash] map of partial name to template source
      # @param binding_layout [Boolean] when true, layout sourced strings
      #        are checked against the approved layout registry
      # @return [String] rendered HTML
      def render(template, data = {}, sources: {}, partials: {}, binding_layout: true)
        prepared = prepare(data, sources, binding_layout)
        compiled = compiled_template(template)
        View.new(self).render_with_partials(compiled, prepared, partials)
      end

      # Extended output entry: keeps the render alongside the original
      # input so internal preview can still inspect unescaped content and
      # the provenance of every value, regardless of the active policy.
      #
      # @return [PreviewResult]
      def render_preview(template, data = {}, sources: {}, partials: {}, binding_layout: true)
        html = render(template, data,
                      sources: sources, partials: partials, binding_layout: binding_layout)
        PreviewResult.new(html, policy, deep_plain(data), sources.dup)
      end

      # Policy decision used by Snippet#to_s (unescaped tags) and
      # View#escape (escaped tags). Both tag shapes converge here, so the
      # value source is authoritative and the tag text itself is not.
      def render_snippet(snippet, escaped_tag)
        case snippet.source
        when :layout
          if strict?
            @registry.ensure_approved(snippet.layout_name, snippet.content)
            snippet.content
          else
            snippet.content
          end
        else
          strict? ? snippet.escaped_content : legacy_text(snippet, escaped_tag)
        end
      end

      # Whether this renderer has already compiled the given template,
      # used to verify that policy switches reuse the cached template.
      def compiled?(template = nil)
        template.nil? ? !@compiled_templates.empty? : @compiled_templates.key?(cache_key(template))
      end

      def compiled_template(template)
        @compiled_templates[cache_key(template)] ||= build_template(template)
      end

      private

      def prepare(data, sources, binding_layout)
        data.each_with_object({}) do |(key, value), memo|
          memo[key] = prepare_value(value, sources[key.to_sym], binding_layout, key)
        end
      end

      def prepare_value(value, source, binding_layout, key)
        case value
        when Snippet
          bound = value.bind(self)
          remember_layout_name(bound, key)
          bound
        when Hash
          value.each_with_object({}) do |(nested_key, nested_value), memo|
            memo[nested_key] = prepare_value(nested_value, source, binding_layout, key)
          end
        when Array
          value.map { |item| prepare_value(item, source, binding_layout, key) }
        when String
          snippet = Snippet.new(value, source || :unknown, self)
          remember_layout_name(snippet, key)
          approve_layout(snippet, binding_layout)
          snippet
        else
          value
        end
      end

      def remember_layout_name(snippet, key)
        snippet.layout_name = key if snippet.source == :layout
      end

      def approve_layout(snippet, binding_layout)
        return unless binding_layout && snippet.source == :layout && strict?

        @registry.ensure_approved(snippet.layout_name, snippet.content)
      end

      def legacy_text(snippet, escaped_tag)
        escaped_tag ? snippet.escaped_content : snippet.content
      end

      def build_template(template)
        case template
        when Mustache::Template then template
        when Symbol then Mustache::Template.new(read_template(template.to_s),
                                                partial_resolver: method(:resolve_partial))
        else Mustache::Template.new(template.to_s,
                                    partial_resolver: method(:resolve_partial))
        end
      end

      def read_template(name)
        path = "#{name}.#{template_extension}"
        unless File.readable?(path)
          raise TemplateNotFoundError, "can't read notification template #{path}"
        end

        File.read(path)
      end

      def resolve_partial(name)
        @partial_registry.fetch(name)
      rescue KeyError
        raise TemplateNotFoundError, "can't find registered partial #{name.inspect}"
      end

      def cache_key(template)
        case template
        when Symbol then [:name, template]
        when Mustache::Template then [:template, template.object_id]
        else [:source, template]
        end
      end

      def deep_plain(value)
        case value
        when Snippet then value.content
        when Hash then value.each_with_object({}) { |(key, item), memo| memo[key] = deep_plain(item) }
        when Array then value.map { |item| deep_plain(item) }
        else value
        end
      end

      def validate_policy!(policy)
        return if POLICIES.include?(policy)

        raise ArgumentError, "unknown notification policy #{policy.inspect}"
      end
    end

    # Raised when a named template or partial cannot be located.
    class TemplateNotFoundError < StandardError; end

    # Internal view connecting the stock Mustache render pipeline to the
    # renderer's policy. Escaped tags call #escape; unescaped tags call
    # Snippet#to_s, so both shapes end up at Renderer#render_snippet.
    class View < Mustache
      def initialize(renderer)
        super()
        @renderer = renderer
      end

      def render_with_partials(compiled_template, data, partials)
        partials.each do |name, source|
          @renderer.partial_registry.register(name, source)
        end
        render(compiled_template, data)
      end

      def escape(value)
        value.is_a?(Snippet) ? value.render_escaped : super
      end

      def partial(name)
        @renderer.partial_registry.fetch(name)
      rescue KeyError
        raise TemplateNotFoundError, "can't find registered partial #{name.inspect}"
      end
    end

    # Extended render result for internal preview. #html is the same
    # output the normal entry produces; #raw_values preserves the original
    # unescaped input and #sources preserves its provenance.
    class PreviewResult < Struct.new(:html, :policy, :raw_values, :sources)
      def to_h
        {
          :html => html,
          :policy => policy,
          :raw_values => raw_values,
          :sources => sources
        }
      end
    end
  end
end
