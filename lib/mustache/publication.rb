# coding: utf-8

class Mustache
  # Layer-aware publication declaration for Mustache renders.
  #
  # Ordinary Mustache lookup walks the context stack from the innermost
  # frame outward: a tag such as `{{summary}}` is answered by the first
  # layer that actually contains the key (an explicit empty string counts
  # as a hit, so it stops the walk). Dotted tags (`{{route.owner}}`) resolve
  # their first segment through that stack walk and every later segment
  # inside the value the previous segment produced.
  #
  # When a notification is sent to an external channel, the integration can
  # attach a {PublicationPolicy} that declares which of those actually-hit
  # layers and path segments are allowed to be published. The decision is
  # bound to the real source of the value, not to the tag name alone:
  #
  #   policy = Mustache::PublicationPolicy.external do |source|
  #     source.layer_label == :ticket || source.terminal_key == :service_name
  #   end
  #   view.publication_policy = policy
  #   view.render(template, tickets_context)
  #
  # With no policy attached (the default), rendering keeps the classic
  # stack-fallback behavior byte-for-byte. An explicit internal policy
  # (the intranet/内网 channel) keeps the same lookup while recording the
  # provenance trace.
  class PublicationPolicy

    # Channel tokens that preserve the classic, unrestricted stack lookup.
    INTERNAL_CHANNELS = %i[internal intranet private local].freeze

    # Channel tokens that enable layer/path publication adjudication.
    EXTERNAL_CHANNELS = %i[external public outbound published].freeze

    attr_reader :channel, :rule, :trace, :name,
                :allowed_layers, :denied_layers,
                :allowed_segments, :denied_segments

    # @param channel [Symbol,String] `:internal` (内网, default behavior) or
    #   `:external`/`:public` (外发, enforce the declaration).
    # @param rule [Proc,nil] optional callable receiving a {SourceResolution};
    #   return true to publish that resolution.
    # @param strict [Boolean] when true, a denied resolution raises
    #   {PublicationDenied} instead of rendering empty.
    # @param trace [PublicationTrace,nil] trace collector (a fresh one is
    #   created per policy).
    # @param allowed_layers [Array<Symbol,String>] labeled stack layers that
    #   may publish any of their fields (see {ContextLayer}).
    # @param denied_layers [Array<Symbol,String>] labeled layers that may
    #   never publish.
    # @param allowed_segments [Array<Symbol,String>] terminal path keys that
    #   are explicitly approved even when their hit layer is unlabeled/parent.
    # @param denied_segments [Array<Symbol,String>] path keys that are always
    #   refused (e.g. duty-only notes).
    def initialize(channel: :internal, rule: nil, strict: false, trace: nil,
                   name: nil, allowed_layers: nil, denied_layers: nil,
                   allowed_segments: nil, denied_segments: nil, &block)
      @channel = normalize_channel(channel)
      @rule = rule || block
      @strict = strict == true
      @trace = trace || PublicationTrace.new
      @name = name
      @allowed_layers = symbol_set(allowed_layers)
      @denied_layers = symbol_set(denied_layers)
      @allowed_segments = symbol_set(allowed_segments)
      @denied_segments = symbol_set(denied_segments)
    end

    # Build an external (outbound/公开) policy.
    def self.external(rule = nil, **options, &block)
      new(channel: :external, rule: rule, **options, &block)
    end

    # Build an internal (intranet/内网) policy; lookup behavior is unchanged
    # but every resolution is recorded on the trace.
    def self.internal(**options, &block)
      new(channel: :internal, **options, &block)
    end

    # Coerce a render-option value into a policy:
    # * nil -> nil (classic behavior)
    # * {PublicationPolicy} -> itself
    # * Proc -> external policy governed by that rule
    # * Hash -> policy built from its keys (`channel`, `allowed_layers`, ...)
    # * Symbol/String -> policy for the named channel
    def self.coerce(value)
      return nil if value.nil?
      return value if value.is_a?(PublicationPolicy)
      return new(channel: :external, rule: value) if value.respond_to?(:call)

      if value.is_a?(Hash)
        options = {}
        value.each { |key, val| options[key.to_sym] = val }
        channel = options.delete(:channel) || :external
        return new(channel: channel, **options)
      end

      new(channel: value)
    end

    def external?
      @channel == :external
    end

    def internal?
      @channel == :internal
    end

    def strict?
      @strict
    end

    # Adjudicate one resolved tag path and record the decision on the trace.
    #
    # @param resolution [SourceResolution]
    # @return [PublicationDecision]
    def adjudicate(resolution)
      decision =
        if !resolution.found?
          PublicationDecision.new(:miss, 'path did not resolve to a value')
        elsif internal?
          PublicationDecision.new(:allowed,
            'internal/intranet channel preserves the classic stack lookup')
        elsif @rule
          allowed = @rule.call(resolution)
          if allowed
            PublicationDecision.new(:allowed,
              'custom publication rule approved the actual hit layer/path')
          else
            PublicationDecision.new(:denied,
              'custom publication rule refused the actual hit layer/path')
          end
        else
          declarative_decision(resolution)
        end

      @trace.record(resolution, decision)
      decision
    end

    private

    def declarative_decision(resolution)
      keys = resolution.path.map(&:to_sym)
      label = resolution.layer_label

      if keys.any? { |key| @denied_segments.include?(key) }
        return PublicationDecision.new(:denied,
          "path segment is on the denied-segments list: #{keys.inspect}")
      end

      if label && @denied_layers.include?(label)
        return PublicationDecision.new(:denied,
          "actual hit layer #{label.inspect} is denied for this channel")
      end

      if label && @allowed_layers.any? && @allowed_layers.include?(label)
        return PublicationDecision.new(:allowed,
          "actual hit layer #{label.inspect} is an approved publication layer")
      end

      terminal = resolution.terminal_key&.to_sym
      if @allowed_segments.any? && @allowed_segments.include?(terminal)
        return PublicationDecision.new(:allowed,
          "terminal segment #{terminal.inspect} is an explicitly approved source")
      end

      if @allowed_layers.any? || @allowed_segments.any? || @denied_layers.any?
        return PublicationDecision.new(:denied,
          "actual hit source #{resolution.layer_descriptor} is not covered " \
          'by the publication declaration')
      end

      # An external channel with no scope declaration is an observe/audit
      # mode: provenance is collected and the value is still emitted. The
      # integration declares scope through layers/segments or a rule.
      PublicationDecision.new(:allowed,
        'external channel without scope declaration (provenance only)')
    end

    def normalize_channel(channel)
      raw = channel.to_s
      token = raw.downcase.to_sym
      return :internal if INTERNAL_CHANNELS.include?(token) || raw == '内网'
      return :external if EXTERNAL_CHANNELS.include?(token) || raw == '外发'

      raise ArgumentError,
        "Unknown publication channel #{channel.inspect}; " \
        'use :internal (内网) or :external (外发/public)'
    end

    def symbol_set(value)
      Array(value).compact.map { |item| item.to_sym }.uniq
    end
  end

  # The outcome of a publication adjudication.
  class PublicationDecision
    attr_reader :status, :reason

    def initialize(status, reason)
      @status = status.to_sym
      @reason = reason
    end

    def allowed?
      @status == :allowed
    end

    def denied?
      @status == :denied
    end

    def miss?
      @status == :miss
    end

    def to_s
      "#{@status.upcase}: #{@reason}"
    end
  end

  # A transparent wrapper that labels a context stack layer for publication
  # decisions. Lookups are performed against {#object}; the label is what a
  # policy rule or `allowed_layers`/`denied_layers` declaration matches.
  #
  #   ticket_layer = Mustache::ContextLayer.new(ticket_hash, label: :ticket)
  #   data = { tickets: [ticket_layer, ...] }
  class ContextLayer
    attr_reader :object, :label

    def initialize(object, label:, publishable: true)
      @object = object
      @label = label.to_sym
      @publishable = publishable == true
    end

    def publishable?
      @publishable
    end

    # Policy hook used by {SourceResolution#layer_label}.
    def mustache_layer_label
      @label
    end
    alias_method :mustache_publication_layer, :mustache_layer_label

    def inspect
      "#<Mustache::ContextLayer label=#{@label.inspect} object=#{@object.inspect}>"
    end
  end

  # One segment of a resolved tag path, with its lookup container and result.
  class PathSegment
    attr_reader :key, :container, :value, :frame

    def initialize(key:, container:, value:, found:, frame: nil)
      @key = key
      @container = container
      @value = value
      @found = found
      @frame = frame
    end

    def found?
      @found
    end

    def to_h
      {
        key: key.to_s,
        found: @found,
        value: @found ? @value : nil,
        container_class: @container.nil? ? nil : @container.class.name
      }
    end
  end

  # Provenance for one tag lookup (`summary` or `route.owner`).
  #
  # The first segment is selected by the context stack walk; {#frame} is the
  # layer that actually supplied it. Later segments are resolved inside the
  # value of the previous segment and recorded in {#segments}.
  class SourceResolution
    attr_reader :path, :segments, :value, :frame, :frame_index

    def initialize(path:, segments:, value:, frame:, frame_index:, found:)
      @path = path
      @segments = segments
      @value = value
      @frame = frame
      @frame_index = frame_index
      @found = found
    end

    def found?
      @found
    end
    alias_method :fully_found?, :found?

    def entry_key
      @path.first
    end

    def terminal_key
      @path.last
    end

    # Label of the actual hit layer, when the frame is a {ContextLayer} or
    # otherwise exposes `#mustache_layer_label`.
    def layer_label
      frame = @frame
      return frame.label if frame.is_a?(ContextLayer)
      return frame.mustache_layer_label if frame.respond_to?(:mustache_layer_label)
      nil
    end

    # Human-readable source descriptor used by traces and diagnostics.
    def layer_descriptor
      return 'miss' if @frame.nil?
      return "layer:#{@frame.label}" if @frame.is_a?(ContextLayer)
      return 'view' if @frame.is_a?(Mustache)

      @frame.class.name || @frame.class.to_s
    end

    # One-line explanation of where every path segment came from.
    def explain
      segment_desc = @segments.map do |segment|
        if segment.found?
          "hit(#{segment.key.inspect}=>#{preview(segment.value)})"
        else
          "miss(#{segment.key.inspect})"
        end
      end.join(' -> ')

      "tag=#{@path.map(&:to_s).join('.')} source=#{layer_descriptor} " \
        "stack_index=#{@frame_index.inspect} path=[#{segment_desc}] " \
        "value=#{preview(@value)}"
    end

    def to_h
      {
        path: @path.map(&:to_s),
        found: @found,
        value: @value,
        layer: layer_label,
        layer_descriptor: layer_descriptor,
        stack_index: @frame_index,
        frame_class: @frame.nil? ? nil : @frame.class.name,
        segments: @segments.map(&:to_h)
      }
    end

    private

    def preview(value)
      rendered = value.inspect
      rendered.length > 48 ? "#{rendered[0, 45]}..." : rendered
    end
  end

  # One recorded adjudication, pairing a {SourceResolution} with its decision.
  class PublicationEvent
    attr_reader :sequence, :resolution, :decision

    def initialize(sequence, resolution, decision)
      @sequence = sequence
      @resolution = resolution
      @decision = decision
    end

    def explain
      "#{@decision.status.upcase} [#{@sequence}] #{@resolution.explain} " \
        "-- #{@decision.reason}"
    end
  end

  # Collects {PublicationEvent}s for a render so every published/withheld
  # value can be traced back to its actual layer and path segments.
  class PublicationTrace
    attr_reader :events

    def initialize
      @events = []
      @sequence = 0
    end

    def record(resolution, decision)
      @sequence += 1
      event = PublicationEvent.new(@sequence, resolution, decision)
      @events << event
      event
    end

    def explanations
      @events.map(&:explain)
    end

    def decisions
      @events.map(&:decision)
    end

    def for_path(path)
      keys = Array(path).map(&:to_sym)
      @events.select { |event| event.resolution.path == keys }
    end

    def clear!
      @events.clear
    end
  end
end
