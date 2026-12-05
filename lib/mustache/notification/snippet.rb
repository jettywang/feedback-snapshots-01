require 'cgi'

class Mustache
  module Notification
    # A Snippet pairs a piece of notification input with the provenance
    # of its value. Rendering decisions are made from #source, never from
    # the visible text, so two snippets carrying identical text can be
    # rendered differently depending on whether they are user supplied
    # report text or an approved layout fragment.
    #
    # Sources:
    #
    # :report  - text filled in by a user, always rendered as visible text
    # :layout  - a fragment taken from an approved, registered layout
    # :unknown - migrated data whose source cannot be proven; treated as
    #            public text once the strict policy is active
    class Snippet
      attr_reader :source, :content, :renderer
      attr_accessor :layout_name

      SOURCES = [:report, :layout, :unknown].freeze

      def initialize(content, source, renderer = nil)
        unless SOURCES.include?(source)
          raise ArgumentError, "unknown snippet source #{source.inspect}"
        end

        @content = content.to_s
        @source = source
        @renderer = renderer
      end

      # Returns a bound copy without mutating the original snippet, so
      # the caller's input data stays available for internal preview.
      def bind(renderer)
        return self if @renderer.equal?(renderer)

        self.class.new(@content, @source, renderer).tap do |copy|
          copy.layout_name = @layout_name
        end
      end

      def escaped_content
        CGI.escapeHTML(@content)
      end

      # Hook used by unescaped (triple brace, {{{name}}}) tags. The
      # renderer owns the active policy, so a cached template follows
      # whatever policy is current at render time.
      def to_s
        if @renderer
          @renderer.render_snippet(self, false)
        else
          @content
        end
      end

      # Hook used by Renderer#render_snippet for escaped (double brace,
      # {{name}}) tags.
      def render_escaped
        if @renderer
          @renderer.render_snippet(self, true)
        else
          escaped_content
        end
      end
    end
  end
end
