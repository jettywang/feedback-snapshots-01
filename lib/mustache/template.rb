require 'cgi'

require 'mustache/parser'
require 'mustache/generator'

class Mustache
  # A Template represents a Mustache template. It compiles and caches
  # a raw string template into something usable.
  #
  # The idea is this: when handed a Mustache template, convert it into
  # a Ruby string by transforming Mustache tags into interpolated
  # Ruby.
  #
  # You shouldn't use this class directly, instead:
  #
  # >> Mustache.render(template, hash)
  class Template
    attr_reader :source

    # Expects a Mustache template as a string along with a template
    # path, which it uses to find partials. Options may be passed.
    def initialize(source, options = {})
      @source = source
      @options = options
    end

    # Renders the `@source` Mustache template using the given
    # `context`, which should be a simple hash keyed with symbols.
    #
    # The first time a template is rendered, this method is overriden
    # and from then on it is "compiled". Subsequent calls will skip
    # the compilation step and run the Ruby version of the template
    # directly.
    def render(context)
      # Compile our Mustache template into a Ruby string
      compiled = "def render(ctx) #{compile} end"

      # Here we rewrite ourself with the interpolated Ruby version of
      # our Mustache template so subsequent calls are very fast and
      # can skip the compilation stage.
      instance_eval(compiled, __FILE__, __LINE__ - 1)

      # Call the newly rewritten version of #render
      render(context)
    end

    # Does the dirty work of transforming a Mustache template into an
    # interpolation-friendly Ruby string.
    def compile(src = @source)
      Generator.new(@options).compile(tokens(src))
    end
    alias_method :to_s, :compile

    # Returns an array of tokens for a given template.
    #
    # @return [Array] Array of tokens.
    #
    def tokens(src = @source)
      Parser.new(@options).compile(src)
    end

    # Produces a verifiable audit of where the template actually reads data.
    #
    # Because customers may change delimiters in the middle of a template to
    # keep example text intact, a naive scan for `{{ ... }}` cannot tell which
    # occurrences are real reads and which have become plain body text. This
    # walks the positions emitted by the parser while it compiled the source,
    # so it knows:
    #
    # * every tag that genuinely reads a field, the field path it reads and
    #   the exact source span it occupies (`#data_reads`);
    # * every delimiter boundary, i.e. where the active delimiters change
    #   (`#delimiter_changes`);
    # * every `{{ ... }}` span that is *not* a tag under the active delimiters
    #   and is therefore literal body text (`#literal_tags`).
    #
    # The audit is memoized in its own cache. It never touches the compiled
    # `#render` method, so calling it neither compiles the template nor
    # invalidates the render cache, and rendering never clears the audit.
    #
    # @return [Mustache::Template::Audit]
    def audit
      @audit ||= Audit.build(@source, audit_positions)
    end

    # Returns an array of tags.
    #
    # Tags that belong to sections will be of the form `section1.tag`.
    #
    # @return [Array] Returns an array of tags.
    #
    def tags
      Template.recursor(tokens, []) do |token, section|
        if [:etag, :utag].include?(token[1])
          [ new_token=nil, new_section=nil, result=((section + [token[2][2][0]]).join('.')), stop=true ]
        elsif [:section, :inverted_section].include?(token[1])
          [ new_token=token[4], new_section=(section + [token[2][2][0]]), result=nil, stop=false ]
        else
          [ new_token=token, new_section=section, result=nil, stop=false ]
        end
      end.flatten.reject(&:nil?).uniq
    end

    # Returns an array of sections.
    #
    # Sections that belong to other sections will be of the form `section1.childsection`
    #
    # @return [Array] Returns an array of section.
    #
    def sections
      Template.recursor(tokens, []) do |token, section|
        if [:section, :inverted_section].include?(token[1])
          new_section=(section + [token[2][2][0]])
          [ new_token=token[4], new_section, result=new_section.join('.'), stop=false ]
        else
          [ new_token=token, new_section=section, result=nil, stop=false ]
        end
      end.flatten.reject(&:nil?).uniq
    end

    # Returns an array of partials.
    #
    # Partials that belong to sections are included, but the section name is not preserved
    #
    # @return [Array] Returns an array of partials.
    #
    def partials
      Template.recursor(tokens, []) do |token, section|
        if token[1] == :partial
          [ new_token=token, new_section=section, result=token[2], stop=true ]
        else
          [ new_token=token, new_section=section, result=nil, stop=false ]
        end
      end.flatten.reject(&:nil?).uniq
    end


    # Simple recursive iterator for tokens
    def self.recursor(toks, section, &block)
      toks.map do |token|
        next unless token.is_a? Array

        if token.first == :mustache
          new_token, new_section, result, stop = yield(token, section)
          [ result ] + ( stop ? [] : recursor(new_token, new_section, &block))
        else
          recursor(token, section, &block)
        end
      end
    end

    private

    # Parses the source once with source-position tracking enabled and returns
    # the parser's ordered tag positions. Kept separate from `#tokens` so the
    # audit never depends on (or disturbs) the render compilation path.
    def audit_positions
      options = (@options || {}).merge(source_position: true)
      parser = Parser.new(options)
      parser.compile(@source)
      parser.positions
    end

    # An Audit is the verifiable result of walking a template's source
    # positions. It is a plain, serializable value object with no behavior
    # beyond convenience readers so it can be rendered directly by a preview.
    class Audit
      # Tags that read a value from the context at render time.
      attr_reader :data_reads

      # Set-delimiter tags, describing a boundary at which delimiters change.
      attr_reader :delimiter_changes

      # `{{ ... }}` spans that are ordinary body text because `{{ }}` is not
      # the active delimiter at that point in the template.
      attr_reader :literal_tags

      # Every parser-recorded position, in source order.
      attr_reader :positions

      def initialize(data_reads, delimiter_changes, literal_tags, positions)
        @data_reads = data_reads
        @delimiter_changes = delimiter_changes
        @literal_tags = literal_tags
        @positions = positions
      end

      # Distinct field paths actually read, in first-use order.
      def fields
        @data_reads.map { |read| read[:field] }.uniq
      end

      # Builds an Audit from raw source and the parser's recorded positions.
      def self.build(source, positions)
        data_reads = []
        delimiter_changes = []

        positions.each do |record|
          case record[:type]
          when :etag, :utag, :section, :inverted_section, :partial
            data_reads << data_read(record)
          when :delimiter
            delimiter_changes << delimiter_change(record)
          end
        end

        new(data_reads, delimiter_changes, literals(source, positions), positions)
      end

      def self.data_read(record)
        {
          type: record[:type],
          field: record[:fetch].join('.'),
          line: record[:line],
          column: record[:column],
          start: record[:start],
          end: record[:end],
          otag: record[:otag],
          ctag: record[:ctag]
        }
      end

      def self.delimiter_change(record)
        otag, ctag = record[:content].split(' ', 2)
        {
          line: record[:line],
          column: record[:column],
          start: record[:start],
          end: record[:end],
          previous_otag: record[:otag],
          previous_ctag: record[:ctag],
          otag: otag,
          ctag: ctag
        }
      end

      # Finds every `{{ ... }}` span in the source that does not overlap a
      # real, parser-recognized tag (including set-delimiter tags). Such spans
      # can only be literal text: if `{{ }}` were the active delimiter the
      # parser would have consumed them.
      def self.literals(source, positions)
        recognized = positions.map { |record| record[:start]...record[:end] }

        byte_source = source.to_s.dup.force_encoding("BINARY")
        scanner = StringScanner.new(byte_source)
        results = []

        until scanner.eos?
          break if scanner.scan_until(/\{\{/).nil?

          opening_end = scanner.pos
          next if scanner.scan_until(/\}\}/).nil?

          span = (opening_end - 2)...scanner.pos
          inner = byte_source.byteslice(opening_end...(scanner.pos - 2))
          line, column = line_and_column(byte_source, span.begin)

          results << {
            line: line,
            column: column,
            start: span.begin,
            end: span.end,
            text: byte_source.byteslice(span).force_encoding(source.encoding),
            inner: inner.force_encoding(source.encoding)
          } unless recognized.any? { |range| range.cover?(span.begin) || span.cover?(range.begin) }
        end

        results
      end

      # Converts a byte offset into 1-based line and byte-based column numbers,
      # matching the parser's `[lineno, column]` convention. The column points
      # at the opening delimiter, so line one column zero is the first column.
      def self.line_and_column(byte_source, byte_offset)
        return [1, 0] if byte_offset.zero?

        before = byte_source.byteslice(0, byte_offset).to_s
        lines = before.split("\n", -1)
        column = lines.last.size - 1
        column = 0 if lines.one? && column < 0
        [lines.size, column]
      end
    end
  end
end
