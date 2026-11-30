# frozen_string_literal: true

module LogrageReconciliation
  # Parses the subset of Ruby literals that Hash#inspect / Array#inspect emit:
  # hashes (symbol keys with ":key =>"/"key:" and string keys with "=>"),
  # arrays, bare symbols, single/double quoted strings, integers, floats,
  # true, false and nil.
  #
  # The parser deliberately never calls Kernel#eval: untrusted log lines must
  # not be executed. On failure it raises ParseError carrying the 1-based line
  # and column of the offending token, so the read pipeline can report exactly
  # where an archive record breaks.
  class RubyLiteralParser
    class ParseError < StandardError
      attr_reader :line, :column

      def initialize(message, line, column)
        @line = line
        @column = column
        super("#{message} (line #{line}, column #{column})")
      end
    end

    Token = Struct.new(:kind, :value, :line, :column, keyword_init: true)

    class Cursor
      attr_reader :index, :line, :column

      def initialize(source)
        @source = source
        @index = 0
        @line = 1
        @column = 1
      end

      def char
        @source[@index]
      end

      def at(offset)
        @source[@index + offset]
      end

      def end?
        @index >= @source.length
      end

      def advance(chars = 1)
        chars.times do
          break if end?

          if char == "\n"
            @line += 1
            @column = 1
          else
            @column += 1
          end
          @index += 1
        end
      end

      def position
        [@line, @column]
      end
    end

    def self.parse(source)
      new(source).parse
    end

    def initialize(source)
      @source = source
      @tokens = tokenize(source)
      @pos = 0
    end

    def parse
      value = parse_value
      raise unexpected(peek, 'end of input') unless peek.nil?

      value
    end

    private

    def tokenize(source)
      tokens = []
      cursor = Cursor.new(source)

      until cursor.end?
        char = cursor.char

        if char =~ /[ \t\r\n]/
          cursor.advance
          next
        end

        start_line, start_column = cursor.position

        case char
        when '{'
          tokens << Token.new(kind: :open_hash, value: char, line: start_line, column: start_column)
          cursor.advance
        when '}'
          tokens << Token.new(kind: :close_hash, value: char, line: start_line, column: start_column)
          cursor.advance
        when '['
          tokens << Token.new(kind: :open_array, value: char, line: start_line, column: start_column)
          cursor.advance
        when ']'
          tokens << Token.new(kind: :close_array, value: char, line: start_line, column: start_column)
          cursor.advance
        when ','
          tokens << Token.new(kind: :comma, value: char, line: start_line, column: start_column)
          cursor.advance
        when '='
          if cursor.at(1) == '>'
            tokens << Token.new(kind: :rocket, value: '=>', line: start_line, column: start_column)
            cursor.advance(2)
          else
            raise ParseError.new("unexpected '='", start_line, start_column)
          end
        when ':'
          # Classic symbol key ":name =>" (the colon precedes the identifier).
          # The modern shorthand "name:" is handled in the identifier branch.
          # A bare ":name" without a trailing rocket is just a symbol value.
          if cursor.at(1) =~ /[A-Za-z_@$]/
            symbol, size = scan_identifier(source, cursor.index + 1)
            after = cursor.index + 1 + size
            if source[after] == '=' && source[after + 1] == '>'
              tokens << Token.new(kind: :symbol_key, value: symbol.to_sym, line: start_line, column: start_column)
              cursor.advance(size + 1)
            else
              tokens << Token.new(kind: :symbol, value: symbol.to_sym, line: start_line, column: start_column)
              cursor.advance(size + 1)
            end
          else
            tokens << Token.new(kind: :colon, value: ':', line: start_line, column: start_column)
            cursor.advance
          end
        when '"', "'"
          string, size = scan_string(source, cursor.index, char, start_line, start_column)
          tokens << Token.new(kind: :string, value: string, line: start_line, column: start_column)
          cursor.advance(size)
        when /[-+0-9]/
          number, size = scan_number(source, cursor.index)
          if size.zero?
            raise ParseError.new("unexpected '#{char}'", start_line, start_column)
          end

          tokens << Token.new(kind: :number, value: number, line: start_line, column: start_column)
          cursor.advance(size)
        when /[A-Za-z_]/
          word, size = scan_identifier(source, cursor.index)
          after = cursor.index + size
          separator = source[after]
          if word =~ /\A(?:nil|true|false)\z/ && separator !~ /[A-Za-z0-9_!?]/
            emit_keyword(tokens, word, start_line, start_column)
            cursor.advance(size)
          elsif separator == ':'
            # Modern Hash#inspect shorthand: "request_id: value". The
            # identifier and its colon are claimed together here, so the
            # main loop skips the colon on its next iteration.
            tokens << Token.new(kind: :symbol_key, value: word.to_sym, line: start_line, column: start_column)
            tokens << Token.new(kind: :colon, value: ':', line: start_line, column: start_column + size)
            cursor.advance(size + 1)
          else
            tokens << Token.new(kind: :symbol, value: word.to_sym, line: start_line, column: start_column)
            cursor.advance(size)
          end
        else
          raise ParseError.new("unexpected '#{char}'", start_line, start_column)
        end
      end

      tokens
    end

    def emit_keyword(tokens, word, line, column)
      case word
      when 'nil' then tokens << Token.new(kind: :null, value: nil, line: line, column: column)
      when 'true' then tokens << Token.new(kind: :true, value: true, line: line, column: column)
      when 'false' then tokens << Token.new(kind: :false, value: false, line: line, column: column)
      end
    end

    def scan_identifier(source, start)
      cursor = start
      cursor += 1 while cursor < source.length && source[cursor] =~ /[A-Za-z0-9_!?]/
      [source[start...cursor], cursor - start]
    end

    def scan_string(source, start, quote, line, column)
      cursor = start + 1
      result = String.new
      while cursor < source.length
        char = source[cursor]
        if char == '\\'
          next_char = source[cursor + 1]
          if quote == '"'
            result << decode_escape(next_char)
          else
            # Single quoted strings only escape \\ and \'; anything else
            # keeps both characters, matching Ruby's literal semantics.
            result << (next_char == "'" || next_char == '\\' ? next_char.to_s : "\\#{next_char}")
          end
          cursor += 2
        elsif char == quote
          return [result, cursor - start + 1]
        else
          result << char
          cursor += 1
        end
      end
      raise ParseError.new('unterminated string', line, column)
    end

    def decode_escape(char)
      case char
      when 'n' then "\n"
      when 't' then "\t"
      when 'r' then "\r"
      when '\\' then '\\'
      when '"' then '"'
      when '0' then "\0"
      else char.to_s
      end
    end

    def scan_number(source, start)
      cursor = start
      cursor += 1 if source[cursor] == '-' || source[cursor] == '+'
      digits_start = cursor
      cursor += 1 while cursor < source.length && source[cursor] =~ /[0-9]/
      return [nil, 0] if cursor == digits_start

      if source[cursor] == '.' && source[cursor + 1] =~ /[0-9]/
        cursor += 1
        cursor += 1 while cursor < source.length && source[cursor] =~ /[0-9]/
        [Float(source[start...cursor]), cursor - start]
      else
        [Integer(source[start...cursor]), cursor - start]
      end
    end

    def peek
      @tokens[@pos]
    end

    def advance_token
      token = @tokens[@pos]
      @pos += 1
      token
    end

    def expect(kind, description)
      token = peek
      return advance_token if token && token.kind == kind

      raise unexpected(token, description)
    end

    def unexpected(token, expected)
      if token.nil?
        lines = @source.lines
        last_line = [lines.length, 1].max
        last_column = (lines.last || '').length + 1
        ParseError.new("unexpected end of input, expected #{expected}", last_line, last_column)
      else
        ParseError.new("unexpected #{token.kind} #{token.value.inspect}, expected #{expected}", token.line, token.column)
      end
    end

    def parse_value
      token = peek
      raise unexpected(nil, 'a value') if token.nil?

      case token.kind
      when :open_hash then parse_hash
      when :open_array then parse_array
      when :string, :number, :null, :true, :false, :symbol then advance_token.value
      else raise unexpected(token, 'a value')
      end
    end

    def parse_array
      expect(:open_array, "'['")
      array = []
      return array.tap { expect(:close_array, "']'") } if peek&.kind == :close_array

      loop do
        array << parse_value
        token = peek
        break if token&.kind == :close_array
        raise unexpected(token, "',' or ']'") unless token&.kind == :comma

        advance_token
        raise unexpected(peek, "a value or ']'") if peek&.kind == :close_array
      end
      expect(:close_array, "']'")
      array
    end

    def parse_hash
      expect(:open_hash, "'{'")
      hash = {}
      return hash.tap { expect(:close_hash, "'}'") } if peek&.kind == :close_hash

      loop do
        key = parse_hash_key
        hash[key] = parse_value
        token = peek
        break if token&.kind == :close_hash
        raise unexpected(token, "',' or '}'") unless token&.kind == :comma

        advance_token
        raise unexpected(peek, "a key or '}'") if peek&.kind == :close_hash
      end
      expect(:close_hash, "'}'")
      hash
    end

    def parse_hash_key
      token = peek
      case token&.kind
      when :symbol_key
        advance_token
        # "name:" shorthand carries its own colon token; the classic
        # ":name =>" form goes straight to the rocket.
        expect(:colon, "':' or '=>'") if peek&.kind == :colon
        expect(:rocket, "'=>'") if peek&.kind == :rocket
        token.value
      when :symbol, :string
        key = advance_token.value
        expect(:rocket, "'=>'")
        key
      else
        raise unexpected(token, 'a hash key')
      end
    end
  end
end
