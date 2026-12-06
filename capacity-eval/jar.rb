# frozen_string_literal: true

# CapacityEval::Jar - minimal browser-like cookie jar for the MockRequest
# harness. It stores the raw cookie-value substring exactly as it appears on
# the wire in a Set-Cookie header (Rack percent-escapes values such as the
# base64 padding '=' into '%3D'); echoing those raw values back in the
# Cookie header is what a real browser does, and Rack's parser unescapes them.

module CapacityEval
  module Jar
    module_function

    def set_cookie_lines(headers)
      Array(headers['Set-Cookie']).select { |line| line.is_a?(String) }
    end

    def session_line(headers, key)
      set_cookie_lines(headers).find { |line| line.start_with?("#{key}=") }
    end

    # Raw wire cookie value for +key+ from a Set-Cookie response header.
    def wire_value(headers, key)
      line = session_line(headers, key)
      raise "no Set-Cookie for #{key.inspect} in #{headers['Set-Cookie'].inspect}" unless line

      line.split('=', 2).last.split(';', 2).first
    end

    # { name => raw_wire_value } for every cookie in the response.
    def from_response(headers)
      jar = {}
      set_cookie_lines(headers).each do |line|
        pair = line.split(';', 2).first
        name, value = pair.split('=', 2)
        jar[name] = value
      end
      jar
    end

    # Build a Cookie request header value from a jar map.
    def cookie_header(jar)
      jar.map { |name, value| "#{name}=#{value}" }.join('; ')
    end

    # Render a full HTTP request header line for size accounting.
    def header_line(name, value)
      "#{name}: #{value}"
    end

    # Render one Set-Cookie header line with CRLF for raw header-block bytes.
    def wire_header_block(lines)
      lines.map { |line| "Set-Cookie: #{line}\r\n" }.join
    end
  end
end
