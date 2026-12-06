# frozen_string_literal: true

# Optional real-socket companion for the capacity assessment.
#
# The automated runner (run_eval.rb) drives the exact same Rack middleware via
# Rack::MockRequest and captures the real Set-Cookie header strings. This
# server additionally lets you inspect raw HTTP response headers over a real
# TCP socket (useful if you want curl -i / a browser cookie jar):
#
#   .feedback/bundle-env exec ruby capacity-eval/serve.rb            # :9292
#   PORT=9300 .feedback/bundle-env exec ruby capacity-eval/serve.rb
#
# Then, in another terminal:
#   curl -i 'http://127.0.0.1:9292/prefs/set?group=a&u=2156'
#   curl -i -c /tmp/cap-jar.txt 'http://127.0.0.1:9292/prefs/set?group=a&u=2156'
#   curl -i -b /tmp/cap-jar.txt 'http://127.0.0.1:9292/prefs/get'
#   curl -i 'http://127.0.0.1:9292/prefs/set?group=b&u=2156'   # matched UI length -> capacity failure

require 'socket'
require 'stringio'
require 'rack'

require_relative '../lib/rack/session/cookie'
require_relative 'pref_datasets'
require_relative 'local_app'

module CapacityServe
  module_function

  def build_stack
    app = CapacityEval::PrefApp.new
    Rack::Session::Cookie.new(
      app,
      key: CapacityEval::PrefDatasets::KEY,
      secrets: [CapacityEval::PrefDatasets::NEW_SECRET]
    )
  end

  # Parse one raw HTTP/1.x request (GET only in this demo) and return the
  # full raw response bytes a socket server would write.
  def handle_raw_request(raw, stack)
    head, _sep, _rest = raw.force_encoding(Encoding::BINARY).partition("\r\n\r\n")
    lines = head.split("\r\n")
    request_line = lines.first.to_s
    method, target, _protocol = request_line.split(' ', 3)
    path, query = target.to_s.split('?', 2)
    query ||= ''

    headers = {}
    lines[1..].each do |line|
      key, value = line.split(':', 2)
      headers[key.to_s.downcase] = value.to_s.strip unless key.nil?
    end

    env = {
      'REQUEST_METHOD' => method.to_s,
      'SCRIPT_NAME' => '',
      'PATH_INFO' => path.to_s,
      'QUERY_STRING' => query,
      'SERVER_NAME' => '127.0.0.1',
      'SERVER_PORT' => ENV.fetch('PORT', '9292'),
      'SERVER_PROTOCOL' => 'HTTP/1.1',
      'RACK_URL_SCHEME' => 'http',
      'rack.version' => Rack::VERSION,
      'rack.input' => StringIO.new(''),
      'rack.errors' => $stderr,
      'HTTP_COOKIE' => headers['cookie'].to_s
    }

    status, response_headers, body = stack.call(env)
    body_text = Array(body).join
    reason = Rack::Utils::HTTP_STATUS_CODES[status] || 'OK'

    out = +"HTTP/1.1 #{status} #{reason}\r\n"
    response_headers.each do |key, value|
      Array(value).each { |header_value| out << "#{key}: #{header_value}\r\n" }
    end
    has_length = response_headers.keys.any? { |key| key.to_s.downcase == 'content-length' }
    out << "Content-Length: #{body_text.bytesize}\r\n" unless has_length
    out << "Connection: close\r\n\r\n"
    out << body_text
    out
  rescue StandardError => error
    body = { ok: false, error: "#{error.class}: #{error.message}" }.to_json
    "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\n" \
      "Content-Length: #{body.bytesize}\r\nConnection: close\r\n\r\n#{body}"
  end

  def index_html(port)
    <<~HTML
      <!doctype html><meta charset="utf-8"><title>capacity eval</title>
      <h1>Rack Cookie capacity eval</h1>
      <ul>
        <li><a href="/prefs/set?group=a&u=2156">A: flat ASCII, matched 2156 UI chars (near-limit success)</a></li>
        <li><a href="/prefs/set?group=b&u=2156">B: nested CJK, same 2156 UI chars (capacity failure)</a></li>
        <li><a href="/prefs/get">/prefs/get (use a cookie jar)</a></li>
        <li><a href="/health">/health</a></li>
      </ul>
      <p>Use <code>curl -i -c jar.txt</code> / <code>curl -i -b jar.txt</code> to inspect raw headers and round-trips.</p>
      <p>Listening on 127.0.0.1:#{port}; assessment evidence: capacity-eval/results/transcript.txt</p>
    HTML
  end
end

if __FILE__ == $PROGRAM_NAME
  port = ENV.fetch('PORT', '9292').to_i
  stack = CapacityServe.build_stack
  server = TCPServer.new('127.0.0.1', port)
  puts "capacity-eval serve: http://127.0.0.1:#{port}/  (Ctrl-C to stop)"
  loop do
    client = server.accept
    begin
      raw = client.readpartial(65_536)
      if raw.include?("\r\n\r\n")
        request_line = raw.split("\r\n").first.to_s
        if request_line.split(' ')[1] == '/'
          body = CapacityServe.index_html(port)
          response = "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n" \
                     "Content-Length: #{body.bytesize}\r\nConnection: close\r\n\r\n#{body}"
        else
          response = CapacityServe.handle_raw_request(raw, stack)
        end
        client.write(response)
      end
    rescue EOFError, Errno::ECONNRESET
      # client went away
    ensure
      client.close rescue nil
    end
  end
end
