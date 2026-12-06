# frozen_string_literal: true
#
# Reproducible observer for Rack::Test::Session#follow_redirect!.
#
# Run from the repository root:
#
#   ruby -Ilib .feedback/redirect_follow_probe.rb
#
# The sandbox used while producing this file cannot bind TCP ports
# (TCPServer.new raises Errno::EPERM), so this probe opens no sockets and
# does not inspect bytes on the wire.  It sits at the Rack call boundary,
# where a server would hand an env to the application.  Two logical virtual
# hosts ("alpha.example" and "beta.example") are distinct recorder objects
# selected by HTTP_HOST, and each logs every call with method, path, query,
# content headers, raw rack.input bytes and hex.  This shows exactly what the
# application is handed; it is not socket-level evidence of HTTP/1.1 framing.

require 'rack/test'
require 'json'
require 'stringio'

module RedirectFollowProbe
  ALPHA = 'alpha.example'
  BETA = 'beta.example'

  # A rack.input that keeps every byte read by the application but cannot be
  # rewound.  This models Rack 3 input that follow_redirect! cannot replay
  # byte-for-byte.
  class NonRewindableInput
    attr_reader :captured

    def initialize(data)
      @io = StringIO.new(data)
      @captured = String.new(encoding: Encoding::BINARY)
    end

    def read(*args)
      chunk = @io.read(*args)
      @captured << chunk.b if chunk
      chunk
    end

    def gets(*args)
      chunk = @io.gets(*args)
      @captured << chunk.b if chunk
      chunk
    end

    def each
      while (line = gets)
        yield line
      end
    end

    def size
      @io.size
    end

    def set_encoding(*args)
      @io.set_encoding(*args)
    end
  end

  # One in-process recorder per registered virtual host.  The application
  # consumes the body like a real app: Rack::Request#POST for parseable media
  # types.  For a rewindable input, the recorder reads the bytes before the app
  # parses them; follow_redirect! can still rewind that StringIO.  For a
  # non-rewindable input, it reports the bytes the app actually read.
  class HostRecorder
    attr_reader :name, :calls

    def initialize(name)
      @name = name
      @calls = []
    end

    def call(env)
      input = env['rack.input']
      parsed = nil
      raw = nil

      if input
        if input.is_a?(NonRewindableInput)
          if form?(env)
            parsed = Rack::Request.new(env).POST
            raw = input.captured.dup
          else
            raw = input.read
          end
        else
          raw = input.read
          parsed = Rack::Utils.parse_nested_query(raw.to_s) if form?(env)
        end
      end

      @calls << {
        host: @name,
        method: env['REQUEST_METHOD'],
        http_host: env['HTTP_HOST'],
        server_name: env['SERVER_NAME'],
        server_port: env['SERVER_PORT'],
        scheme: env['rack.url_scheme'],
        https: env['HTTPS'],
        path: env['PATH_INFO'],
        query: env['QUERY_STRING'],
        content_type: env['CONTENT_TYPE'],
        content_length: env['CONTENT_LENGTH'],
        referer: env['HTTP_REFERER'],
        input_present: !input.nil?,
        raw_body: raw,
        raw_hex: raw&.unpack1('H*'),
        parsed_post: parsed
      }
    end

    private

    def form?(env)
      type = env['CONTENT_TYPE'].to_s.split(';').first
      type == 'application/x-www-form-urlencoded' || type == 'multipart/form-data'
    end
  end

  # Dispatches on HTTP_HOST so each host has its own log.  The first call
  # returns the declared redirect; later calls return 200.
  class TwoHostApp
    attr_reader :hosts, :dispatch_log

    def initialize(status:, location:)
      @status = status
      @location = location
      @hosts = {
        ALPHA => HostRecorder.new(ALPHA),
        BETA => HostRecorder.new(BETA)
      }
      @dispatch_log = []
    end

    def app
      lambda do |env|
        host = env['HTTP_HOST'].to_s.sub(/:\d+\z/, '')
        recorder = @hosts[host] || (@hosts[host] = HostRecorder.new(host))
        @dispatch_log << {
          host: host,
          method: env['REQUEST_METHOD'],
          path: env['PATH_INFO'],
          query: env['QUERY_STRING']
        }
        recorder.call(env)
        if @dispatch_log.length == 1
          [@status, { 'location' => @location }, []]
        else
          [200, { 'content-type' => 'text/plain' }, ["done at #{host}"]]
        end
      end
    end
  end

  module_function

  def scenario(label, status:, location:, body:, content_type: nil, input_kind: :string,
               session_host: nil, default_host: ALPHA, initial_uri: '/index/start?old=1')
    app = TwoHostApp.new(status: status, location: location)
    session = Rack::Test::Session.new(app.app, default_host)
    session.env('HTTP_HOST', session_host) if session_host

    input = input_kind == :nonrewindable ? NonRewindableInput.new(body) : body
    env = content_type ? { 'CONTENT_TYPE' => content_type } : {}
    session.post(initial_uri, input, env)

    first_url = session.last_request.url
    first_status = session.last_response.status
    first_location = session.last_response['Location']
    first_env = session.last_request.env

    session.follow_redirect!

    puts "\n=== #{label} ==="
    puts "declared_status=#{status} declared_location=#{location.inspect} initial_uri=#{initial_uri.inspect}"
    puts "session_default_host=#{session.default_host.inspect} env_persistent_HOST=#{session_host.inspect}"
    puts "call1 status=#{first_status} Location=#{first_location.inspect} request.url=#{first_url} env_HOST=#{first_env['HTTP_HOST']} SERVER_NAME=#{first_env['SERVER_NAME']}"
    puts "call2 status=#{session.last_response.status} request.url=#{session.last_request.url} env_HOST=#{session.last_request.env['HTTP_HOST']} SERVER_NAME=#{session.last_request.env['SERVER_NAME']}"
    app.hosts.each_value do |host|
      next if host.calls.empty?

      puts "recorder #{host.name}:"
      host.calls.each_with_index do |call, index|
        puts "  call #{index + 1}: #{JSON.generate(call.reject { |k, _| k == :raw_hex })}"
        puts "  call #{index + 1} raw_hex=#{call[:raw_hex].inspect}"
      end
    end
  end
end

if $PROGRAM_NAME == __FILE__
  cases = [
    # 303 vs 307/308 with a normal form body generated from params
    ['303 form body, relative path+query location',
     { status: 303, location: 'next?new=2', body: { 'name' => 'Ada', 'role' => 'admin' } }],
    ['307 form body, relative path+query location',
     { status: 307, location: 'next?new=2', body: { 'name' => 'Ada', 'role' => 'admin' } }],
    ['308 form body, relative path+query location',
     { status: 308, location: 'next?new=2', body: { 'name' => 'Ada', 'role' => 'admin' } }],

    # caller-supplied raw JSON body
    ['303 caller JSON body, query-only relative location',
     { status: 303, location: '?new=2', body: '{"count":1}', content_type: 'application/json' }],
    ['307 caller JSON body, query-only relative location',
     { status: 307, location: '?new=2', body: '{"count":1}', content_type: 'application/json' }],
    ['308 caller JSON body, relative path+query location',
     { status: 308, location: 'next?new=2', body: '{"count":1}', content_type: 'application/json' }],

    # explicit absolute location naming the other registered host
    ['303 caller JSON, absolute beta location',
     { status: 303, location: 'http://beta.example/index/next?new=2', body: '{"count":1}', content_type: 'application/json' }],
    ['307 caller JSON, absolute beta location',
     { status: 307, location: 'http://beta.example/index/next?new=2', body: '{"count":1}', content_type: 'application/json' }],
    ['308 caller JSON, absolute beta location',
     { status: 308, location: 'http://beta.example/index/next?new=2', body: '{"count":1}', content_type: 'application/json' }],

    # non-rewindable input, application consumes it (normal Rack 3 behavior)
    ['307 non-rewindable form, app parses body',
     { status: 307, location: 'next?new=2', body: 'b=2&a=1&a=3&sp=a+b',
       content_type: 'application/x-www-form-urlencoded', input_kind: :nonrewindable }],
    ['307 non-rewindable JSON, app reads body',
     { status: 307, location: 'next?new=2', body: '{"count":1}',
       content_type: 'application/json', input_kind: :nonrewindable }],

    # session-wide Host overrides an explicit Location host on the replay
    ['307 caller JSON, absolute beta location, persistent Host alpha',
     { status: 307, location: 'http://beta.example/index/next?new=2', body: '{"count":1}',
       content_type: 'application/json', session_host: RedirectFollowProbe::ALPHA }],
    ['307 caller form, absolute beta location, persistent Host alpha',
     { status: 307, location: 'http://beta.example/index/next?new=2', body: { 'name' => 'Ada' },
       session_host: RedirectFollowProbe::ALPHA }],

    # explicit beta initial URI while persistent Host says alpha
    ['307 explicit beta initial URI, persistent Host alpha',
     { status: 307, location: '/index/next?new=2', body: '{"count":1}',
       content_type: 'application/json', session_host: RedirectFollowProbe::ALPHA,
       initial_uri: 'http://beta.example/index/start?old=1' }],

    # explicit beta initial URI with beta as the session default host
    ['307 explicit beta initial URI, session default beta',
     { status: 307, location: 'next?new=2', body: '{"count":1}',
       content_type: 'application/json', default_host: RedirectFollowProbe::BETA,
       initial_uri: 'http://beta.example/index/start?old=1' }]
  ]

  cases.each { |label, options| RedirectFollowProbe.scenario(label, **options) }
end
