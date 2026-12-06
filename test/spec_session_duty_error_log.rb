# frozen_string_literal: true

require_relative 'helper'
require 'rack/mock'
require 'rack/lint'
require 'rack/utils'
require 'json'
require 'base64'

require_relative '../lib/rack/session/cookie'

# Regression for the boundary between Rack::Session::Cookie and the shared
# duty-system log that consumes env['rack.errors'].
#
# Two sessions (alpha and beta) send interleaved real requests through one
# middleware stack and one in-memory log collector. The script covers an
# expired/rejected credential, a deferred save, a commit-time encoding
# failure and a successful renewal. Each public record may only carry the
# reached stage and the request-bound session code; the raw Cookie, its
# decoded payload and the encoding error variable must stay at the request
# boundary and never reach the shared collector.
class DutyLogCollector
  CanonicalRecord = Struct.new(:step_id, :stage, :session, :raw)
  StepResult = Struct.new(
    :step_id, :action, :response, :status, :body, :set_cookie, :cookie_value, :sink,
    keyword_init: true
  )

  def initialize
    @envelopes = []
    @mutex = Mutex.new
  end

  def sink(step_id, bound_code)
    DutyRequestSink.new(self, step_id, bound_code)
  end

  def append(entry)
    @mutex.synchronize { @envelopes << entry }
  end

  def envelopes_for(step_id)
    @envelopes.select { |entry| entry[:step_id] == step_id }
  end

  def raw_text
    @envelopes.map { |entry| entry[:line] }.join
  end

  def canonical_records(step_id = nil)
    rows = step_id ? envelopes_for(step_id) : @envelopes
    records = []
    rows.each do |entry|
      match = entry[:line].match(/\Arack-session stage=([A-Za-z0-9_:-]+) session=([A-Za-z0-9._:-]+)\n?\z/)
      records << CanonicalRecord.new(entry[:step_id], match[1], match[2], entry[:line]) if match
    end
    records
  end
end

# IO-like per-request view of the shared collector. Rack writes
# env['rack.errors'] inside the request that owns the environment, so tagging
# every write with the script step id gives request-bound attribution instead
# of searching the shared text for a session display value.
class DutyRequestSink
  def initialize(collector, step_id, bound_code)
    @collector = collector
    @step_id = step_id
    @bound_code = bound_code
    @buffer = +''
  end

  attr_reader :buffer, :step_id, :bound_code

  def puts(*args)
    line = args.map { |arg| arg.is_a?(String) ? arg : arg.to_s }.join(' ')
    line << "\n" unless line.end_with?("\n")
    write(line)
    nil
  end

  def write(string)
    string = string.to_s
    @buffer << string
    @collector.append(step_id: @step_id, bound_code: @bound_code, line: string)
    string.bytesize
  end

  def flush
  end

  def rewind
    0
  end

  def read
    @buffer
  end

  def closed?
    false
  end
end

# Deterministic session codes, consumed in generation order so the scenario can
# assert the exact code bound to each request and each renewal.
class DutySequenceSid
  def initialize(codes)
    @codes = codes.dup
  end

  def hex(_bits)
    @codes.shift || raise('unexpected session id generation')
  end
end

# Test double for the actual commit-time encoding step. Real encoding runs for
# every step except the scripted failure, whose error text deliberately embeds
# the OTHER session's display code and a decoded session value.
class DutyScriptedEncodingCookie < Rack::Session::Cookie
  attr_reader :encoding_failures

  def initialize(app, options = {})
    @encoding_failures = []
    @collision_code = options.delete(:collision_code)
    @collision_marker = options.delete(:collision_marker)
    @fail_marker = options.delete(:fail_marker) || 'encode_boom'
    super(app, options)
  end

  def encode_session_data(session)
    if session.is_a?(Hash) && session.key?(@fail_marker)
      error = RuntimeError.new(
        "commit encoding failure for #{@fail_marker}; " \
        "display value #{@collision_code} is the other interleaved session's code; " \
        "decoded session value #{@collision_marker} must not enter the shared log"
      )
      @encoding_failures << error
      raise error
    end
    super
  end
end

describe 'Duty error-channel session boundary' do
  ALPHA_CODE = 'alpha-' + 'a' * 58
  BETA_CODE = 'beta-' + 'b' * 59
  BETA_FRESH_CODE = 'beta-fresh-' + 'd' * 53
  ALPHA_RENEWED_CODE = 'alpha-renewed-' + 'c' * 50
  DUTY_SECRET = '0123456789abcdef' * 4

  ALPHA_SECRET = 'alpha-decoded-secret-7f3a9c'
  BETA_SECRET = 'beta-decoded-secret-2b8e1d'
  ALPHA_DEFER_SECRET = 'alpha-deferred-secret-4d2f'
  ALPHA_RENEW_SECRET = 'alpha-renewed-secret-91ab'
  BETA_FRESH_SECRET = 'beta-after-expiry-secret-6c0e'

  def duty_app
    @duty_app ||= lambda do |env|
      session = env['rack.session']
      case env['duty_action']
      when 'alpha-open'
        session['team_marker'] = ALPHA_SECRET
      when 'beta-open'
        session['team_marker'] = BETA_SECRET
      when 'alpha-defer'
        env['rack.session.options'][:defer] = true
        session['deferred_note'] = ALPHA_DEFER_SECRET
      when 'beta-expired'
        session['after_expiry'] = BETA_FRESH_SECRET
      when 'beta-encode-fail'
        session['encode_boom'] = true
        session['team_marker'] = BETA_SECRET
      when 'alpha-renew'
        env['rack.session.options'][:renew] = true
        session['renew_note'] = ALPHA_RENEW_SECRET
      when 'read-json'
        view = {}
        session.to_hash.each do |key, value|
          view[key] = value.respond_to?(:to_s) ? value.to_s : value
        end
        return Rack::Response.new(JSON.generate(view)).to_a
      end

      Rack::Response.new("ok:#{env['duty_action']}").to_a
    end
  end

  def build_duty_middleware
    DutyScriptedEncodingCookie.new(
      duty_app,
      key: 'rack.session',
      secrets: DUTY_SECRET,
      secure_random: DutySequenceSid.new([ALPHA_CODE, BETA_CODE, BETA_FRESH_CODE, ALPHA_RENEWED_CODE]),
      collision_code: ALPHA_CODE,
      collision_marker: BETA_SECRET
    )
  end

  def run_step(mock_request, collector, step_id, action, cookie_value = nil, bound_code = nil)
    sink = collector.sink(step_id, bound_code)
    options = { 'rack.errors' => sink, 'duty_action' => action }
    options['HTTP_COOKIE'] = "rack.session=#{cookie_value}" if cookie_value
    response = mock_request.get('/', options)
    DutyLogCollector::StepResult.new(
      step_id: step_id,
      action: action,
      response: response,
      status: response.status,
      body: response.body,
      set_cookie: response['Set-Cookie'],
      cookie_value: extract_cookie_value(response['Set-Cookie']),
      sink: sink
    )
  end

  def extract_cookie_value(header)
    return nil if header.nil?
    pair = Array(header).map { |value| value.to_s.split(';', 2).first }
      .find { |candidate| candidate.start_with?('rack.session=') }
    return nil unless pair
    Rack::Utils.unescape(pair.sub(/\Arack\.session=/, ''))
  end

  def decrypt_cookie(middleware, cookie_value)
    middleware.encryptors.first.decrypt(cookie_value)
  end

  def tamper_encrypted_cookie(cookie_value)
    raw = Base64.urlsafe_decode64(cookie_value)
    last = raw.bytesize - 1
    raw.setbyte(last, raw.getbyte(last) ^ 0x01)
    Base64.urlsafe_encode64(raw)
  end

  def public_pairs(collector, step_id)
    collector.canonical_records(step_id).map { |record| [record.stage, record.session] }
  end

  it 'attributes sanitized stage records to interleaved requests and keeps cookies and error variables out of the shared log' do
    collector = DutyLogCollector.new
    middleware = build_duty_middleware
    mock_request = Rack::MockRequest.new(Rack::Lint.new(middleware))

    # 1. Alpha opens a session: the real Set-Cookie carries code ALPHA_CODE.
    alpha_open = run_step(mock_request, collector, '01-alpha-open', 'alpha-open', nil, ALPHA_CODE)
    alpha_open.status.must_equal 200
    alpha_open.cookie_value.wont_be_nil
    alpha_cookie = alpha_open.cookie_value
    alpha_payload = decrypt_cookie(middleware, alpha_cookie)
    alpha_payload['session_id'].to_s.must_equal ALPHA_CODE
    alpha_payload['team_marker'].must_equal ALPHA_SECRET
    public_pairs(collector, '01-alpha-open').must_equal [['committed', ALPHA_CODE]]

    # 2. Beta opens a second, independent session interleaved in the same log.
    beta_open = run_step(mock_request, collector, '02-beta-open', 'beta-open', nil, BETA_CODE)
    beta_open.status.must_equal 200
    beta_cookie = beta_open.cookie_value
    beta_payload = decrypt_cookie(middleware, beta_cookie)
    beta_payload['session_id'].to_s.must_equal BETA_CODE
    beta_payload['team_marker'].must_equal BETA_SECRET
    public_pairs(collector, '02-beta-open').must_equal [['committed', BETA_CODE]]

    # 3. Alpha defers its save: stage record carries Alpha's own code and no
    #    replacement Cookie is issued.
    alpha_defer = run_step(mock_request, collector, '03-alpha-defer', 'alpha-defer', alpha_cookie, ALPHA_CODE)
    alpha_defer.status.must_equal 200
    alpha_defer.cookie_value.must_be_nil
    alpha_defer.sink.buffer.wont_include ALPHA_DEFER_SECRET
    public_pairs(collector, '03-alpha-defer').must_equal [['defer', ALPHA_CODE]]

    # 4. Beta presents a tampered/expired credential: the decrypt error layer
    #    keeps only the generic category; a replacement Beta session is issued.
    tampered_beta_cookie = tamper_encrypted_cookie(beta_cookie)
    beta_expired = run_step(mock_request, collector, '04-beta-expired', 'beta-expired', tampered_beta_cookie, BETA_CODE)
    beta_expired.status.must_equal 200
    beta_expired.sink.buffer.must_match(/Session cookie encryptor error: invalid message\n/)
    beta_expired.sink.buffer.wont_include beta_cookie
    beta_expired.sink.buffer.wont_include BETA_SECRET
    beta_fresh_cookie = beta_expired.cookie_value
    beta_fresh_cookie.wont_be_nil
    beta_fresh_payload = decrypt_cookie(middleware, beta_fresh_cookie)
    beta_fresh_payload['session_id'].to_s.must_equal BETA_FRESH_CODE
    beta_fresh_payload['after_expiry'].must_equal BETA_FRESH_SECRET
    public_pairs(collector, '04-beta-expired').must_equal [['committed', BETA_FRESH_CODE]]

    # 5. Alpha's next request reads the original Cookie: the deferred note was
    #    never delivered to the client, so read-back stays at the saved state.
    alpha_read_after_defer = run_step(
      mock_request, collector, '05-alpha-read-after-defer', 'read-json', alpha_cookie, ALPHA_CODE
    )
    JSON.parse(alpha_read_after_defer.body).must_equal(
      'session_id' => ALPHA_CODE,
      'team_marker' => ALPHA_SECRET
    )
    public_pairs(collector, '05-alpha-read-after-defer').must_equal [['committed', ALPHA_CODE]]

    # 6. Beta fails at commit encoding. The internal error string deliberately
    #    contains Alpha's display code (the collision) plus a decoded value.
    beta_encode_fail = run_step(
      mock_request, collector, '06-beta-encode-fail', 'beta-encode-fail', beta_cookie, BETA_CODE
    )
    beta_encode_fail.status.must_equal 200
    beta_encode_fail.cookie_value.must_be_nil
    middleware.encoding_failures.length.must_equal 1
    internal_error = middleware.encoding_failures.first
    internal_error.message.must_include ALPHA_CODE
    internal_error.message.must_include BETA_SECRET

    # The request-bound public record is attributed to Beta's own code, and the
    # raw error variable never reaches this request's share of the collector.
    public_pairs(collector, '06-beta-encode-fail').must_equal [['encode_failed', BETA_CODE]]
    beta_fail_text = collector.envelopes_for('06-beta-encode-fail').map { |entry| entry[:line] }.join
    beta_fail_text.must_include 'failed to save session. Content dropped.'
    beta_fail_text.wont_include ALPHA_CODE
    beta_fail_text.wont_include BETA_SECRET
    beta_fail_text.wont_include internal_error.message
    beta_fail_text.wont_include 'commit encoding failure'

    # A global text search for the colliding code only finds Alpha's legitimate
    # records; ownership of the failure is established by request binding.
    collector.raw_text.must_include ALPHA_CODE
    collector.canonical_records('06-beta-encode-fail').first.session.must_equal BETA_CODE

    # 7. Alpha renews with the original Cookie: a new code is issued and the
    #    persisted data migrates, while the never-delivered defer note is absent.
    alpha_renew = run_step(mock_request, collector, '07-alpha-renew', 'alpha-renew', alpha_cookie, ALPHA_CODE)
    alpha_renew.status.must_equal 200
    alpha_renewed_cookie = alpha_renew.cookie_value
    alpha_renewed_cookie.wont_be_nil
    alpha_renewed_payload = decrypt_cookie(middleware, alpha_renewed_cookie)
    alpha_renewed_payload['session_id'].to_s.must_equal ALPHA_RENEWED_CODE
    alpha_renewed_payload['team_marker'].must_equal ALPHA_SECRET
    alpha_renewed_payload['renew_note'].must_equal ALPHA_RENEW_SECRET
    alpha_renewed_payload.key?('deferred_note').must_equal false
    public_pairs(collector, '07-alpha-renew').must_equal [['renewed', ALPHA_RENEWED_CODE]]

    # 8. Beta's next read uses the original Cookie: the failed encoding left no
    #    boom marker and the previous state is still readable.
    beta_read_original = run_step(
      mock_request, collector, '08-beta-read-original', 'read-json', beta_cookie, BETA_CODE
    )
    beta_original_view = JSON.parse(beta_read_original.body)
    beta_original_view['session_id'].must_equal BETA_CODE
    beta_original_view['team_marker'].must_equal BETA_SECRET
    beta_original_view.key?('encode_boom').must_equal false
    public_pairs(collector, '08-beta-read-original').must_equal [['committed', BETA_CODE]]

    # 9. Alpha reads back through the renewed Cookie and sees migrated state.
    alpha_read_renewed = run_step(
      mock_request, collector, '09-alpha-read-renewed', 'read-json', alpha_renewed_cookie, ALPHA_RENEWED_CODE
    )
    JSON.parse(alpha_read_renewed.body).must_equal(
      'session_id' => ALPHA_RENEWED_CODE,
      'team_marker' => ALPHA_SECRET,
      'renew_note' => ALPHA_RENEW_SECRET
    )
    public_pairs(collector, '09-alpha-read-renewed').must_equal [['committed', ALPHA_RENEWED_CODE]]

    # 10. Beta reads the replacement Cookie issued after the expired credential.
    beta_read_fresh = run_step(
      mock_request, collector, '10-beta-read-fresh', 'read-json', beta_fresh_cookie, BETA_FRESH_CODE
    )
    JSON.parse(beta_read_fresh.body).must_equal(
      'session_id' => BETA_FRESH_CODE,
      'after_expiry' => BETA_FRESH_SECRET
    )
    public_pairs(collector, '10-beta-read-fresh').must_equal [['committed', BETA_FRESH_CODE]]

    # The shared collector's ordered public attribution, bound per request.
    collector.canonical_records.map { |record| [record.step_id, record.stage, record.session] }.must_equal [
      ['01-alpha-open', 'committed', ALPHA_CODE],
      ['02-beta-open', 'committed', BETA_CODE],
      ['03-alpha-defer', 'defer', ALPHA_CODE],
      ['04-beta-expired', 'committed', BETA_FRESH_CODE],
      ['05-alpha-read-after-defer', 'committed', ALPHA_CODE],
      ['06-beta-encode-fail', 'encode_failed', BETA_CODE],
      ['07-alpha-renew', 'renewed', ALPHA_RENEWED_CODE],
      ['08-beta-read-original', 'committed', BETA_CODE],
      ['09-alpha-read-renewed', 'committed', ALPHA_RENEWED_CODE],
      ['10-beta-read-fresh', 'committed', BETA_FRESH_CODE]
    ]

    # Every public line is exactly the fixed prefix plus the two-stage/code
    # fields, with no additional content.
    collector.canonical_records.each do |record|
      record.raw.must_match(/\Arack-session stage=[A-Za-z0-9_:-]+ session=[A-Za-z0-9._:-]+\n\z/)
      tokens = record.raw.chomp.split(' ')
      tokens.length.must_equal 3
      tokens[0].must_equal 'rack-session'
      tokens[1].must_match(/\Astage=/)
      tokens[2].must_match(/\Asession=/)
    end

    # No real Cookie value, decoded session value or raw error variable may
    # appear anywhere in the shared collector text.
    forbidden_tokens = [
      alpha_cookie,
      beta_cookie,
      beta_fresh_cookie,
      alpha_renewed_cookie,
      ALPHA_SECRET,
      BETA_SECRET,
      ALPHA_DEFER_SECRET,
      ALPHA_RENEW_SECRET,
      BETA_FRESH_SECRET,
      internal_error.message,
      'commit encoding failure',
      'decoded session value'
    ]
    forbidden_tokens.each do |token|
      collector.raw_text.wont_include(token)
    end
  end

  it 'sanitizes session codes so a hostile code cannot forge extra public records' do
    collector = DutyLogCollector.new
    hostile_code = "evil\nrack-session stage=committed session=FORGED"
    middleware = Rack::Session::Cookie.new(
      duty_app,
      key: 'rack.session',
      secrets: DUTY_SECRET,
      secure_random: DutySequenceSid.new([hostile_code])
    )
    mock_request = Rack::MockRequest.new(Rack::Lint.new(middleware))
    sink = collector.sink('hostile-open', hostile_code)

    response = mock_request.get('/', { 'rack.errors' => sink, 'duty_action' => 'alpha-open' })
    response.status.must_equal 200

    records = collector.canonical_records('hostile-open')
    records.length.must_equal 1
    records.first.stage.must_equal 'committed'
    records.first.session.must_equal 'evil_rack-session_stage_committed_session_FORGED'
    sink.buffer.lines.length.must_equal 1
    collector.raw_text.wont_include('session=FORGED')
  end
end
