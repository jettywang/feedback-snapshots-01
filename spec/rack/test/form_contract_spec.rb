# frozen-string-literal: true

require_relative '../../spec_helper'
require_relative '../../fixtures/form_contract_app'

describe 'form preprocessing contract' do
  # Percent-encodes one value following the urlencoded rules, implemented
  # independently of Rack::Utils.escape and Rack::Test's own encoder so an
  # encoding mistake in either layer cannot cancel out in the assertions.
  def urlencode(value)
    value.to_s.encode(Encoding::UTF_8).b.gsub(/[^A-Za-z0-9_.*-]/) do |char|
      char == ' ' ? '+' : format('%%%02X', char.ord)
    end
  end

  # Independently computes the exact body bytes a form request should carry.
  def form_bytes(pairs)
    pairs.map { |key, value| "#{urlencode(key)}=#{urlencode(value)}" }.join('&')
  end

  let(:log) { Rack::Test::FormContractLog.new }

  def app
    @app ||= Rack::Test::FormContractPreprocessor.new(
      Rack::Lint.new(Rack::Test::FormContractBusinessApp.new(log)),
      log
    )
  end

  def preprocessor_observation
    log.last_for(:preprocessor)
  end

  def business_observation
    log.last_for(:business)
  end

  # Verifies one request against the independently computed body bytes at
  # both layers: the preprocessor's partial read (bytes and position) and
  # the business layer's media type, full bytes, and parsed fields.
  def assert_layered_contract(content_type, body, fields)
    read_ahead = Rack::Test::FormContractPreprocessor::READ_AHEAD

    preprocessor = preprocessor_observation
    preprocessor.content_type.must_equal content_type
    preprocessor.bytes.must_equal body.byteslice(0, read_ahead)
    preprocessor.position.must_equal [read_ahead, body.bytesize].min

    business = business_observation
    business.content_type.must_equal content_type
    business.bytes.must_equal body
    business.position.must_equal body.bytesize
    business.fields.must_equal fields
  end

  it 'keeps body bytes and selected media type aligned when both request paths interleave in one session' do
    # Params-object path: Rack::Test encodes and picks the default type.
    # Array keys are sent with literal brackets: tags[]=a&tags[]=b.
    post '/form', 'tags' => ['a', 'b'], 'note' => 'x=1&y=2'
    expected = "tags[]=a&tags[]=b&#{form_bytes([['note', 'x=1&y=2']])}"
    assert_layered_contract 'application/x-www-form-urlencoded', expected,
      'tags' => ['a', 'b'], 'note' => 'x=1&y=2'
    last_response.body.must_equal 'x=1&y=2'
    last_response.headers['set-cookie'].must_include 'contract-seq=1'

    # Raw-body path with an explicit content type, carrying legal text that
    # contains the encoding separators and non-ASCII bytes.
    body = "#{form_bytes([['note', '温度=36&湿度→50%']])}&tags[]=x&tags[]=y"
    post '/form', body, 'CONTENT_TYPE' => 'application/x-www-form-urlencoded; charset=UTF-8'
    assert_layered_contract 'application/x-www-form-urlencoded; charset=UTF-8', body,
      'note' => '温度=36&湿度→50%', 'tags' => ['x', 'y']
    last_response.body.must_equal '温度=36&湿度→50%'
    last_response.headers['set-cookie'].must_include 'contract-seq=2'

    # Raw-body path through the default entry: no content type given, so
    # Rack::Test assigns the urlencoded default. A literal plus and space
    # must survive the round trip without being confused.
    body = form_bytes([['note', 'a+b c']])
    post '/form', body
    assert_layered_contract 'application/x-www-form-urlencoded', body, 'note' => 'a+b c'
    last_response.body.must_equal 'a+b c'
    last_response.headers['set-cookie'].must_include 'contract-seq=3'

    # A non-form request, so the next request can inherit its content type.
    post '/form', 'plain text', 'CONTENT_TYPE' => 'text/plain'
    assert_layered_contract 'text/plain', 'plain text', {}
    last_response.headers['set-cookie'].must_include 'contract-seq=4'

    # Deliberately wrong control: a urlencoded body sent with the previous
    # request's content type. The preprocessor still sees the intact body
    # (no encoding or read error), while the business layer's empty fields
    # expose the media type selection error.
    previous_content_type = business_observation.content_type
    previous_content_type.must_equal 'text/plain'
    body = form_bytes([['note', 'x=1&y=2']])
    post '/form', body, 'CONTENT_TYPE' => previous_content_type
    preprocessor_observation.content_type.must_equal 'text/plain'
    preprocessor_observation.bytes.must_equal body
    preprocessor_observation.position.must_equal body.bytesize
    business_observation.content_type.must_equal 'text/plain'
    business_observation.bytes.must_equal body
    business_observation.fields.must_equal({})
    business_observation.fields.wont_equal({ 'note' => 'x=1&y=2' })
    last_response.headers['set-cookie'].must_include 'contract-seq=5'

    # The next params-object request is unaffected by the wrong control:
    # neither the content type nor body state leaks across the session.
    post '/form', 'note' => 'x=1&y=2'
    assert_layered_contract 'application/x-www-form-urlencoded',
      form_bytes([['note', 'x=1&y=2']]), 'note' => 'x=1&y=2'
    last_response.body.must_equal 'x=1&y=2'
    last_response.headers['set-cookie'].must_include 'contract-seq=6'
  end

  it 'exposes a body encoded by both layers even when the displayed value matches' do
    correct_log = Rack::Test::FormContractLog.new
    correct = Rack::Test::Session.new(Rack::MockSession.new(
      Rack::Test::FormContractPreprocessor.new(
        Rack::Lint.new(Rack::Test::FormContractBusinessApp.new(correct_log, defensive_unescape: true)),
        correct_log
      )
    ))

    buggy_log = Rack::Test::FormContractLog.new
    buggy = Rack::Test::Session.new(Rack::MockSession.new(
      Rack::Test::ReEncodingFormContractPreprocessor.new(
        Rack::Lint.new(Rack::Test::FormContractBusinessApp.new(buggy_log, defensive_unescape: true)),
        buggy_log
      )
    ))

    correct.post '/form', 'note' => 'a&b'
    buggy.post '/form', 'note' => 'a&b'

    expected = form_bytes([['note', 'a&b']])

    # Both stacks render the same value: the business layer's defensive
    # unescape hides the second encoding applied by the preprocessor.
    correct.last_response.body.must_equal 'a&b'
    buggy.last_response.body.must_equal 'a&b'

    # The correct stack carries exactly the independently computed bytes.
    correct_log.last_for(:business).bytes.must_equal expected
    correct_log.last_for(:business).fields.must_equal 'note' => 'a&b'

    # The buggy stack received the correct bytes at the preprocessor, so
    # the corruption happened between the layers, not at encoding time.
    buggy_log.last_for(:preprocessor).bytes.must_equal expected
    buggy_log.last_for(:business).bytes.wont_equal expected
    buggy_log.last_for(:business).bytes.must_equal form_bytes([['note', urlencode('a&b')]])
    buggy_log.last_for(:business).fields.must_equal 'note' => 'a%26b'
  end
end
