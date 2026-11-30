# frozen_string_literal: true

# Regression coverage for a shared security log before swapping the Lograge
# formatter.
#
# The scenario models an application that collects a full record of every
# request and hands the *public* loggers a redacted copy. Two guarantees must
# hold no matter which formatter is configured, including when JSON generation
# fails and SafeJson retries with a fallback representation:
#
#   * enough diagnostic context survives to investigate an incident;
#   * a restricted value can never reappear in public output, even through the
#     fallback path that turns an otherwise-unserializable object into a string.
#
# The full record is still available to the optional internal view.
module SecurityLogSpec
  # Stand-in for a value that the json gem cannot generate as-is, so the
  # SafeJson fallback asks it for +to_s+. A secret-flavoured instance names a
  # restricted token (and must never reach a public line); a diagnostic
  # instance carries only a non-secret label and is allowed in public output.
  class RestrictedFallbackValue
    SECRET_SENTINEL = 'super-secret-token-7f3a91'
    SAFE_SENTINEL = 'upstream-timeout-after-30s'

    attr_reader :label

    def initialize(label, sentinel = SECRET_SENTINEL)
      @label = label
      @sentinel = sentinel
    end

    def to_json(*)
      raise JSON::GeneratorError, "value for #{@label} is not JSON safe"
    end

    def to_s
      "restricted:#{@label}:#{@sentinel}"
    end
  end

  RESTRICTED_KEYS = %i[password credit_card authorization].freeze
  # Fields that only the internal full view is allowed to see. They are removed
  # from the record before any public formatter, including the JSON fallback.
  INTERNAL_ONLY_KEYS = %i[internal].freeze
  PLACEHOLDER = '[FILTERED]'
  DIAGNOSTIC_KEYS = %i[method path status controller action].freeze

  def self.restricted_key?(key)
    RESTRICTED_KEYS.include?(key.to_s.downcase.to_sym)
  end

  def self.full_record
    {
      method: 'POST',
      path: '/v1/payments',
      format: 'json',
      controller: 'payments',
      action: 'create',
      status: 500,
      duration: 12.4,
      # Ordinary placeholder fields: restricted values that the application
      # replaces before a public formatter ever sees the record.
      password: 'hunter2',
      credit_card: '4111 1111 1111 1111',
      authorization: 'Bearer eyJhbGciOiJIUzI1NiJ9',
      params: {
        'name' => 'Ada',
        'password' => 'hunter2',
        'nested' => { 'credit_card' => '4111 1111 1111 1111' }
      },
      headers: {
        'Authorization' => 'Bearer eyJhbGciOiJIUzI1NiJ9',
        'X-Request-Id' => 'req-001'
      },
      # A value that only survives via the SafeJson fallback (to_s). It is an
      # internal-only field: the public pipeline removes it before formatting, so
      # its secret can never reach a public line even through the fallback path.
      internal: RestrictedFallbackValue.new('internal'),
      # An ordinary diagnostic field whose value happens to be JSON-hostile. It
      # stays in the public record and must be made safe by the fallback without
      # dropping the surrounding context or exposing a restricted token.
      upstream_note: RestrictedFallbackValue.new('upstream-note', RestrictedFallbackValue::SAFE_SENTINEL)
    }
  end

  # Mirrors ActionDispatch::Http::ParameterFilter for the fields this log treats
  # as restricted, recursing into nested hashes and arrays.
  def self.redact(value)
    case value
    when Hash
      value.each_with_object({}) do |(key, child), redacted|
        redacted[key] = restricted_key?(key) ? PLACEHOLDER : redact(child)
      end
    when Array
      value.map { |element| redact(element) }
    else
      value
    end
  end

  # Produces the record a public formatter is allowed to render: internal-only
  # fields are dropped first, then restricted fields are replaced in place.
  # Callable shape mirrors Lograge.before_format for the public security log.
  def self.public_pipeline(record, _payload = nil)
    visible = record.reject { |key, _value| INTERNAL_ONLY_KEYS.include?(key) }
    redact(visible)
  end

  # Formatters that render a string line. logstash and lines are omitted because
  # their gems are optional and not part of this bundle.
  STRING_FORMATTERS = [
    ['Lograge::Formatters::Json', ->(_ = nil) { Lograge::Formatters::Json.new }],
    ['Lograge::Formatters::Cee', ->(_ = nil) { Lograge::Formatters::Cee.new }],
    ['Lograge::Formatters::KeyValue', ->(_ = nil) { Lograge::Formatters::KeyValue.new }],
    ['Lograge::Formatters::KeyValueDeep', ->(_ = nil) { Lograge::Formatters::KeyValueDeep.new }],
    ['Lograge::Formatters::L2met', ->(_ = nil) { Lograge::Formatters::L2met.new }],
    ['Lograge::Formatters::LTSV', ->(_ = nil) { Lograge::Formatters::LTSV.new }]
  ].freeze

  # Record/structured formatters that hand back an object rather than a line.
  RECORD_FORMATTERS = [
    ['Lograge::Formatters::Graylog2', ->(_ = nil) { Lograge::Formatters::Graylog2.new }],
    ['Lograge::Formatters::Raw', ->(_ = nil) { Lograge::Formatters::Raw.new }]
  ].freeze

  def self.public_record
    public_pipeline(full_record)
  end

  def self.secret_markers
    [
      RestrictedFallbackValue::SECRET_SENTINEL,
      'hunter2',
      '4111 1111 1111 1111',
      'eyJhbGciOiJIUzI1NiJ9'
    ]
  end
end

RSpec.describe 'shared security log redaction' do
  let(:full_record) { SecurityLogSpec.full_record }
  let(:public_record) { SecurityLogSpec.public_record }

  def render(description)
    output = render_formatter(description, public_record)
    output.is_a?(Hash) ? output : output.to_s
  end

  def render_formatter(description, record)
    formatter = description.last.call
    formatter.call(record)
  end

  def expect_no_restricted_values(rendered, label)
    SecurityLogSpec.secret_markers.each do |marker|
      expect(rendered).not_to include(marker), "#{label} leaked restricted value #{marker.inspect}"
    end
  end

  describe 'redaction boundary' do
    it 'replaces restricted fields, including nested ones, with the placeholder' do
      expect(public_record[:password]).to eq(SecurityLogSpec::PLACEHOLDER)
      expect(public_record[:credit_card]).to eq(SecurityLogSpec::PLACEHOLDER)
      expect(public_record[:authorization]).to eq(SecurityLogSpec::PLACEHOLDER)
      expect(public_record[:params]['password']).to eq(SecurityLogSpec::PLACEHOLDER)
      expect(public_record[:params]['nested']['credit_card']).to eq(SecurityLogSpec::PLACEHOLDER)
      expect(public_record[:headers]['Authorization']).to eq(SecurityLogSpec::PLACEHOLDER)
    end

    it 'keeps non-restricted diagnostic and request fields' do
      expect(public_record[:params]['name']).to eq('Ada')
      expect(public_record[:headers]['X-Request-Id']).to eq('req-001')
      SecurityLogSpec::DIAGNOSTIC_KEYS.each do |key|
        expect(public_record).to include(key)
      end
    end

    it 'does not mutate the full record used by the internal view' do
      public_record

      expect(full_record[:password]).to eq('hunter2')
      expect(full_record[:params]['nested']['credit_card']).to eq('4111 1111 1111 1111')
    end

    it 'still exposes every field to the optional internal full view' do
      expect(full_record[:password]).to eq('hunter2')
      expect(full_record[:internal]).to be_a(SecurityLogSpec::RestrictedFallbackValue)
      expect(full_record.keys).to include(:authorization, :credit_card, :internal)
    end

    it 'drops internal-only fields from the public record before redaction' do
      expect(public_record).not_to have_key(:internal)
      expect(full_record).to have_key(:internal)
      expect(public_record).to have_key(:upstream_note)
    end
  end

  describe 'normal (no encoding failure) public output' do
    SecurityLogSpec::STRING_FORMATTERS.each do |description|
      it "keeps diagnostics and hides restricted values with #{description.first}" do
        rendered = render(description)

        expect_no_restricted_values(rendered, description.first)
        expect(rendered).to include(SecurityLogSpec::PLACEHOLDER)
        expect(rendered).to include('/v1/payments')
      end
    end

    SecurityLogSpec::RECORD_FORMATTERS.each do |description|
      it "keeps diagnostics and hides restricted values with #{description.first}" do
        rendered = render(description)

        expect_no_restricted_values(rendered.inspect, description.first)
        expect(rendered.inspect).to include(SecurityLogSpec::PLACEHOLDER)
        expect(rendered.inspect).to include('/v1/payments')
      end
    end

    it 'keeps the internal value in the full view but out of every public line' do
      expect(full_record[:internal].to_s).to include(SecurityLogSpec::RestrictedFallbackValue::SECRET_SENTINEL)
      expect(public_record).not_to have_key(:internal)

      SecurityLogSpec::STRING_FORMATTERS.each do |description|
        expect_no_restricted_values(render(description), description.first)
      end
      SecurityLogSpec::RECORD_FORMATTERS.each do |description|
        expect_no_restricted_values(render(description).inspect, description.first)
      end
    end
  end

  describe 'JSON encoding failure fallback' do
    def json_payload(rendered)
      JSON.parse(rendered.sub(/^@cee: /, ''))
    end

    # Force the first SafeJson attempt to fail so every event takes the
    # normalize -> fallback representation path.
    def force_fallback
      attempt = 0
      allow(JSON).to receive(:dump).and_wrap_original do |original, *args|
        attempt += 1
        raise JSON::GeneratorError, 'forced encoding failure' if attempt == 1

        original.call(*args)
      end
    end

    [
      ['Lograge::Formatters::Json', ->(_ = nil) { Lograge::Formatters::Json.new }],
      ['Lograge::Formatters::Cee', ->(_ = nil) { Lograge::Formatters::Cee.new }]
    ].each do |description|
      it "preserves diagnostics without restoring hidden fields for #{description.first}" do
        force_fallback

        rendered = render_formatter(description, public_record)
        payload = json_payload(rendered)

        expect(payload['method']).to eq('POST')
        expect(payload['path']).to eq('/v1/payments')
        expect(payload['status']).to eq(500)
        expect(payload['password']).to eq(SecurityLogSpec::PLACEHOLDER)
        expect(payload['authorization']).to eq(SecurityLogSpec::PLACEHOLDER)
        expect(payload.dig('params', 'password')).to eq(SecurityLogSpec::PLACEHOLDER)
        # The JSON-hostile diagnostic field is kept and made representable so the
        # event still carries enough context to investigate.
        expect(payload['upstream_note']).to eq('restricted:upstream-note:upstream-timeout-after-30s')
        expect(payload).not_to have_key('internal')
        expect_no_restricted_values(rendered, description.first)
      end
    end

    it 'keeps a JSON-hostile diagnostic value on the safe path without dropping the event' do
      output = Lograge::Formatters::Helpers::SafeJson.dump(note: public_record[:upstream_note])

      expect(JSON.parse(output)['note']).to eq('restricted:upstream-note:upstream-timeout-after-30s')
    end

    it 'names the actual output type when a fallback representation carries a restricted value' do
      force_fallback

      # Temporarily swap the default redaction for a stub that forgets to filter
      # the password field, simulating a regression in the public pipeline.
      allow(SecurityLogSpec).to receive(:public_pipeline).and_wrap_original do |original, record|
        original.call(record).merge(password: SecurityLogSpec::RestrictedFallbackValue.new('password'))
      end
      leaked = SecurityLogSpec.public_record

      offenders = SecurityLogSpec::STRING_FORMATTERS.filter_map do |description|
        rendered = render_formatter(description, leaked).to_s
        marker = SecurityLogSpec.secret_markers.find { |candidate| rendered.include?(candidate) }
        description.first if marker
      end

      # Every string output is reached through the fallback, so the diagnostic
      # names each concrete formatter that carried the restricted value rather
      # than only reporting that something, somewhere, leaked.
      expect(offenders).to match_array(SecurityLogSpec::STRING_FORMATTERS.map(&:first))
    end

    it 'reports no offenders while the real redaction pipeline is in place' do
      force_fallback

      offenders = SecurityLogSpec::STRING_FORMATTERS.filter_map do |description|
        rendered = render_formatter(description, public_record).to_s
        description.first if SecurityLogSpec.secret_markers.any? { |marker| rendered.include?(marker) }
      end

      expect(offenders).to be_empty
    end

    it 'confirms the fallback double actually renders its secret when redaction is bypassed (canary)' do
      rendered = Lograge::Formatters::Helpers::SafeJson.dump(
        value: SecurityLogSpec::RestrictedFallbackValue.new('password')
      )

      expect(rendered).to include(SecurityLogSpec::RestrictedFallbackValue::SECRET_SENTINEL)
    end
  end
end
