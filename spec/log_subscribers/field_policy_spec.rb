# frozen_string_literal: true

require 'lograge/log_subscribers/action_controller'
require 'active_support'
require 'active_support/notifications'
require 'active_support/core_ext/string'
require 'logger'
require 'json'

describe 'Lograge protected field provenance' do
  let(:log_output) { StringIO.new }
  let(:logger) do
    Logger.new(log_output).tap { |logger| logger.formatter = ->(_, _, _, msg) { msg } }
  end
  let(:subscriber) { Lograge::LogSubscribers::ActionController.new }
  let(:payload) do
    {
      status: 200,
      controller: 'HomeController',
      action: 'index',
      format: 'application/json',
      method: 'GET',
      path: '/home',
      actor_id: 'audit-7f3a',
      custom_payload: { 'tenant' => 'acme' }
    }
  end
  let(:event) do
    ActiveSupport::Notifications::Event.new(
      'process_action.action_controller', Time.now, Time.now, 2, payload
    )
  end

  before do
    Lograge.logger = logger
    Lograge.custom_options = nil
    Lograge.before_format = nil
    Lograge.protected_fields = ['actor_id']
    Lograge.field_diagnostics = nil
    Lograge.field_diagnostics_callback = nil
  end

  after do
    Lograge.protected_fields = nil
    Lograge.custom_options = nil
    Lograge.before_format = nil
    Lograge.field_diagnostics = nil
    Lograge.field_diagnostics_callback = nil
  end

  def log_json
    Lograge.formatter = Lograge::Formatters::Json.new
    subscriber.process_action(event)
    JSON.parse(log_output.string)
  end

  def log_key_value
    Lograge.formatter = Lograge::Formatters::KeyValue.new
    subscriber.process_action(event)
    log_output.string
  end

  it 'keeps the notification actor and moves a same-named custom payload value aside' do
    payload[:custom_payload] = { 'actor_id' => 'payload-0bad' }
    result = log_json

    expect(result['actor_id']).to eq('audit-7f3a')
    expect(result['custom_actor_id']).to eq('payload-0bad')
  end

  it 'keeps the notification actor and moves a same-named custom option value aside' do
    Lograge.custom_options = { actor_id: 'options-0bad' }
    result = log_json

    expect(result['actor_id']).to eq('audit-7f3a')
    expect(result['custom_actor_id']).to eq('options-0bad')
  end

  it 'keeps custom fields in their legal position when they do not collide' do
    Lograge.custom_options = { tenant_id: 'tenant-1' }
    result = log_json

    expect(result['tenant_id']).to eq('tenant-1')
    expect(result['tenant']).to eq('acme')
    expect(result['actor_id']).to eq('audit-7f3a')
  end

  it 'does not let before_format decide the protected identity' do
    Lograge.before_format = ->(data, _payload) { data.merge(actor_id: 'before-format-0bad') }
    result = log_json

    expect(result['actor_id']).to eq('audit-7f3a')
    expect(result['custom_actor_id']).to eq('before-format-0bad')
  end

  it 'approves a built_in value when the raw payload key is absent' do
    Lograge.protected_fields = ['status']
    payload.delete(:status)
    result = log_json

    # Lograge's built-in status defaults to 0 when Rails did not send one.
    expect(result['status']).to eq(0)
    decision = Lograge.field_diagnostics.find { |entry| entry[:field] == 'status' }
    expect(decision[:approved_source]).to eq(:built_in)
  end

  it 'does not invent an identity when the approved source is missing' do
    Lograge.custom_options = { actor_id: 'options-0bad' }
    payload.delete(:actor_id)
    result = log_json

    expect(result).not_to have_key('actor_id')
    expect(result['custom_actor_id']).to eq('options-0bad')
    decision = Lograge.field_diagnostics.find { |entry| entry[:field] == 'actor_id' }
    expect(decision[:decision]).to eq(:missing_approved_source)
    expect(decision[:approved_source]).to be_nil
  end

  it 'locks the identity when before_format returns a new hash' do
    Lograge.before_format = lambda do |data, _payload|
      data.reject { |key, _| key == :actor_id }.merge(actor_id: 'before-format-0bad')
    end
    result = log_json

    expect(result['actor_id']).to eq('audit-7f3a')
    expect(result['custom_actor_id']).to eq('before-format-0bad')
  end

  it 'keeps the key value output locked to the approved source' do
    Lograge.custom_options = { actor_id: 'options-0bad' }
    line = log_key_value

    expect(line).to include('actor_id=audit-7f3a')
    expect(line).to include('custom_actor_id=options-0bad')
  end

  it 'only differs by the fictional identity field between the two events' do
    Lograge.custom_options = { actor_id: 'options-0bad' }
    first = log_json.dup

    log_output.truncate(0)
    log_output.rewind
    event.payload[:actor_id] = 'audit-9c1d'
    second = log_json

    expect(first.reject { |key, _| key == 'actor_id' })
      .to eq(second.reject { |key, _| key == 'actor_id' })
    expect(first['actor_id']).to eq('audit-7f3a')
    expect(second['actor_id']).to eq('audit-9c1d')
    expect(first['custom_actor_id']).to eq('options-0bad')
    expect(second['custom_actor_id']).to eq('options-0bad')
  end

  it 'records controlled diagnostics naming the deciding source' do
    Lograge.custom_options = { actor_id: 'options-0bad' }
    log_json

    diagnostic = Lograge.field_diagnostics.find { |entry| entry[:field] == 'actor_id' }
    expect(diagnostic[:approved_source]).to eq(:payload)
    expect(diagnostic[:value]).to eq('audit-7f3a')
    expect(diagnostic[:decision]).to eq(:approved)
    expect(diagnostic[:candidates].map { |candidate| candidate[:source] })
      .to include(:custom_options)
  end

  it 'does not add diagnostics to the public log line' do
    Lograge.custom_options = { actor_id: 'options-0bad' }
    line = log_key_value

    expect(line).not_to include('diagnostic')
    expect(line).not_to include('approved_source')
  end

  it 'can approve a built-in field source explicitly' do
    Lograge.protected_fields = { status: :built_in }
    Lograge.custom_options = { status: 500 }
    result = log_json

    expect(result['status']).to eq(200)
    expect(result['custom_status']).to eq(500)
  end

  it 'prevents deep flattening from synthesizing a protected name' do
    Lograge.formatter = Lograge::Formatters::KeyValueDeep.new
    Lograge.custom_options = { actor: { id: 'nested-0bad' } }
    subscriber.process_action(event)
    line = log_output.string

    expect(line).to include('actor_id=audit-7f3a')
    expect(line).not_to match(/(?<!custom_)actor_id=nested-0bad/)
    expect(line).to include('actor_custom_id=nested-0bad')
  end

  it 'reports a flattening collision in the controlled diagnostics' do
    Lograge.formatter = Lograge::Formatters::KeyValueDeep.new
    Lograge.custom_options = { actor: { id: 'nested-0bad' } }
    subscriber.process_action(event)

    diagnostic = Lograge.field_diagnostics.find do |entry|
      entry[:decision] == :relocated_flattening_collision
    end
    expect(diagnostic[:field]).to eq('actor_id')
    expect(diagnostic[:candidates].first[:relocated_to].to_s).to eq('actor.custom_id')
  end

  it 'leaves output unchanged when no protected fields are configured' do
    Lograge.protected_fields = nil
    Lograge.custom_options = { actor_id: 'options-ok' }
    result = log_json

    expect(result['actor_id']).to eq('options-ok')
    expect(result).not_to have_key('custom_actor_id')
  end

  it 'approves a custom_payload source when configured' do
    Lograge.protected_fields = { actor_id: :custom_payload }
    payload[:custom_payload] = { 'actor_id' => 'payload-approved', 'tenant' => 'acme' }
    result = log_json

    expect(result['actor_id']).to eq('payload-approved')
    expect(result).not_to have_key('custom_actor_id')
  end

  it 'approves a custom_options source when configured' do
    Lograge.protected_fields = { actor_id: :custom_options }
    Lograge.custom_options = { actor_id: 'options-approved' }
    result = log_json

    expect(result['actor_id']).to eq('options-approved')
  end

  it 'does not overwrite an existing custom_ key when relocating' do
    Lograge.custom_options = { actor_id: 'options-0bad', custom_actor_id: 'legit-custom' }
    payload[:custom_payload] = { 'actor_id' => 'payload-0bad' }
    result = log_json

    expect(result['actor_id']).to eq('audit-7f3a')
    expect(result['custom_actor_id']).to eq('legit-custom')
    expect(result['custom_actor_id_2']).to eq('payload-0bad')
    expect(result['custom_actor_id_3']).to eq('options-0bad')
  end

  it 'keeps a legitimate custom field when the approved source is custom' do
    Lograge.protected_fields = { actor_id: :custom_payload }
    Lograge.custom_options = { actor_id: 'options-0bad' }
    payload[:custom_payload] = { 'actor_id' => 'payload-approved', 'tenant' => 'acme' }
    result = log_json

    expect(result['actor_id']).to eq('payload-approved')
    expect(result['custom_actor_id']).to eq('options-0bad')
    expect(result['tenant']).to eq('acme')
  end

  it 'keeps surrounding nested fields while renaming only the colliding leaf' do
    Lograge.formatter = Lograge::Formatters::KeyValueDeep.new
    Lograge.protected_fields = ['params_actor_id']
    Lograge.custom_options = { params: { actor: { id: 'nested-0bad' }, note: 'keep-me' } }
    subscriber.process_action(event)
    line = log_output.string

    expect(line).to include('params_actor_custom_id=nested-0bad')
    expect(line).to include('params_note=keep-me')
    expect(line).not_to match(/(?<!custom_)params_actor_id=/)
  end

  it 'renames a colliding leaf inside an array instead of inventing an identity' do
    Lograge.formatter = Lograge::Formatters::KeyValueDeep.new
    Lograge.protected_fields = %w[actor_id items_0_actor_id]
    Lograge.custom_options = { items: [{ actor_id: 'nested-0bad' }] }
    subscriber.process_action(event)
    line = log_output.string

    expect(line).not_to match(/(?<!custom_)items_0_actor_id=nested-0bad/)
    expect(line).to include('actor_id=audit-7f3a')
    expect(line).to include('items_0_custom_actor_id=nested-0bad')
  end

  it 'does not rename nested data for output formats that do not flatten' do
    Lograge.protected_fields = ['params_actor_id']
    Lograge.custom_options = { params: { actor: { id: 'nested' }, note: 'keep-me' } }
    result = log_json

    expect(result['params']['actor']['id']).to eq('nested')
    expect(result['params']).not_to have_key('actor_custom_id')
  end

  it 'clears the previous controlled diagnostics when protection is disabled' do
    Lograge.custom_options = { actor_id: 'options-0bad' }
    log_json
    expect(Lograge.field_diagnostics).not_to be_empty

    log_output.truncate(0)
    log_output.rewind
    Lograge.protected_fields = nil
    log_json
    expect(Lograge.field_diagnostics).to be_nil
  end

  it 'keeps diagnostics local to the thread that produced the event' do
    Lograge.custom_options = { actor_id: 'options-0bad' }
    log_json

    seen = Thread.new { Lograge.field_diagnostics }.value
    expect(seen).to be_nil
  end

  it 'calls the diagnostics callback with the controlled view' do
    received = nil
    Lograge.field_diagnostics_callback = ->(diagnostics) { received = diagnostics }
    Lograge.custom_options = { actor_id: 'options-0bad' }
    log_json

    expect(received).to be_an(Array)
    expect(received.find { |entry| entry[:field] == 'actor_id' }[:approved_source]).to eq(:payload)
  end
end
