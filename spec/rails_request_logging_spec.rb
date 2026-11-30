# frozen_string_literal: true

require 'json'
require 'open3'
require 'rbconfig'

describe 'request logging with a real Rails application' do
  ROOT = File.expand_path('..', __dir__)
  PROBE = File.join(__dir__, 'support', 'rails_request_probe.rb')
  SECRET = 'LEAKME' # must never appear in a public log entry

  def observe(scenario, path, extra_env = {})
    env = {
      'RAILS_ENV' => 'test',
      'BUNDLE_GEMFILE' => ENV['BUNDLE_GEMFILE'],
      'BUNDLE_PATH' => ENV['BUNDLE_PATH'],
      'BUNDLE_DISABLE_SHARED_GEMS' => ENV['BUNDLE_DISABLE_SHARED_GEMS']
    }.compact.merge(extra_env)

    command = [RbConfig.ruby, '-Ilib', '-Ispec', PROBE, scenario, path]
    stdout, stderr, status = Open3.capture3(env, *command, chdir: ROOT)
    raise "probe failed (#{status.exitstatus}): #{stderr}" unless status.success?

    JSON.parse(stdout.lines.last, symbolize_names: true)
  end

  def request_lines(messages)
    messages.select { |message| message.start_with?('Started ') }
  end

  describe 'when Lograge is enabled with separate public and action loggers' do
    it 'dispatches a normal request and writes only the Lograge action entry' do
      observed = observe('lograge', '/ok')

      expect(observed[:status]).to eq(200)
      expect(observed[:notifications]).to include(
        'start_processing.action_controller', 'process_action.action_controller'
      )
      expect(observed[:public]).to be_empty
      expect(observed[:action].length).to eq(1)
      expect(observed[:action].first).to include(
        'method=GET', 'path=/ok', 'controller=Lograge::Specs::ProbeController',
        'action=ok', 'status=200'
      )
    end

    it 'keeps an approved security event in the dedicated internal logger' do
      observed = observe('lograge', "/audit?secret=#{SECRET}")

      expect(observed[:status]).to eq(200)
      expect(observed[:public]).to be_empty
      expect(observed[:action].length).to eq(2)
      expect(observed[:action]).to include('security audit approved')
      expect(observed[:action].join).not_to include(SECRET)
    end

    it 'does not put a query-string secret in the public or action log output' do
      observed = observe('lograge', "/ok?secret=#{SECRET}")

      expect(observed[:status]).to eq(200)
      expect(observed[:public].join).not_to include(SECRET)
      expect(observed[:action].join).not_to include(SECRET)
    end

    it 'logs a controller exception as an internal action entry with status 500' do
      observed = observe('lograge', "/boom?secret=#{SECRET}")

      expect(observed[:status]).to eq(500)
      expect(observed[:notifications]).to include(
        'start_processing.action_controller', 'process_action.action_controller'
      )
      expect(observed[:action].length).to eq(1)
      expect(observed[:action].first).to include('action=boom', 'status=500')
      expect(observed[:public].join).not_to include(SECRET)

      process_action = observed[:payloads].find { |payload| payload[:status] == 500 }
      expect(process_action[:exception]).to eq(%w[RuntimeError probe\ failure])
    end

    it 'keeps an upstream early return out of Action Controller notifications' do
      observed = observe('lograge', "/short?secret=#{SECRET}")

      expect(observed[:status]).to eq(418)
      expect(observed[:notifications]).to be_empty
      expect(observed[:action]).to be_empty
      expect(observed[:public]).to be_empty
    end

    it 'records the original redirect notification and a sanitized location' do
      observed = observe('lograge', "/redirect?secret=#{SECRET}")

      expect(observed[:status]).to eq(302)
      expect(observed[:notifications]).to include(
        'start_processing.action_controller', 'redirect_to.action_controller', 'process_action.action_controller'
      )
      expect(observed[:action].first).to include('status=302', 'location=http://www.example.test/ok')
      expect(observed[:action].first).not_to include(SECRET)
      expect(observed[:public]).to be_empty
    end
  end

  describe 'when keep_original_rails_log is enabled' do
    it 'preserves the public request line but still writes the internal action entry' do
      observed = observe('lograge_with_original_log', "/ok?secret=#{SECRET}")

      expect(observed[:status]).to eq(200)
      expect(request_lines(observed[:public]).length).to eq(1)
      expect(observed[:public].join).to include("/ok?secret=#{SECRET}")
      expect(observed[:action].length).to eq(1)
      expect(observed[:action].first).to include('status=200')
    end

    it 'keeps the request line for an upstream early return without an action entry' do
      observed = observe('lograge_with_original_log', "/short?secret=#{SECRET}")

      expect(observed[:status]).to eq(418)
      expect(request_lines(observed[:public]).length).to eq(1)
      expect(observed[:notifications]).to be_empty
      expect(observed[:action]).to be_empty
    end
  end

  describe 'when the silent logger is wired to the wrong logger' do
    it 'distinguishes a silenced internal event from a leaked public request line' do
      silenced_internal = observe('lograge_wrong_silent_target', "/ok?secret=#{SECRET}")
      silenced_public = observe('lograge_silenced_public', "/ok?secret=#{SECRET}")

      # Wrong target: the notification fired, but no internal entry was written.
      expect(silenced_internal[:notifications]).to include('process_action.action_controller')
      expect(silenced_internal[:action]).to be_empty
      # ...and the public request line still leaked.
      expect(request_lines(silenced_internal[:public]).length).to eq(1)
      expect(silenced_internal[:public].join).to include(SECRET)

      # Correct target: the public line is gone and the internal entry remains.
      expect(silenced_public[:public]).to be_empty
      expect(silenced_public[:action].length).to eq(1)
      expect(silenced_public[:action].first).to include('status=200')
    end

    it 'leaves an approved security event observable while dropping the structured request entry' do
      observed = observe('lograge_wrong_silent_target', "/audit?secret=#{SECRET}")

      expect(observed[:notifications]).to include('process_action.action_controller')
      expect(observed[:action]).to eq(['security audit approved'])
      expect(request_lines(observed[:public]).length).to eq(1)
    end
  end

  describe 'without Lograge enabled' do
    it 'keeps the stock Rails request line and controller log entries' do
      observed = observe('no_lograge', "/ok?secret=#{SECRET}")

      expect(observed[:status]).to eq(200)
      expect(observed[:notifications]).to include(
        'start_processing.action_controller', 'process_action.action_controller'
      )
      expect(request_lines(observed[:public]).length).to eq(1)
      expect(observed[:public].join).to include('Processing by Lograge::Specs::ProbeController#ok')
      expect(observed[:action]).to be_empty
    end
  end
end
