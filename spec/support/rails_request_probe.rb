# frozen_string_literal: true

# Runs one request scenario in a fresh process and emits the observations the
# spec asserts on. Keeping boot and request in the same process is what makes
# the captured notifications and logger writes the real ones.

require 'json'
require 'rails'
require 'action_controller/railtie'
require 'lograge'
require 'support/rails_request_app'

scenario = ARGV.fetch(0)
path = ARGV.fetch(1)

harness = Lograge::Specs::AppHarness.run(scenario)
status = harness.request(path)

puts JSON.generate(
  status: status,
  notifications: harness.notification_names,
  payloads: harness.notification_payloads,
  public: harness.public_messages,
  action: harness.action_messages
)
