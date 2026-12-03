# frozen_string_literal: true

# Minimal test bootstrap for suites that must run without Redis or the full
# Bundler-based test helper. Only stdlib minitest and the Sidekiq lib path are
# needed; storage is exercised entirely through in-memory fakes.
$LOAD_PATH.unshift File.expand_path("../lib", __dir__)

require "minitest/autorun"
require "sidekiq"
