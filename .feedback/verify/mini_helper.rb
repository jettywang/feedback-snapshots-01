# Reduced test helper for the middleware/processor tests, which only need
# Sidekiq itself (no Rails/ActiveJob). Mirrors the bits of test/helper.rb
# these files actually use.
$LOAD_PATH.unshift File.expand_path("../../lib", __dir__)

require "minitest/autorun"
require "minitest/mock"
require "redis_client"
require "logger"
require "json"
require "set"
require "sidekiq"
require "sidekiq/testing"

ENV["REDIS_URL"] ||=
  if ENV["LAB_OLD_HOST"]
    "redis://#{ENV["LAB_OLD_HOST"]}:#{ENV.fetch("LAB_OLD_PORT", "6379")}/0"
  else
    "redis://localhost:6379/0"
  end

NULL_LOGGER = Logger.new(IO::NULL)

def reset!
  cfg = Sidekiq::Config.new
  cfg[:backtrace_cleaner] = Sidekiq::Config::DEFAULTS[:backtrace_cleaner]
  cfg.logger = NULL_LOGGER
  cfg.logger.level = Logger::WARN
  Sidekiq.instance_variable_set :@config, cfg
  cfg
end

def capture_logging(cfg, lvl = Logger::INFO)
  old = cfg.logger
  out = StringIO.new
  logger = ::Logger.new(out)
  logger.level = lvl
  logger.formatter = Sidekiq::Logger::Formatters::Pretty.new
  cfg.logger = logger
  yield logger
  out.string
ensure
  cfg.logger = old
end
