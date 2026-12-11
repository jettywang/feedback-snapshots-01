# frozen_string_literal: true

require "faktory/version"

require "faktory/logging"
require "faktory/client"
require "faktory/middleware/chain"
require "faktory/job"
require "faktory/connection"

require "json"

module Faktory
  NAME = "Faktory"
  LICENSE = "See LICENSE and the LGPL-3.0 for licensing details."

  DEFAULTS = {
    queues: ["default"],
    concurrency: 10,
    require: ".",
    environment: "development",
    # As of 2017, Heroku's process timeout is 30 seconds.
    # After 30 seconds, processes are KILLed so assume 25
    # seconds to gracefully shutdown and 5 seconds to hard
    # shutdown.
    timeout: 25,
    error_handlers: [],
    lifecycle_events: {
      startup: [],
      quiet: [],
      shutdown: []
    },
    reloader: proc { |&block| block.call }
  }

  DEFAULT_JOB_OPTIONS = {
    "retry" => 25,
    "queue" => "default"
  }

  def self.options
    @options ||= DEFAULTS.dup
  end

  def self.options=(opts)
    @options = opts
  end

  ##
  # Configuration for Faktory executor, use like:
  #
  #   Faktory.configure_worker do |config|
  #     config.worker_middleware do |chain|
  #       chain.add MyServerHook
  #     end
  #     config.default_job_options = { retry: 3 }
  #   end
  def self.configure_worker
    yield self if worker?
  end

  ##
  # Configuration for Faktory client, use like:
  #
  #   Faktory.configure_client do |config|
  #     config.default_job_options = { retry: 3 }
  #   end
  def self.configure_client
    yield self unless worker?
  end

  def self.worker?
    defined?(Faktory::CLI)
  end

  def self.server
    raise ArgumentError, "requires a block" unless block_given?
    server_pool.with do |conn|
      yield conn
    end
  end

  @server_pool_mutex = Mutex.new

  def self.server_pool
    @server_pool_mutex.synchronize do
      @pool ||= Faktory::Connection.create(server_pool_options)
    end
  end

  # Options handed to Connection.create.  The endpoint may be pinned through
  # Faktory.options[:url] for a broker handover/reload; otherwise each Client
  # resolves FAKTORY_URL/FAKTORY_PROVIDER (or the localhost default) itself.
  def self.server_pool_options
    opts = {}
    url = options[:url]
    opts[:url] = url if url && !url.to_s.empty?
    opts[:pool_timeout] = options[:pool_timeout] if options[:pool_timeout]
    opts
  end

  def self.faktory=(hash)
    close_server_pool
    @server_pool_mutex.synchronize do
      @pool = Faktory::Connection.create(hash)
    end
  end

  # Point the runtime at another Faktory endpoint and rotate the shared pool.
  # The previous pool's connections are closed gracefully (END) so the old
  # broker retires this process's wid promptly instead of waiting for its
  # heartbeat reaper.  Supports online reload / two-broker handover drills.
  def self.use_server(url, **pool_options)
    options[:url] = url
    close_server_pool
    @server_pool_mutex.synchronize do
      @pool = Faktory::Connection.create(server_pool_options.merge(pool_options))
    end
    url
  end

  # Gracefully shut down the shared pool and every Client it created.  The
  # next server_pool call builds a fresh pool honoring the current endpoint.
  def self.close_server_pool
    pool = nil
    @server_pool_mutex.synchronize { pool = @pool; @pool = nil }
    if pool
      begin
        pool.shutdown { |conn| conn.close }
      rescue StandardError => ex
        logger.warn("Error closing Faktory server pool: #{ex.class}: #{ex.message}")
      end
    end
    Faktory::Connection.close_all
  end

  def self.client_middleware
    @client_chain ||= Middleware::Chain.new
    yield @client_chain if block_given?
    @client_chain
  end

  def self.worker_middleware
    @worker_chain ||= Middleware::Chain.new
    yield @worker_chain if block_given?
    @worker_chain
  end

  def self.default_job_options=(hash)
    # stringify
    @default_job_options = default_job_options.merge(hash.map { |k, v| [k.to_s, v] }.to_h)
  end

  def self.default_job_options
    defined?(@default_job_options) ? @default_job_options : DEFAULT_JOB_OPTIONS
  end

  def self.load_json(string)
    JSON.parse(string)
  end

  def self.dump_json(object)
    JSON.generate(object)
  end

  def self.logger
    Faktory::Logging.logger
  end

  def self.logger=(log)
    Faktory::Logging.logger = log
  end

  def self.💃🕺(io = $stdout)
    colors = (31..37).to_a
    sz = colors.size
    "DANCE MODE ACTIVATED".chars.each_with_index do |chr, idx|
      io.print("\e[#{colors[rand(sz)]};1m#{chr}")
    end
    io.print("\e[0m\n")
  end

  # Register a proc to handle any error which occurs within the Faktory process.
  #
  #   Faktory.configure_worker do |config|
  #     config.error_handlers << proc {|ex,ctx_hash| MyErrorService.notify(ex, ctx_hash) }
  #   end
  #
  # The default error handler logs errors to Faktory.logger.
  def self.error_handlers
    options[:error_handlers]
  end

  # Register a block to run at a point in the Faktory lifecycle.
  # :startup, :quiet or :shutdown are valid events.
  #
  #   Faktory.configure_worker do |config|
  #     config.on(:shutdown) do
  #       puts "Goodbye cruel world!"
  #     end
  #   end
  def self.on(event, &block)
    raise ArgumentError, "Symbols only please: #{event}" unless event.is_a?(Symbol)
    raise ArgumentError, "Invalid event name: #{event}" unless options[:lifecycle_events].key?(event)
    options[:lifecycle_events][event] << block
  end

  # We are shutting down Faktory but what about workers that
  # are working on some long job?  This error is
  # raised in workers that have not finished within the hard
  # timeout limit.  This is needed to rollback db transactions,
  # otherwise Ruby's Thread#kill will commit.
  # DO NOT RESCUE THIS ERROR IN YOUR WORKERS
  class Shutdown < Interrupt; end
end

require "faktory/rails" if defined?(::Rails::Engine)
require "faktory/batch"
