# frozen_string_literal: true

require "connection_pool"
require "set"

module Faktory
  class Connection
    @clients = Set.new
    @clients_mutex = Mutex.new

    class << self
      # All live Client instances created through a connection pool.  Used to
      # send graceful END commands during a reload or process shutdown so the
      # broker retires the worker identity immediately instead of waiting for
      # its slow heartbeat reaper.
      def clients
        @clients_mutex.synchronize { @clients.to_a }
      end

      def register(client)
        @clients_mutex.synchronize { @clients.add(client) }
        client
      end

      def unregister(client)
        @clients_mutex.synchronize { @clients.delete(client) }
      end

      # Gracefully close every tracked client.  Idempotent and safe to call
      # when no pool was ever created.
      def close_all
        clients.each do |client|
          client.close
        rescue StandardError
          nil
        end
      end

      def create(options = {})
        size = Faktory.worker? ? (Faktory.options[:concurrency] + 5) : 20
        ConnectionPool.new(timeout: options[:pool_timeout] || 1, size: size) do
          register(Faktory::Client.new(**options))
        end
      end
    end
  end
end
