# frozen_string_literal: true

require 'pg'

module Que
  module DualWrite
    # Thin wrapper around one independent Postgres instance. Holds its stable
    # origin node id and a small dedicated connection pool for writers/workers.
    class Node
      attr_reader :name, :node_id, :pool_size

      def initialize(name:, node_id:, dsn:, pool_size: 4)
        @name = name.to_s
        @node_id = node_id.to_i
        @dsn = dsn
        @pool_size = pool_size
        @mutex = Mutex.new
        @idle = []
        @created = 0
      end

      def check!
        with { |c| c.exec('SELECT 1').check }
        true
      end

      # Run a block with a checked-out PG connection, re-entrant per thread.
      def with
        conn = thread_conn
        reused = !conn.nil?
        conn ||= checkout
        begin
          yield conn
        ensure
          checkin(conn) unless reused
        end
      end

      def shutdown
        @mutex.synchronize do
          @idle.each(&:close)
          @idle.clear
        end
      end

      private

      def thread_conn
        stash = Thread.current[:que_ha_conns] ||= {}
        stash[@name]
      end

      def checkout
        @mutex.synchronize { @idle.pop } || open_conn
      end

      def checkin(conn)
        stash = Thread.current[:que_ha_conns]
        stash&.delete(@name)
        @mutex.synchronize { @idle << conn }
      end

      def open_conn
        raise "pool for #{@name} exhausted (#{@pool_size})" if @created >= @pool_size

        conn = PG.connect(@dsn)
        conn.type_map_for_results = PG::BasicTypeMapForResults.new(conn)
        @mutex.synchronize { @created += 1 }
        conn
      rescue PG::Error
        raise
      end
    end
  end
end
