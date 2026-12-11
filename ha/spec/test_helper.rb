# frozen_string_literal: true

$LOAD_PATH.unshift File.expand_path('../../', __dir__)

require 'minitest/autorun'
require 'json'
require 'timeout'
require 'pg'
require_relative '../dualwrite'

$stdout.sync = true
$stderr.sync = true

module Que
  module DualWrite
    # Shared setup against the two lab Postgres instances. Skips cleanly when
    # the lab environment variables are absent (e.g. running outside .lab).
    module TestHelper
      def dsn(host, port)
        {
          host: host, port: port, dbname: ENV['LAB_DB'],
          user: ENV['LAB_USER'], password: ENV['LAB_PASSWORD'],
          sslmode: 'disable'
        }
      end

      def build_cluster(mode: :dual_write, pool_size: 6)
        @old = Node.new(name: 'old', node_id: 1,
                        dsn: dsn(ENV['LAB_OLD_HOST'], ENV.fetch('LAB_OLD_PORT', '5432')),
                        pool_size: pool_size)
        @new = Node.new(name: 'new', node_id: 2,
                        dsn: dsn(ENV['LAB_NEW_HOST'], ENV.fetch('LAB_NEW_PORT', '5432')),
                        pool_size: pool_size)
        [@old, @new].each { |n| n.with { |c| Schema.wipe!(c) } }
        @cluster = Cluster.new(old_node: @old, new_node: @new, mode: mode)
        @cluster.install_schema!
        @producer = Producer.new(@cluster)
        @cluster
      end

      def teardown_cluster
        [@old, @new].each do |n|
          n&.shutdown
        end
      end

      # A handler that records every invocation and writes through the fenced
      # output writer. When `hold` is true the handler blocks on `release` so a
      # test can inspect a job mid-lease, then unblock it.
      def build_handler(hold: false)
        invocations = Queue.new
        release = Queue.new
        state = { hold: hold }
        handler =
          proc do |job, write_output|
            invocations.push(job['global_id'])
            release.pop if state[:hold]
            write_output.call('handled_by' => job['leased_by'])
          end
        [handler, invocations, release, state]
      end

      def worker_for(node, handler, identity: nil, lease_seconds: 30)
        Worker.new(
          cluster: @cluster, node: node, handler: handler,
          identity: identity || "w-#{node.name}", lease_seconds: lease_seconds
        )
      end

      def total_outputs
        Status.output_count(@old) + Status.output_count(@new)
      end

      def drain(workers, timeout: 5)
        threads = workers.map(&:start)
        deadline = Time.now + timeout
        sleep(0.05) while Time.now < deadline &&
                         (@cluster.nodes.sum { |n| Status.pending_on(n).size }.positive?)
        workers.each(&:stop)
        threads.each { |t| t.join(2) }
      end

      def self.lab_available?
        %w[LAB_OLD_HOST LAB_NEW_HOST LAB_DB LAB_USER LAB_PASSWORD].all? { |k| ENV.key?(k) }
      end
    end
  end
end
