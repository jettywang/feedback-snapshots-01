# frozen_string_literal: true

require 'zlib'
require_relative 'identity'
require_relative 'node'
require_relative 'schema'
require_relative 'terminal_sync'

module Que
  module DualWrite
    # Two independent Postgres nodes plus the routing/topology rules.
    #
    # Writers always enqueue on the active (primary) node and replicate the same
    # global-id row to the peer. Processing ownership is decided by topology:
    #
    #   :dual_write - both nodes run workers (each drains its own ready rows)
    #   :old_active - only the old node's workers consume; new is standby
    #   :new_active - only the new node's workers consume; old is standby
    #
    # A takeover never mutates or deletes the peer's rows, so a rollback simply
    # flips the mode back: every undecided job remains queryable on both sides.
    class Cluster
      MODES = %i[dual_write old_active new_active].freeze

      attr_reader :old, :new, :mode

      def initialize(old_node:, new_node:, mode: :dual_write)
        @old = old_node
        @new = new_node
        @mutex = Mutex.new
        self.mode = mode
      end

      def mode=(value)
        value = value.to_sym
        raise ArgumentError, "unknown mode #{value}" unless MODES.include?(value)

        @mutex.synchronize { @mode = value }
      end

      def nodes
        [@old, @new]
      end

      def node_by_id(id)
        nodes.find { |n| n.node_id == id.to_i }
      end

      def install_schema!
        nodes.each do |node|
          conn = open_admin(node)
          begin
            Schema.install!(conn, node.node_id)
          ensure
            conn.close
          end
        end
      end

      # Workers that are allowed to consume in the current topology.
      def active_nodes
        @mutex.synchronize do
          case @mode
          when :old_active then [@old]
          when :new_active then [@new]
          else nodes
          end
        end
      end

      def processing_allowed?(node)
        active_nodes.include?(node)
      end

      def takeover_to_new
        # The new node becomes the sole processor. Re-home every OPEN job to it
        # on BOTH databases, so even a still-running old worker is fenced when
        # it writes back to its own (old) database. Each side advances its own
        # epoch; owner_node is the cross-node fence because no shared counter
        # exists between two independent Postgres instances.
        epochs = rehome_all!(@new)
        @mutex.synchronize { @mode = :new_active }
        epochs
      end

      def rollback_to_old
        # Reverse direction on both databases; any lease the new side holds is
        # fenced by the owner_node change back to old.
        epochs = rehome_all!(@old)
        @mutex.synchronize { @mode = :old_active }
        epochs
      end

      def enable_dual_write
        @mutex.synchronize { @mode = :dual_write }
      end

      def current_epoch(node)
        node.with { |c| c.exec('SELECT epoch FROM que_ha.ha_cluster_epoch WHERE id = 1').first['epoch'] }
      end

      # Run the handoff on every node, pointing open rows at `target`. Returns a
      # node-name => epoch map. First propagate any finished states so a job the
      # old owner already completed is not re-homed and run a second time.
      def rehome_all!(target)
        TerminalSync.reconcile_terminals!(self)
        results = {}
        nodes.each do |node|
          node.with do |c|
            results[node.name] =
              c.exec_params('SELECT que_ha.ha_takeover($1) AS epoch', [target.node_id]).first['epoch']
          end
        end
        results
      end

      # Which node owns the *enqueue* for an idem key. Stable hash keeps the
      # same key landing on the same primary even across reconnects.
      def primary_for(idem_key)
        (Zlib.crc32(idem_key.to_s).odd? ? @old : @new)
      end

      def peer_of(node)
        node.node_id == @old.node_id ? @new : @old
      end

      private

      def open_admin(node)
        PG.connect(node.instance_variable_get(:@dsn))
      end
    end
  end
end
