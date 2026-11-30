# frozen_string_literal: true

require 'listen/error'
require 'listen/monotonic_time'
require 'listen/record'

module Listen
  # Coordinates replacing one watched root with another without mixing the
  # events of the old root into the new root's baseline.
  #
  # The lifecycle is:
  #
  #   prepare(previous_root, previous_generation, new_root)
  #   inspect (snapshot / state)   # operator reviews the staged full scan
  #   publish                      # flush old batches, then switch ownership
  #   abandon                      # discard the staged full scan
  #
  # The staged full scan is a detached Record tree: it never enters the
  # incremental event queue and is only given to the listener after publish.
  class Handover
    PREPARING = :preparing
    READY = :ready
    FAILED = :failed
    PUBLISHED = :published
    ABANDONED = :abandoned

    Snapshot = Struct.new(
      :state, :root, :generation, :previous_root, :previous_generation,
      :tree, :error, :started_at, :finished_at
    ) do
      def ready?
        state == READY
      end

      def failed?
        state == FAILED
      end

      def published?
        state == PUBLISHED
      end

      # A staged scan is complete only when it is READY. FAILED snapshots
      # intentionally stay visible with their exception.
      def complete?
        ready?
      end

      # Counts file entries in the staged record tree. Directory entries map
      # to nested hashes; file entries carry :mtime.
      def file_count
        return unless tree

        count_files(tree)
      end

      private

      def count_files(node)
        return 0 unless node.is_a?(Hash)
        return 1 if node.key?(:mtime)

        node.sum { |_key, value| count_files(value) }
      end
    end

    attr_reader :generation

    def initialize(silencer)
      @silencer = silencer
      @generation = 0
      @snapshot = nil
      @published_root = nil
    end

    def state
      @snapshot&.state
    end

    # A handover waiting for an operator decision. FAILED snapshots are not
    # pending: the operator can inspect them and retry prepare.
    def pending?
      [PREPARING, READY].include?(state)
    end

    def snapshot
      return unless @snapshot

      copy = @snapshot.dup
      copy.tree = deep_copy(@snapshot.tree)
      copy
    end

    def published_root
      @published_root
    end

    # Scans +new_root+ into a detached record while +previous_root+ remains
    # owned by the running listener. Synchronous so operators see failures
    # before approving the handover.
    #
    # A scan that cannot read any subtree yields a FAILED snapshot carrying
    # the exception; it never becomes a partial baseline.
    def prepare(previous_root, previous_generation, new_root)
      raise Error::HandoverPending, "handover already #{state}" if pending?

      _scan(previous_root, previous_generation, new_root)
    end

    def publish(new_generation)
      raise Error::HandoverState, 'no prepared handover' unless @snapshot
      if state == PUBLISHED
        raise Error::HandoverState, "handover already #{state}"
      end
      unless @snapshot.ready?
        raise Error::IncompleteBaseline,
              "handover snapshot is #{@snapshot.state}, not ready"
      end

      @snapshot.generation = new_generation
      @snapshot.state = PUBLISHED
      @generation = new_generation
      @published_root = @snapshot.root
      snapshot
    end

    def abandon
      raise Error::HandoverState, 'no prepared handover' unless @snapshot
      if [PUBLISHED, ABANDONED].include?(state)
        raise Error::HandoverState, "handover already #{state}"
      end

      @snapshot.state = ABANDONED
      snapshot
    end

    # The baseline is only effective once a ready snapshot has been published.
    def effective?
      state == PUBLISHED
    end

    private

    def _scan(previous_root, previous_generation, new_root)
      @snapshot = Snapshot.new(
        PREPARING, new_root.to_s, nil, previous_root.to_s,
        previous_generation, nil, nil, MonotonicTime.now, nil
      )

      record = Record.new(new_root, @silencer, strict: true)
      tree = record.build
      @snapshot.tree = tree
      @snapshot.state = READY
      @snapshot.finished_at = MonotonicTime.now
      snapshot
    rescue StandardError => e
      @snapshot.state = FAILED
      @snapshot.error = e
      @snapshot.finished_at = MonotonicTime.now
      raise Error::IncompleteBaseline,
            "full scan of #{new_root} failed: #{e.class}: #{e.message}"
    end

    def deep_copy(value)
      case value
      when Hash
        value.each_with_object({}) do |(key, item), result|
          result[key] = deep_copy(item)
        end
      when Array
        value.map { |item| deep_copy(item) }
      when String
        value.dup
      else
        value
      end
    end
  end
end
