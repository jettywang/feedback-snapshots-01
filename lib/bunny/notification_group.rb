# frozen_string_literal: true

require "set"

module Bunny
  # Publishes and consumes groups of notifications that must become visible to
  # subscribers as a whole or not at all.
  #
  # Every item of a group is published on one order-preserving stream (one
  # channel, one queue binding) and waits for the broker's publisher confirms
  # for the whole group. A group is reported as published only when all of its
  # confirms arrived; a nack, a timeout or a connection recovery in the middle
  # of the group raises instead of returning a partial success.
  #
  # Each item carries the group's sequence number, its index and a stable
  # business ID in its headers, so subscribers can assemble a whole group,
  # preserve the application's order and drop items they have already shown
  # after a redelivery or a reload.
  #
  # Publisher side:
  #
  #   publisher = Bunny::NotificationGroup::Publisher.new(channel)
  #   result = publisher.publish(exchange, routing_key: key, items: [
  #     ["notification-1", "payload-1"],
  #     ["notification-2", "payload-2"]
  #   ])
  #   result.committed? # => true, all items were confirmed
  #
  # Subscriber side:
  #
  #   assembler = Bunny::NotificationGroup::Assembler.new
  #   queue.subscribe(manual_ack: true) do |delivery_info, properties, payload|
  #     outcome, items = assembler.handle(delivery_info, properties, payload)
  #     items.each { |business_id, item_payload, _| show(business_id, item_payload) }
  #     case outcome
  #     when :incomplete then channel.basic_nack(delivery_info.delivery_tag, false, true)
  #     else channel.basic_ack(delivery_info.delivery_tag)
  #     end
  #   end
  #
  # @api public
  module NotificationGroup
    # Headers that describe an item's place in its group.
    SEQUENCE_HEADER    = "x-bunny-group-sequence"
    GROUP_ID_HEADER    = "x-bunny-group-id"
    SIZE_HEADER        = "x-bunny-group-size"
    INDEX_HEADER       = "x-bunny-group-index"
    BUSINESS_ID_HEADER = "x-bunny-group-business-id"

    # @return [Boolean] true if the headers describe a notification group item
    def self.group_item?(headers)
      headers.is_a?(Hash) && headers.key?(SEQUENCE_HEADER) && headers.key?(INDEX_HEADER)
    end

    # A group as written to the broker. It only exists when every item was
    # confirmed, so {#committed?} is always true; a caller never holds a
    # result for a partial group.
    class PublishResult
      attr_reader :sequence, :group_id, :business_ids

      def initialize(sequence:, group_id:, business_ids:)
        @sequence     = sequence
        @group_id     = group_id
        @business_ids = business_ids.freeze
      end

      def committed?
        true
      end

      def size
        @business_ids.size
      end

      def to_s
        "#<Bunny::NotificationGroup::PublishResult sequence=#{@sequence} group_id=#{@group_id} size=#{size}>"
      end
      alias inspect to_s
    end

    # Publishes notification groups on one confirmed channel.
    #
    # Group sequence numbers are consecutive and assigned under a mutex, so
    # the order a subscriber sees matches the order the application accepted
    # the groups in. Only one group is in flight per publisher at a time,
    # which is what makes the confirm range of a group unambiguous.
    class Publisher
      attr_reader :channel

      # @param [Bunny::Channel] channel Channel with publisher confirms enabled
      # @param [String] prefix Prefix used to build human-readable group IDs
      def initialize(channel, prefix: "grp")
        unless channel.using_publisher_confirmations?
          raise ArgumentError, "channel must have publisher confirms enabled"
        end

        @channel  = channel
        @prefix   = prefix
        @mutex    = ::Mutex.new
        @sequence = 0
      end

      # Publishes one group and waits for every item's confirm.
      #
      # @param [Bunny::Exchange, String] exchange
      # @param [String] routing_key
      # @param [Array<Array(String, String)>] items Pairs of business ID and payload
      # @param [Hash] properties Extra message properties for every item
      # @return [PublishResult]
      # @raise [Bunny::MessageNacked] if the broker nacked any item
      # @raise [Bunny::BatchConfirmOutcomeUnknown] if the group's outcome is unknown
      # @api public
      def publish(exchange, routing_key:, items:, **properties)
        raise ArgumentError, "a group must not be empty" if items.empty?

        business_ids = items.map(&:first)
        if business_ids.uniq.size != business_ids.size
          raise ArgumentError, "business IDs inside a group must be unique"
        end
        business_ids.each do |business_id|
          raise ArgumentError, "business IDs must be strings" unless business_id.is_a?(String) && !business_id.empty?
        end

        sequence, group_id = @mutex.synchronize do
          @sequence += 1
          [@sequence, "#{@prefix}-#{@sequence}"]
        end

        payloads = items.map { |(_, payload)| payload }
        per_message_opts = items.each_with_index.map do |(business_id, _), index|
          message_properties(properties, group_id, sequence, items.size, index, business_id)
        end

        @channel.basic_publish_batch_with_properties_and_wait_for_confirms(
          payloads, per_message_opts, exchange, routing_key
        )

        PublishResult.new(sequence: sequence, group_id: group_id, business_ids: business_ids)
      end

      private

      def message_properties(properties, group_id, sequence, size, index, business_id)
        headers = (properties[:headers] || {}).merge(
          SEQUENCE_HEADER    => sequence,
          GROUP_ID_HEADER    => group_id,
          SIZE_HEADER        => size,
          INDEX_HEADER       => index,
          BUSINESS_ID_HEADER => business_id
        )
        properties.merge(headers: headers, message_id: business_id)
      end
    end

    # Assembles groups on the subscriber side.
    #
    # A group is handed to the application in one piece, in the order of its
    # items, and only once every item is available. A missing tail is reported
    # as `:incomplete` (with the missing indexes) so the caller can requeue and
    # retry later; it is never passed to the application as a partial group.
    #
    # Items whose business ID was already handed over (for this or an earlier
    # group, for example after a requeue or a process reload) are dropped, so a
    # group can be redelivered without being shown twice. Pass a persistent
    # {SeenStore} to keep that knowledge across process restarts.
    #
    # Groups are handed over in the order of their sequence numbers. A group
    # can only be handed over after every earlier group, so the application
    # sees the same order it accepted the groups in.
    #
    # @api public
    class Assembler
      # Raised when more groups than `max_pending_groups` are waiting for a
      # tail. The held items cannot be dropped safely in automatic
      # acknowledgement mode, so this is surfaced instead of growing without
      # bound.
      class TooManyPendingGroups < Exception; end

      Item = Struct.new(:group_id, :sequence, :index, :size, :business_id, :payload, :properties, keyword_init: true)

      # In-memory record of the business IDs that were already handed over.
      # @api public
      class SeenStore
        def initialize(capacity: 100_000)
          @capacity = capacity
          @seen     = Set.new
          @order    = []
          @mutex    = ::Mutex.new
        end

        def include?(business_id)
          @mutex.synchronize { @seen.include?(business_id) }
        end

        def add(business_id)
          @mutex.synchronize do
            return if @seen.include?(business_id)

            @seen << business_id
            @order << business_id
            while @order.size > @capacity
              @seen.delete(@order.shift)
            end
          end
        end
      end

      # A small append-only journal that keeps the already shown business IDs
      # across a process reload. Each process needs its own file.
      # @api public
      class FileSeenStore
        def initialize(path)
          @path  = path
          @mutex = ::Mutex.new
          @seen  = Set.new
          if File.exist?(@path)
            File.foreach(@path, chomp: true) { |line| @seen << line unless line.empty? }
          end
          @file = File.open(@path, "a")
          @file.sync = true
        end

        def include?(business_id)
          @mutex.synchronize { @seen.include?(business_id) }
        end

        def add(business_id)
          @mutex.synchronize do
            return if @seen.include?(business_id)

            @file.puts(business_id)
            @seen << business_id
          end
        end

        def close
          @mutex.synchronize { @file.close unless @file.closed? }
        end
      end

      # @param [Integer] max_pending_groups How many incomplete groups may wait for their tail
      #   before {TooManyPendingGroups} is raised
      # @param [Integer] seen_capacity How many recently delivered business IDs are remembered
      # @param [SeenStore, nil] seen_store Store for already handed-over business IDs
      def initialize(max_pending_groups: 256, seen_capacity: 100_000, seen_store: nil)
        @max_pending_groups = max_pending_groups
        @seen     = seen_store || SeenStore.new(capacity: seen_capacity)
        @groups   = {}
        @next_sequence = nil
        @mutex    = ::Mutex.new
      end

      # Accepts one delivery.
      #
      # @param [Bunny::DeliveryInfo] delivery_info
      # @param [Bunny::MessageProperties] properties
      # @param [String] payload
      # @return [Array(Symbol, Array)] outcome and payload:
      #   * `:complete` with every newly visible item, in group and item order,
      #     as [business ID, payload, properties] triples
      #   * `:incomplete` with the group indexes still missing
      #   * `:duplicate` when the business ID was already handed over
      #   * `:not_a_group_item` for ordinary messages
      # @api public
      def handle(delivery_info, properties, payload)
        headers = properties && properties.headers
        return [:not_a_group_item, []] unless NotificationGroup.group_item?(headers)

        item = Item.new(
          group_id:    headers[GROUP_ID_HEADER],
          sequence:    Integer(headers[SEQUENCE_HEADER]),
          index:       Integer(headers[INDEX_HEADER]),
          size:        Integer(headers[SIZE_HEADER]),
          business_id: headers[BUSINESS_ID_HEADER],
          payload:     payload,
          properties:  properties
        )

        @mutex.synchronize do
          return [:duplicate, []] if @seen.include?(item.business_id)

          group = (@groups[item.group_id] ||= { sequence: item.sequence, size: item.size, items: {} })
          if group[:size] != item.size
            return [:invalid, []]
          end
          group[:items][item.index] = item

          if @groups.size > @max_pending_groups
            raise TooManyPendingGroups,
                  "#{@groups.size} notification groups are waiting for a missing item " \
                  "(limit: #{@max_pending_groups})"
          end

          complete = drain
          unless complete.empty?
            complete.each { |i| @seen.add(i.business_id) }
            return [:complete, complete.map { |i| [i.business_id, i.payload, i.properties] }]
          end

          missing = (0...group[:size]).reject { |i| group[:items].key?(i) }
          [:incomplete, missing]
        end
      end

      # @return [Array<Integer>] sequence numbers of groups that have been
      #   seen but not handed over yet
      def pending_sequences
        @mutex.synchronize { @groups.values.map { |g| g[:sequence] }.sort }
      end

      # @return [Integer] number of groups currently held back
      def pending_group_count
        @mutex.synchronize { @groups.size }
      end

      private

      # Collects consecutive groups that are complete, starting from the
      # earliest sequence. A group that arrives before an earlier, still
      # incomplete one stays queued so that visibility order matches the
      # order the publisher accepted the groups in.
      def drain
        handed_over = []
        loop do
          group = @groups.values.min_by { |g| g[:sequence] }
          break if group.nil?
          break if @next_sequence && group[:sequence] != @next_sequence
          break unless group[:items].size == group[:size]

          ordered = (0...group[:size]).map { |i| group[:items][i] }
          handed_over.concat(ordered)
          @groups.delete(ordered.first.group_id)
          @next_sequence = group[:sequence] + 1
        end
        handed_over
      end
    end
  end
end
