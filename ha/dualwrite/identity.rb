# frozen_string_literal: true

module Que
  module DualWrite
    # A single process-wide job identity that is unique across BOTH independent
    # Postgres instances.
    #
    # Each instance mints jobs from its own bigserial, so the same local id can
    # appear on both sides (the "old side late NOTIFY meets a new side job with
    # the same local id" collision).  A bare local id is therefore not a safe
    # correlation key across the fleet.  We embed the originating node in the
    # high bits of one signed 64-bit integer:
    #
    #   global_id = (origin_node << SEQ_BITS) | local_sequence
    #
    # It fits in a Postgres bigint, stays monotonic per origin, and never
    # collides between origins because the node occupies dedicated high bits.
    module Identity
      SEQ_BITS = 48
      SEQ_MASK = (1 << SEQ_BITS) - 1
      # 2^48 distinct sequences per node is far beyond any real queue volume.
      MAX_LOCAL_SEQ = SEQ_MASK
      # Nodes live in the top 16 bits but the highest of those is the bigint
      # sign bit, so only 1..32767 (15 bits) keep the encoded value inside a
      # signed 64-bit bigint. Two nodes need just ids 1 and 2.
      MAX_NODE = (1 << (64 - SEQ_BITS - 1)) - 1

      module_function

      def encode(node, local_seq)
        node = node.to_i
        local_seq = local_seq.to_i
        raise ArgumentError, "node must be in 1..#{MAX_NODE}" unless node.between?(1, MAX_NODE)
        raise ArgumentError, "local_seq must be in 0..#{MAX_LOCAL_SEQ}" unless local_seq.between?(0, MAX_LOCAL_SEQ)

        (node << SEQ_BITS) | local_seq
      end

      def origin_of(global_id)
        (global_id.to_i >> SEQ_BITS) & MAX_NODE
      end

      def local_of(global_id)
        global_id.to_i & SEQ_MASK
      end

      # SQL expressions (usable in a trigger or query) that mirror the Ruby
      # codec so the database can derive the same global id from its node id and
      # the local sequence value.
      SQL_ENCODE = "((origin_node::bigint << #{SEQ_BITS}) | local_seq::bigint)"
      SQL_ORIGIN = "((global_id >> #{SEQ_BITS}) & #{MAX_NODE})"
    end
  end
end
