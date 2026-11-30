# frozen_string_literal: true

module Listen
  module RunControl
    # A file/dir event tagged with the exact rule generation that admitted it.
    #
    # `generation` is fixed at checkpoint A and never recomputed later, which is
    # what lets the on-call engineer tell events received before a rule change
    # apart from events received after it. `batch_id` groups events ingested
    # under the same generation so a drain or an emergency pause can refer to a
    # whole batch instead of individual files.
    class Event
      attr_reader :type, :change, :relative_path, :generation, :batch_id,
                  :ingested_at

      def initialize(type, change, relative_path, generation, ingested_at)
        @type = type
        @change = change
        @relative_path = relative_path
        @generation = generation
        @batch_id = "batch-g#{generation}"
        @ingested_at = ingested_at
        freeze
      end

      def file?
        @type == :file
      end

      def label
        "#{@change}:#{@relative_path}[#{@batch_id}]"
      end
    end
  end
end
