# frozen_string_literal: true

module SmarterCSV
  module Segmented
    # Base error for the segmented-commit access layer.
    class Error < StandardError; end

    # Raised when an incoming fragment envelope is malformed (missing keys,
    # bad types, unknown segment number, records that are not Hashes, ...).
    class MalformedFragment < Error; end

    # Raised when a fragment carrying an already-seen segment number arrives
    # with a different content checksum. The previously accepted fragment is
    # left untouched; the sender must resolve the disagreement out of band.
    class ContentConflict < Error
      attr_reader :issue_id, :segment, :accepted_checksum, :incoming_checksum

      def initialize(issue_id, segment, accepted_checksum, incoming_checksum)
        @issue_id = issue_id
        @segment = segment
        @accepted_checksum = accepted_checksum
        @incoming_checksum = incoming_checksum
        super(
          "segment #{segment} of issue #{issue_id.inspect} conflicts: " \
          "accepted #{accepted_checksum[0, 12]} vs incoming #{incoming_checksum[0, 12]}"
        )
      end
    end

    # Raised when a fragment cannot be durably staged (e.g. disk/IO failure).
    class StagingFailure < Error; end

    # Raised when the single, externally visible product cannot be published.
    class PublishFailure < Error; end
  end
end
