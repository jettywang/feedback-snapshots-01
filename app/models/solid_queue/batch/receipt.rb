# frozen_string_literal: true

module SolidQueue
  class Batch
    # Exact, member-by-member reconciliation for batches that carry a business
    # manifest. Aggregate counters alone cannot prove that the expected member
    # set is present, especially across two independent databases whose local
    # ids and per-batch member numbers collide.
    module Receipt
      extend ActiveSupport::Concern

      class_methods do
        def members_migrated?
          @members_migrated ||= BatchMember.table_exists? &&
                                column_names.include?("batch_key")
        end

        # Find the local batch row for a stable business batch credential.
        # The same +batch_key+ is written to every database involved in a dual
        # write/cutover, unlike the local integer +id+.
        def find_by_business_key(batch_key)
          return nil if batch_key.blank? || !members_migrated?
          find_by(batch_key: batch_key)
        end

        # Member digest for one business batch in this database: a deterministic
        # list of +[member_key, state]+ pairs ordered by the business credential.
        # Comparing these digests across the old/new databases (and the customer
        # receipt) proves member sets agree one by one.
        def member_digest_for(batch_key)
          batch = find_by_business_key(batch_key)
          batch&.member_digest
        end
      end

      # True when the manifest feature is installed and this batch declared
      # members. Batches without a manifest keep the historical counter-only
      # completion behavior.
      def manifest?
        self.class.members_migrated? && batch_members.exists?
      end

      # Every declared business member has at least one job row in this batch.
      # Work still in flight is separately gated by the outstanding
      # batch_executions check in {#finish}.
      def manifest_complete?
        return true unless self.class.members_migrated?
        return true unless batch_members.exists?

        batch_members.none? do |member|
          !SolidQueue::Job.where(batch_id: id, active_job_id: member.member_key).exists?
        end
      end

      def missing_member_keys
        return [] unless self.class.members_migrated?

        batch_members.ordered.filter_map do |member|
          member.member_key if member.receipt_state == "missing"
        end
      end

      # Canonical per-member digest scoped to this business batch. The member
      # number is included for display/ordering but identity is the credential.
      def member_digest
        return [] unless self.class.members_migrated?

        batch_members.order(:member_key).map do |member|
          [member.member_key, member.receipt_state]
        end
      end

      # A customer-facing receipt with both the legacy counters and the exact
      # member set. +complete?+ is true only when every declared member is present
      # and no member is still unresolved.
      def receipt
        members = if self.class.members_migrated?
                    batch_members.ordered.map(&:receipt_entry)
                  else
                    []
                  end
        missing = members.select { |entry| entry[:state] == "missing" }.map { |entry| entry[:member_key] }
        unresolved = members.reject { |entry| %w[completed failed].include?(entry[:state]) }

        {
          id: id,
          batch_key: batch_key,
          active_job_batch_id: active_job_batch_id,
          status: status,
          finished: finished?,
          succeeded: succeeded?,
          failed: failed?,
          total_jobs: total_jobs,
          completed_jobs: completed_jobs,
          failed_jobs: failed_jobs,
          pending_jobs: pending_jobs,
          expected_member_count: members.size,
          member_count: members.size - missing.size,
          missing_member_keys: missing,
          unresolved_member_keys: unresolved.map { |entry| entry[:member_key] },
          receipt_complete: finished? && missing.empty? && unresolved.empty?,
          members: members
        }
      end

      # Idempotently declare the expected member set from +[key, number]+ pairs.
      def declare_members(specs)
        return [] unless self.class.members_migrated?

        specs.map do |spec|
          key = spec.is_a?(Hash) ? spec[:key] || spec[:member_key] : spec.first
          no = spec.is_a?(Hash) ? spec[:no] || spec[:member_no] : spec[1]
          BatchMember.declare!(batch: self, member_key: key, member_no: no)
        end
      end

      def declare_member(member_key:, member_no: nil)
        declare_members([{ key: member_key, no: member_no }]).first
      end
    end
  end
end
