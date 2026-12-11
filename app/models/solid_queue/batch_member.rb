# frozen_string_literal: true

module SolidQueue
  # A declared member of a {Batch}'s business manifest.
  #
  # +member_key+ is the provider-agnostic business credential for the member,
  # normally the enqueued job's +active_job_id+ (the same value the caller uses
  # when filling a gap with the original business credential). It is unique only
  # *within its batch*, and the manifest itself is correlated across independent
  # databases through {Batch#batch_key}. Local integer primary keys and per-batch
  # ordinal numbers restart in every database, so matching members by those
  # alone can let another batch's same-numbered member stand in for a missing one.
  class BatchMember < Record
    belongs_to :batch
    belongs_to :job, optional: true

    validates :member_key, presence: true

    scope :ordered, -> { order(:member_no, :id) }

    class << self
      # Idempotently declare a member. Re-declaring the same business credential
      # (for example after a reload or a retried admission) returns the existing row.
      def declare!(batch:, member_key:, member_no: nil)
        record = batch.batch_members.find_by(member_key: member_key)
        return record if record

        batch.batch_members.create!(member_key: member_key, member_no: member_no, state: "pending")
      rescue ActiveRecord::RecordNotUnique
        batch.batch_members.find_by!(member_key: member_key)
      end

      # Link a freshly enqueued job to the manifest row carrying its business
      # credential. Best-effort bookkeeping; receipt state is derived from jobs.
      def link_for_job(job)
        return unless Batch.table_exists? && table_exists? && job.batch_id && job.active_job_id

        where(batch_id: job.batch_id, member_key: job.active_job_id)
          .update_all(job_id: job.id, updated_at: Time.current)
      end
    end

    # Logical jobs share the member's business credential across retries/attempts.
    def logical_jobs
      SolidQueue::Job.where(batch_id: batch_id, active_job_id: member_key)
    end

    # Derived terminal/in-flight state, computed from the actual job rows rather
    # than a cached counter, so a rejected or never-enqueued member stays +missing+.
    def receipt_state
      job_ids = logical_jobs.pluck(:id)
      return "missing" if job_ids.empty?

      if SolidQueue::FailedExecution.where(job_id: job_ids).exists?
        "failed"
      elsif SolidQueue::BatchExecution.where(job_id: job_ids).exists? ||
            SolidQueue::Job.where(id: job_ids).where(finished_at: nil).exists?
        "pending"
      else
        "completed"
      end
    end

    def receipt_entry
      {
        member_key: member_key,
        member_no: member_no,
        state: receipt_state,
        job_id: job_id
      }
    end
  end
end
