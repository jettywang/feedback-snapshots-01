# frozen_string_literal: true

require "test_helper"

class SolidQueue::BatchMemberTest < ActiveSupport::TestCase
  self.use_transactional_tests = false

  class BatchMemberReconcileJob < ApplicationJob
    queue_as :background

    def perform(_member_key = nil)
      true
    end
  end

  teardown do
    SolidQueue::Job.destroy_all
    SolidQueue::BatchMember.destroy_all
    SolidQueue::Batch.destroy_all
  end

  test "manifest declarations are idempotent and member numbers are scoped per batch" do
    first = SolidQueue::Batch.create!(batch_key: "BK-SCOPE-1")
    second = SolidQueue::Batch.create!(batch_key: "BK-SCOPE-2")

    member = first.declare_member(member_key: "BK-SCOPE-1#2", member_no: 2)
    again = first.declare_member(member_key: "BK-SCOPE-1#2", member_no: 2)
    assert_equal member.id, again.id
    assert_equal 1, first.batch_members.count

    # The same ordinal number in another business batch is a different member.
    second.declare_member(member_key: "BK-SCOPE-2#2", member_no: 2)
    assert_equal 2, SolidQueue::BatchMember.where(member_no: 2).count

    # Within one batch, member numbers stay unique.
    assert_raises(ActiveRecord::RecordNotUnique) do
      first.batch_members.create!(member_key: "BK-SCOPE-1#other", member_no: 2)
    end
  end

  test "business batch key is unique and resolves the same batch credential" do
    batch = SolidQueue::Batch.create!(batch_key: "BK-KEY")

    assert_equal batch, SolidQueue::Batch.find_by_business_key("BK-KEY")
    assert_nil SolidQueue::Batch.find_by_business_key("missing")
    assert_raises(ActiveRecord::RecordNotUnique) do
      SolidQueue::Batch.create!(batch_key: "BK-KEY")
    end
  end

  test "receipt stays incomplete while a declared member is missing and same credential refill completes once" do
    batch = SolidQueue::Batch.create!(batch_key: "BK-GATE", on_finish: BatchCompletionJob)
    batch.declare_members([
      { key: "BK-GATE#1", no: 1 },
      { key: "BK-GATE#2", no: 2 }
    ])

    enqueue_member(batch, "BK-GATE#1")
    job_one = SolidQueue::Job.find_by!(active_job_id: "BK-GATE#1")
    assert_equal batch.id, job_one.batch_id
    assert_equal job_one.id, SolidQueue::BatchMember.find_by(member_key: "BK-GATE#1").job_id

    # The only accepted member finishes; the declared #2 was rejected and has no job.
    job_one.finished!
    batch.reload

    assert_not batch.finished?
    assert_nil batch.finished_at
    receipt = batch.receipt
    assert_equal false, receipt[:receipt_complete]
    assert_equal false, receipt[:succeeded]
    assert_equal ["BK-GATE#2"], receipt[:missing_member_keys]
    assert_equal "missing", receipt[:members].find { |member| member[:member_key] == "BK-GATE#2" }[:state]
    assert_equal 0, SolidQueue::Job.where(class_name: "BatchCompletionJob").count

    # Recovery refills the original batch with the same business credential.
    batch.declare_member(member_key: "BK-GATE#2", member_no: 2)
    enqueue_member(batch, "BK-GATE#2")
    job_two = SolidQueue::Job.find_by!(active_job_id: "BK-GATE#2")
    job_two.finished!
    batch.reload

    assert batch.finished?
    assert batch.succeeded?
    final_receipt = batch.receipt
    assert_equal 2, final_receipt[:expected_member_count]
    assert_equal [], final_receipt[:missing_member_keys]
    assert final_receipt[:receipt_complete]
    assert_equal [
      ["BK-GATE#1", "completed"],
      ["BK-GATE#2", "completed"]
    ], batch.member_digest
    assert_equal 1, SolidQueue::Job.where(class_name: "BatchCompletionJob").count
    assert_equal 2, batch.batch_members.count
  end

  test "member digest is scoped to the business batch across same-numbered neighbors" do
    original = SolidQueue::Batch.create!(batch_key: "BK-DIGEST")
    neighbor = SolidQueue::Batch.create!(batch_key: "BK-OTHER")

    original.declare_members([{ key: "BK-DIGEST#1", no: 1 }, { key: "BK-DIGEST#2", no: 2 }])
    neighbor.declare_member(member_key: "BK-OTHER#2", member_no: 2)
    enqueue_member(original, "BK-DIGEST#1")
    SolidQueue::Job.find_by!(active_job_id: "BK-DIGEST#1").finished!

    digest = SolidQueue::Batch.member_digest_for("BK-DIGEST")
    assert_equal [["BK-DIGEST#1", "completed"], ["BK-DIGEST#2", "missing"]], digest
    assert_equal [["BK-OTHER#2", "missing"]], SolidQueue::Batch.member_digest_for("BK-OTHER")
  end

  test "batches without a manifest keep counter-only completion" do
    batch = SolidQueue::Batch.enqueue do
      BatchMemberReconcileJob.perform_later("legacy")
    end

    job = batch.jobs.sole
    job.finished!
    batch.reload

    assert batch.finished?
    assert batch.succeeded?
    receipt = batch.receipt
    assert_equal 0, receipt[:expected_member_count]
    assert receipt[:receipt_complete]
    assert_equal [], batch.member_digest
  end

  private
    def enqueue_member(batch, member_key)
      batch.enqueue do
        job = BatchMemberReconcileJob.new(member_key)
        job.job_id = member_key
        job.enqueue
      end
    end
end
