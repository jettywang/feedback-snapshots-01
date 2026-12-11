# frozen_string_literal: true

require "test_helper"

class SolidQueue::RecurringExecutionLedgerTest < ActiveSupport::TestCase
  test "first claimant may start the run" do
    with_recurring_execution_ledger do
      assert SolidQueue::RecurringExecutionLedger.claim?("periodic_sync", 1.minute.from_now, claimant: "job-1")
    end
  end

  test "a different claimant may not start the same run" do
    with_recurring_execution_ledger do
      at = 1.minute.from_now
      SolidQueue::RecurringExecutionLedger.claim?("periodic_sync", at, claimant: "job-1")

      assert_not SolidQueue::RecurringExecutionLedger.claim?("periodic_sync", at, claimant: "job-2")
    end
  end

  test "the same claimant may reclaim its run, e.g. after a crash" do
    with_recurring_execution_ledger do
      at = 1.minute.from_now
      SolidQueue::RecurringExecutionLedger.claim?("periodic_sync", at, claimant: "job-1")

      assert SolidQueue::RecurringExecutionLedger.claim?("periodic_sync", at, claimant: "job-1")
    end
  end

  test "other tasks and other due times are claimed independently" do
    with_recurring_execution_ledger do
      at = 1.minute.from_now.change(usec: 0)
      SolidQueue::RecurringExecutionLedger.claim?("periodic_sync", at, claimant: "job-1")

      assert SolidQueue::RecurringExecutionLedger.claim?("periodic_sync", at + 1.minute, claimant: "job-2")
      assert SolidQueue::RecurringExecutionLedger.claim?("other_task", at, claimant: "job-2")
    end
  end

  test "due times are claimed to the second, as cron schedules fire on whole seconds" do
    with_recurring_execution_ledger do
      at = 1.minute.from_now.change(usec: 0)
      SolidQueue::RecurringExecutionLedger.claim?("periodic_sync", at, claimant: "job-1")

      assert_not SolidQueue::RecurringExecutionLedger.claim?("periodic_sync", at + 0.5.seconds, claimant: "job-2")
    end
  end

  test "any claimant may start when the ledger is not configured" do
    assert_not SolidQueue::RecurringExecutionLedger.configured?
    assert SolidQueue::RecurringExecutionLedger.claim?("periodic_sync", Time.current, claimant: "job-1")
  end

  test "clear in batches removes old claims and keeps recent ones" do
    with_recurring_execution_ledger do
      old_at = 2.days.ago.change(usec: 0)
      recent_at = 1.hour.ago.change(usec: 0)
      SolidQueue::RecurringExecutionLedger.claim?("periodic_sync", old_at, claimant: "job-1")
      SolidQueue::RecurringExecutionLedger.claim?("periodic_sync", recent_at, claimant: "job-1")
      SolidQueue::RecurringExecutionLedger.where(task_key: "periodic_sync", run_at: old_at).update_all(created_at: 2.days.ago)

      SolidQueue::RecurringExecutionLedger.clear_in_batches(older_than: 1.day)

      assert_nil SolidQueue::RecurringExecutionLedger.find_by(task_key: "periodic_sync", run_at: old_at)
      assert SolidQueue::RecurringExecutionLedger.find_by(task_key: "periodic_sync", run_at: recent_at)
    end
  end
end
