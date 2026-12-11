# frozen_string_literal: true

require 'rails_helper'

RSpec.describe GoodJob::TerminalReceipt do
  before do
    ActiveJob::Base.queue_adapter = GoodJob::Adapter.new(execution_mode: :external)
    stub_const 'TestJob', (Class.new(ActiveJob::Base) do
      def perform
        true
      end
    end)
  end

  describe '.record_all!' do
    it 'stores one receipt per business id and ignores duplicates' do
      active_job_id = SecureRandom.uuid

      expect(described_class.record_all!([{ active_job_id: active_job_id, state: :succeeded, finished_at: 1.hour.ago }])).to eq 1
      expect(described_class.record_all!([{ active_job_id: active_job_id, state: :succeeded, finished_at: 1.hour.ago }])).to eq 0

      receipt = described_class.find_by(active_job_id: active_job_id)
      expect(receipt).to have_attributes(state: :succeeded, job_class: nil)
    end

    it 'skips blank business ids' do
      expect(described_class.record_all!([{ active_job_id: nil, state: :succeeded }])).to eq 0
      expect(described_class.count).to eq 0
    end
  end

  describe '.prune!' do
    it 'removes receipts past their retention period' do
      described_class.record_all!([{ active_job_id: SecureRandom.uuid, state: :succeeded, finished_at: 60.days.ago }])

      expect(described_class.prune!).to eq 1
      expect(described_class.count).to eq 0
    end

    it 'caps the number of receipts, oldest first' do
      allow(GoodJob.configuration).to receive(:max_terminal_receipts).and_return(2)
      3.times do |index|
        described_class.record_all!([{ active_job_id: SecureRandom.uuid, state: :succeeded, finished_at: (10 - index).minutes.ago }])
      end

      expect(described_class.prune!).to eq 1
      expect(described_class.count).to eq 2
    end
  end

  describe 'integration with cleanup and enqueue' do
    it 'prevents a cleaned-up successful job from being enqueued again' do
      GoodJob.preserve_job_records = true
      active_job = TestJob.new
      GoodJob::Job.enqueue(active_job)

      job = GoodJob::Job.find(active_job.job_id)
      job.perform(lock_id: SecureRandom.uuid)
      expect(GoodJob::Job.where(active_job_id: active_job.job_id)).to exist

      GoodJob.cleanup_preserved_jobs(older_than: 0)

      expect(GoodJob::Job.where(active_job_id: active_job.job_id)).not_to exist
      expect(described_class.succeeded?(active_job.job_id)).to be true

      # A replayed enqueue of the same Active Job must not create a new record.
      expect(GoodJob::Job.enqueue(active_job)).to be false
      expect(GoodJob::Job.where(active_job_id: active_job.job_id)).not_to exist
    end

    it 'records a receipt when a successful job is destroyed instead of preserved' do
      allow(GoodJob).to receive(:preserve_job_records).and_return(false)
      active_job = TestJob.new
      GoodJob::Job.enqueue(active_job)

      GoodJob::Job.find(active_job.job_id).perform(lock_id: SecureRandom.uuid)

      expect(GoodJob::Job.where(active_job_id: active_job.job_id)).not_to exist
      expect(described_class.succeeded?(active_job.job_id)).to be true
      expect(GoodJob::Job.enqueue(active_job)).to be false
    end

    it 'still allows a retried job to be enqueued after its receipt is removed' do
      described_class.record_all!([{ active_job_id: SecureRandom.uuid, state: :succeeded }])
      active_job = TestJob.new

      described_class.record_all!([{ active_job_id: active_job.job_id, state: :succeeded }])
      expect(GoodJob::Job.enqueue(active_job)).to be false

      described_class.remove!(active_job.job_id)
      expect(GoodJob::Job.enqueue(active_job)).to be_a(GoodJob::Job)
    end

    it 'does not treat a cleaned-up discarded job as successfully executed' do
      allow(GoodJob).to receive(:preserve_job_records).and_return(true)
      active_job = TestJob.new
      GoodJob::Job.enqueue(active_job)
      GoodJob::Job.find(active_job.job_id).update!(finished_at: 1.hour.ago, error: "TestJob::Error: nope")

      GoodJob.cleanup_preserved_jobs(older_than: 0, include_discarded: true)

      expect(described_class.find_by(active_job_id: active_job.job_id).state).to eq :discarded
      expect(described_class.succeeded?(active_job.job_id)).to be false
      # A discarded item may legitimately be re-enqueued as a new attempt.
      expect(GoodJob::Job.enqueue(TestJob.new)).to be_a(GoodJob::Job)
    end
  end
end
