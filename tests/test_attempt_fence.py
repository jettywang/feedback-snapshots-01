"""Tests for monotonic attempt fencing and idempotent failure accounting."""

from rq import Queue, SimpleWorker
from rq.attempt_fence import (
    apply_failure_report,
    bump_attempt,
    claim_failure_report,
    recorded_attempts,
)
from rq.job import Job, JobStatus, Retry
from rq.registry import FailedJobRegistry

from tests import RQTestCase


def always_failing():
    raise RuntimeError('deterministic failure for attempt fence tests')


class TestAttemptFence(RQTestCase):
    def _seed_job(self, job_id='fence-job', retries_left=2, attempt=None):
        job = Job.create(
            func=always_failing,
            connection=self.connection,
            id=job_id,
            retry=Retry(max=retries_left),
        )
        job.retries_left = retries_left
        job.save()
        if attempt is not None:
            self.connection.hset(Job.key_for(job_id), 'attempt', attempt)
        return job

    def test_bump_attempt_is_monotonic(self):
        self.assertEqual(bump_attempt(self.connection, 'bump-job'), 1)
        self.assertEqual(bump_attempt(self.connection, 'bump-job'), 2)
        self.assertEqual(
            int(self.connection.hget(Job.key_for('bump-job'), 'attempt')), 2
        )

    def test_claim_applied_then_duplicate(self):
        self._seed_job('claim-job', retries_left=2, attempt=1)
        first = claim_failure_report(self.connection, 'claim-job', 1, 'exec-1')
        second = claim_failure_report(self.connection, 'claim-job', 1, 'exec-1-replay')
        self.assertEqual(first.status, 'applied')
        self.assertEqual(second.status, 'duplicate')
        self.assertEqual(recorded_attempts(self.connection, 'claim-job'), {1: 'exec-1'})

    def test_claim_rejects_older_attempt(self):
        self._seed_job('stale-job', retries_left=2, attempt=2)
        stale = claim_failure_report(self.connection, 'stale-job', 1, 'old-exec')
        current = claim_failure_report(self.connection, 'stale-job', 2, 'new-exec')
        self.assertEqual(stale.status, 'stale')
        self.assertEqual(current.status, 'applied')
        ledger = recorded_attempts(self.connection, 'stale-job')
        self.assertNotIn(1, ledger)
        self.assertEqual(ledger[2], 'new-exec')

    def test_claim_legacy_without_attempt(self):
        self._seed_job('legacy-job')
        decision = claim_failure_report(self.connection, 'legacy-job', None, 'unknown')
        self.assertEqual(decision.status, 'legacy')
        self.assertEqual(recorded_attempts(self.connection, 'legacy-job'), {})

    def test_apply_failure_consumes_each_budget_once(self):
        self._seed_job('budget-job', retries_left=2)
        bump_attempt(self.connection, 'budget-job')  # -> 1
        first = apply_failure_report(self.connection, 'budget-job', 1, 'exec-1')
        replay = apply_failure_report(self.connection, 'budget-job', 1, 'exec-1-replay')
        self.assertEqual(first.status, 'retried')
        self.assertEqual(first.remaining_retries, 1)
        self.assertEqual(replay.status, 'duplicate')
        self.assertEqual(int(self.connection.hget(Job.key_for('budget-job'), 'retries_left')), 1)

        bump_attempt(self.connection, 'budget-job')  # -> 2
        second = apply_failure_report(self.connection, 'budget-job', 2, 'exec-2')
        self.assertEqual(second.status, 'retried')
        self.assertEqual(second.remaining_retries, 0)

        bump_attempt(self.connection, 'budget-job')  # -> 3
        terminal = apply_failure_report(self.connection, 'budget-job', 3, 'exec-3')
        self.assertEqual(terminal.status, 'terminal')
        self.assertEqual(
            self.connection.hget(Job.key_for('budget-job'), 'status').decode(),
            JobStatus.FAILED.value,
        )
        self.assertEqual(set(recorded_attempts(self.connection, 'budget-job')), {1, 2, 3})

    def test_worker_failure_path_records_attempt_ledger(self):
        queue = Queue('fence-worker', connection=self.connection)
        queue.enqueue(always_failing, job_id='worker-fence', retry=Retry(max=1, interval=0))
        worker = SimpleWorker([queue], connection=self.connection, name='fence-worker-test')
        worker.work(burst=True, logging_level='ERROR')

        job = Job.fetch('worker-fence', connection=self.connection)
        self.assertEqual(job.get_status(), JobStatus.FAILED)
        self.assertEqual(job.retries_left, 0)
        self.assertEqual(job.attempt, 2)
        self.assertIn('worker-fence', FailedJobRegistry(name='fence-worker', connection=self.connection))
        ledger = recorded_attempts(self.connection, 'worker-fence')
        self.assertEqual(set(ledger), {1, 2})
        # Each ledger token is the distinct Execution id of that round.
        self.assertNotEqual(ledger[1], ledger[2])
