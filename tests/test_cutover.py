"""Tests for the two-Redis cutover/rollback coordinator."""

from redis import Redis

from rq import Queue
from rq.attempt_fence import failure_ledger_key, recorded_attempts
from rq.cutover import Cutover
from rq.job import Job, JobStatus, Retry
from rq.registry import FailedJobRegistry, ScheduledJobRegistry

from tests import RQTestCase


def noop():
    return None


def done():
    return 'done'


def _other_redis(connection) -> Redis:
    kwargs = dict(connection.connection_pool.connection_kwargs)
    db = int(kwargs.get('db', 0)) + 1
    kwargs['db'] = db
    return Redis(**kwargs)


class TestCutover(RQTestCase):
    def setUp(self):
        super().setUp()
        self.new_connection = _other_redis(self.connection)
        self.new_connection.flushdb()
        self.old = self.connection
        self.new = self.new_connection
        self.queue_name = 'cutover-test'
        self.old_q = Queue(self.queue_name, connection=self.old)
        self.new_q = Queue(self.queue_name, connection=self.new)
        self.cutover = Cutover(self.old, self.new, queue=self.queue_name)

    def tearDown(self):
        self.new_connection.flushdb()
        self.new_connection.close()
        super().tearDown()

    def test_terminal_exhausted_job_moves_to_failed_registry_only(self):
        job_id = 'exhausted'
        job = Job.create(
            func=noop,
            connection=self.old,
            id=job_id,
            retry=Retry(max=1),
            status=JobStatus.FAILED,
        )
        job.retries_left = 0
        job.attempt = 2
        job.save()
        failed = FailedJobRegistry(name=self.queue_name, connection=self.old)
        failed.add(job, ttl=3600, exc_string='boom')
        self.old_q.push_job_id(job_id)  # naive copy left it on the live list too

        report = self.cutover.cutover()

        self.assertEqual(report.authority, 'new')
        self.assertIn(job_id, FailedJobRegistry(name=self.queue_name, connection=self.new))
        self.assertIsNone(self.new.lpos(self.cutover.queue_key('new'), job_id))
        self.assertIsNone(self.new.zscore(self.cutover.registry_key('new', 'scheduled'), job_id))
        migrated = Job.fetch(job_id, connection=self.new)
        self.assertEqual(migrated.get_status(), JobStatus.FAILED)
        self.assertEqual(migrated.retries_left, 0)
        self.assertEqual(self.cutover.drift_count('new'), 0)

    def test_retry_pending_job_preserves_budget_and_queue_membership(self):
        job_id = 'retry-pending'
        job = Job.create(
            func=noop,
            connection=self.old,
            id=job_id,
            retry=Retry(max=2, interval=[5, 10]),
        )
        job.retries_left = 1
        job.attempt = 1
        job._status = JobStatus.QUEUED
        job.save()
        self.old_q.push_job_id(job_id)

        self.cutover.cutover()

        migrated = Job.fetch(job_id, connection=self.new)
        self.assertEqual(migrated.retries_left, 1)
        self.assertEqual(migrated.attempt, 1)
        self.assertIsNotNone(self.new.lpos(self.cutover.queue_key('new'), job_id))
        self.assertEqual(
            self.new.hget(Job.key_for(job_id), 'retry_intervals').decode(),
            '[5, 10]',
        )
        self.assertEqual(self.cutover.drift_count('new'), 0)

    def test_late_stale_notification_does_not_mutate_newer_state(self):
        job_id = 'late-one'
        job = Job.create(func=done, connection=self.new, id=job_id)
        job.retries_left = 1
        job.attempt = 2
        job._status = JobStatus.FINISHED
        job.save()
        self.new.hset(failure_ledger_key(job_id), '1', 'old-exec-1')

        event = self.cutover.relay_failure('new', job_id, attempt=1,
                                           execution_id='old-exec-1-late')

        self.assertEqual(event['decision'], 'stale')
        refreshed = Job.fetch(job_id, connection=self.new)
        self.assertEqual(refreshed.get_status(), JobStatus.FINISHED)
        self.assertEqual(refreshed.attempt, 2)
        self.assertEqual(refreshed.retries_left, 1)
        ledger = recorded_attempts(self.new, job_id)
        self.assertEqual(ledger[1], 'old-exec-1')

    def test_stabilize_evicts_stray_terminal_queue_push(self):
        job_id = 'stray-terminal'
        job = Job.create(func=noop, connection=self.new, id=job_id,
                         status=JobStatus.FAILED)
        job.retries_left = 0
        job.attempt = 3
        job.save()
        FailedJobRegistry(name=self.queue_name, connection=self.new).add(job, ttl=3600)
        self.new_q.push_job_id(job_id)
        self.assertEqual(self.cutover.drift_count('new'), 1)

        elapsed = self.cutover.stabilize('new', timeout=2.0)

        self.assertLessEqual(elapsed, 2.0)
        self.assertIsNone(self.new.lpos(self.cutover.queue_key('new'), job_id))
        self.assertIn(job_id, FailedJobRegistry(name=self.queue_name, connection=self.new))
        self.assertEqual(self.cutover.drift_count('new'), 0)

    def test_rollback_is_symmetric_and_idempotent(self):
        job_id = 'rollback-job'
        job = Job.create(func=noop, connection=self.new, id=job_id,
                         status=JobStatus.FAILED)
        job.retries_left = 0
        job.attempt = 1
        job.save()
        FailedJobRegistry(name=self.queue_name, connection=self.new).add(job, ttl=3600)

        report = self.cutover.rollback()
        self.assertEqual(report.authority, 'old')
        self.assertIn(job_id, FailedJobRegistry(name=self.queue_name, connection=self.old))
        self.assertIsNone(self.old.lpos(self.cutover.queue_key('old'), job_id))

        # Re-running the rollback must stay convergent and not duplicate state.
        second = self.cutover.rollback()
        self.assertEqual(second.authority, 'old')
        self.assertEqual(self.cutover.drift_count('old'), 0)
        self.assertEqual(
            self.old.zcard(self.cutover.registry_key('old', 'failed')), 1
        )
