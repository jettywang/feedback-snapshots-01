from __future__ import annotations

import time
import zlib
from base64 import b64decode, b64encode
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from redis import Redis

from .defaults import RQ_KEY_PREFIX, UNSERIALIZABLE_RETURN_VALUE_PAYLOAD
from .job import Job
from .serializers import resolve_serializer
from .utils import decode_redis_hash, now

# Special stream ID that sorts before every real entry, i.e. "read from the start".
FIRST_STREAM_ID = '0-0'


class Result:
    class Type(Enum):
        SUCCESSFUL = 1
        FAILED = 2
        STOPPED = 3
        RETRIED = 4
        MAX_RETRIES_EXCEEDED = 5

    def __init__(
        self,
        job_id: str,
        type: Type,
        connection: Redis,
        id: str | None = None,
        created_at: datetime | None = None,
        return_value: Any | None = None,
        exc_string: str | None = None,
        worker_name: str = '',
        serializer=None,
        execution_id: str | None = None,
        execution_started_at: datetime | None = None,
        execution_ended_at: datetime | None = None,
    ):
        self.return_value = return_value
        self.exc_string = exc_string
        self.type = type
        self.created_at = created_at if created_at else now()
        self.serializer = resolve_serializer(serializer)
        self.connection = connection
        self.job_id = job_id
        self.id = id
        self.worker_name = worker_name
        self.execution_id = execution_id
        self.execution_started_at = execution_started_at
        self.execution_ended_at = execution_ended_at

    def __repr__(self):
        return f'Result(id={self.id}, type={self.Type(self.type).name})'

    def __eq__(self, other):
        try:
            return self.id == other.id
        except AttributeError:
            return False

    def __bool__(self):
        return bool(self.id)

    @classmethod
    def create(
        cls,
        job,
        type,
        ttl,
        return_value=None,
        exc_string=None,
        worker_name='',
        pipeline=None,
        execution_id: str | None = None,
        execution_started_at: datetime | None = None,
        execution_ended_at: datetime | None = None,
    ) -> Result:
        result = cls(
            job_id=job.id,
            type=type,
            connection=job.connection,
            return_value=return_value,
            exc_string=exc_string,
            worker_name=worker_name,
            serializer=job.serializer,
            execution_id=execution_id,
            execution_started_at=execution_started_at,
            execution_ended_at=execution_ended_at,
        )
        result.save(ttl=ttl, pipeline=pipeline)
        return result

    @classmethod
    def create_failure(
        cls,
        job,
        ttl,
        exc_string,
        worker_name='',
        pipeline=None,
        execution_id: str | None = None,
        execution_started_at: datetime | None = None,
        execution_ended_at: datetime | None = None,
    ) -> Result:
        result = cls(
            job_id=job.id,
            type=cls.Type.FAILED,
            connection=job.connection,
            exc_string=exc_string,
            worker_name=worker_name,
            serializer=job.serializer,
            execution_id=execution_id,
            execution_started_at=execution_started_at,
            execution_ended_at=execution_ended_at,
        )
        result.save(ttl=ttl, pipeline=pipeline)
        return result

    @classmethod
    def create_retried(
        cls,
        job,
        ttl,
        return_value,
        worker_name,
        execution_id: str,
        execution_started_at: datetime,
        execution_ended_at: datetime,
        pipeline=None,
    ) -> Result:
        return cls.create(
            job,
            cls.Type.RETRIED,
            ttl,
            return_value=return_value,
            worker_name=worker_name,
            pipeline=pipeline,
            execution_id=execution_id,
            execution_started_at=execution_started_at,
            execution_ended_at=execution_ended_at,
        )

    @classmethod
    def create_max_retries_exceeded(
        cls,
        job,
        ttl,
        return_value,
        worker_name,
        execution_id: str,
        execution_started_at: datetime,
        execution_ended_at: datetime,
        pipeline=None,
    ) -> Result:
        return cls.create(
            job,
            cls.Type.MAX_RETRIES_EXCEEDED,
            ttl,
            return_value=return_value,
            worker_name=worker_name,
            pipeline=pipeline,
            execution_id=execution_id,
            execution_started_at=execution_started_at,
            execution_ended_at=execution_ended_at,
        )

    @classmethod
    def all(cls, job: Job, serializer=None):
        """Returns all results for job"""
        if serializer is None:
            serializer = job.serializer
        # response = job.connection.zrange(cls.get_key(job.id), 0, 10, desc=True, withscores=True)
        response = job.connection.xrevrange(cls.get_key(job.id), '+', '-')
        results = []
        for result_id, payload in response:
            results.append(
                cls.restore(job.id, result_id.decode(), payload, connection=job.connection, serializer=serializer)
            )

        return results

    @classmethod
    def count(cls, job: Job) -> int:
        """Returns the number of job results"""
        return job.connection.xlen(cls.get_key(job.id))

    @classmethod
    def delete_all(cls, job: Job) -> None:
        """Delete all job results"""
        job.connection.delete(cls.get_key(job.id))

    @classmethod
    def restore(cls, job_id: str, result_id: str, payload: dict, connection: Redis, serializer=None) -> Result:
        """Create a Result object from given Redis payload"""
        created_at = datetime.fromtimestamp(int(result_id.split('-')[0]) / 1000, tz=timezone.utc)
        payload = decode_redis_hash(payload)
        # data, timestamp = payload
        # result_data = json.loads(data)
        # created_at = datetime.fromtimestamp(timestamp, tz=timezone.utc)

        serializer = resolve_serializer(serializer)
        return_value = payload.get('return_value')
        if return_value is not None:
            return_value = serializer.loads(b64decode(return_value.decode()))

        exc_string = payload.get('exc_string')
        if exc_string:
            exc_string = zlib.decompress(b64decode(exc_string)).decode()

        worker_name = payload.get('worker_name', b'').decode() if payload.get('worker_name') else ''

        execution_id = payload.get('execution_id')
        if execution_id:
            execution_id = execution_id.decode()

        execution_started_at = payload.get('execution_started_at')
        if execution_started_at:
            execution_started_at = datetime.fromtimestamp(float(execution_started_at), tz=timezone.utc)

        execution_ended_at = payload.get('execution_ended_at')
        if execution_ended_at:
            execution_ended_at = datetime.fromtimestamp(float(execution_ended_at), tz=timezone.utc)

        return Result(
            job_id,
            Result.Type(int(payload['type'])),
            connection=connection,
            serializer=serializer,
            id=result_id,
            created_at=created_at,
            return_value=return_value,
            exc_string=exc_string,
            worker_name=worker_name,
            execution_id=execution_id,
            execution_started_at=execution_started_at,
            execution_ended_at=execution_ended_at,
        )

    @classmethod
    def fetch(cls, job: Job, serializer=None) -> Result | None:
        """Fetch a result that matches a given job ID. The current sorted set
        based implementation does not allow us to fetch a given key by ID
        so we need to iterate through results, deserialize the payload and
        look for a matching ID.

        Future Redis streams based implementation may make this more efficient
        and scalable.
        """
        return None

    @staticmethod
    def _matches(
        result: 'Result',
        execution_id: str | None,
        last_id: str | None,
    ) -> bool:
        """Whether a restored result satisfies the caller's attribution fencing.

        `last_id` fences stream position (a result from an earlier round must be
        ignored) and `execution_id` fences the producing execution, so a late result
        of an older execution can never replace the current execution's result.
        """
        if last_id is not None and result.id is not None and result.id <= last_id:
            return False
        if execution_id is not None and result.execution_id != execution_id:
            return False
        return True

    @classmethod
    def _restore_if_matching(
        cls,
        job: Job,
        entry: tuple,
        serializer,
        execution_id: str | None,
        last_id: str | None,
    ) -> tuple['Result | None', str]:
        """Restore a stream entry, returning (result_or_None, entry_stream_id).

        Returns None when the entry does not match the requested attribution.
        """
        result_id, payload = entry
        result_id = result_id.decode()
        result = cls.restore(job.id, result_id, payload, connection=job.connection, serializer=serializer)
        if cls._matches(result, execution_id, last_id):
            return result, result_id
        return None, result_id

    @classmethod
    def fetch_latest(
        cls,
        job: Job,
        serializer=None,
        timeout: int = 0,
        execution_id: str | None = None,
        last_id: str | None = None,
        deadline: float | None = None,
    ) -> Result | None:
        """Returns the latest result for given job instance or ID.

        If a non-zero timeout is provided, block for a matching result until the
        timeout is reached. Attribution can be constrained with:

        - `last_id`: only results whose stream ID is strictly newer are returned,
          letting a caller ignore every result it has already observed.
        - `execution_id`: only results produced by this execution are returned,
          keeping a late result from an older execution (for example one still
          pointed at a decommissioned Redis) from replacing the current one.
        - `deadline`: absolute monotonic timestamp (as returned by
          `time.monotonic()`) at which the wait must end. Combined with `timeout`
          the earlier of the two limits applies, so a re-issued wait inherits the
          original caller's deadline instead of restarting the clock.
        """
        if serializer is None:
            serializer = job.serializer
        key = cls.get_key(job.id)
        # `fence_id` filters already-observed entries; `cursor` is the XREAD position.
        # They start equal but the cursor advances past every read entry, including
        # ones rejected by the attribution fence.
        fence_id = last_id or FIRST_STREAM_ID

        if not timeout and deadline is None:
            # If not blocking, use xrevrange to load a single result (as xread will load them all).
            response = job.connection.xrevrange(key, '+', '-')
            for entry in response:  # Newest first; the first matching entry is the answer.
                result, _ = cls._restore_if_matching(job, entry, serializer, execution_id, fence_id)
                if result is not None:
                    return result
            return None

        # Normalize the relative timeout onto the same monotonic clock as an explicit
        # deadline so a wait that skips stale entries never restarts the full window.
        timeout_deadline = time.monotonic() + timeout if timeout else None
        if deadline is None:
            deadline = timeout_deadline
        elif timeout_deadline is not None:
            deadline = min(deadline, timeout_deadline)

        cursor = fence_id
        # Unlike blpop, xread timeout is in milliseconds. Block relative to the
        # caller-owned deadline, returning None as soon as it expires.
        while True:
            # Redis treats block=0 as an infinite block, so always pass at least 1 ms.
            remaining_ms = max(1, int((deadline - time.monotonic()) * 1000))
            if time.monotonic() >= deadline:
                return None

            response = job.connection.xread({key: cursor}, block=remaining_ms)
            if not response:
                # xread returns when the block elapsed; the deadline is re-checked on the next loop.
                continue

            entries = response[0][1]  # Querying a single stream; xread also returns Result.id.
            # Advance the read cursor across the whole batch first. Otherwise, when the
            # newest entry is skipped by the fence, the next XREAD would re-read it forever.
            cursor = entries[-1][0].decode()
            # Entries arrive oldest -> newest; walk backwards to prefer the freshest match.
            for entry in reversed(entries):
                result, _ = cls._restore_if_matching(job, entry, serializer, execution_id, fence_id)
                if result is not None:
                    return result

    @classmethod
    def get_key(cls, job_id):
        return f'{RQ_KEY_PREFIX}:results:{job_id}'

    def save(self, ttl, pipeline=None):
        """Save result data to Redis"""
        key = self.get_key(self.job_id)

        connection = pipeline if pipeline is not None else self.connection
        # result = connection.zadd(key, {self.serialize(): self.created_at.timestamp()})
        result = connection.xadd(key, self.serialize(), maxlen=10)
        # If xadd() is called in a pipeline, it returns a pipeline object instead of stream ID
        if pipeline is None:
            self.id = result.decode()
        if ttl is not None:
            if ttl == -1:
                connection.persist(key)
            else:
                connection.expire(key, ttl)
        return self.id

    def serialize(self) -> dict[str, Any]:
        data: dict[str, Any] = {'type': self.type.value, 'worker_name': self.worker_name}

        if self.exc_string is not None:
            data['exc_string'] = b64encode(zlib.compress(self.exc_string.encode())).decode()

        try:
            serialized = self.serializer.dumps(self.return_value)
        except:  # noqa
            serialized = self.serializer.dumps(UNSERIALIZABLE_RETURN_VALUE_PAYLOAD)

        if self.return_value is not None:
            data['return_value'] = b64encode(serialized).decode()

        if self.execution_id:
            data['execution_id'] = self.execution_id

        if self.execution_started_at:
            data['execution_started_at'] = self.execution_started_at.timestamp()

        if self.execution_ended_at:
            data['execution_ended_at'] = self.execution_ended_at.timestamp()

        # return json.dumps(data)
        return data
