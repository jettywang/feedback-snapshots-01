"""Crash-consistency tests for cross-shard batch updates in FanoutCache."""

import json
import os
import pickle
import shutil
import subprocess as sp
import sys
import tempfile
import textwrap
import time

import pytest

import diskcache as dc


def _keys_for_shards(cache, count=2):
    """Return one key that hashes into every shard."""
    picked = {}
    candidate = 0
    while len(picked) < count:
        index = cache._shard_index(candidate)
        picked.setdefault(index, candidate)
        candidate += 1
    return [picked[index] for index in sorted(picked)]


def _make_cache(directory, shards=2):
    return dc.FanoutCache(directory, shards=shards)


def test_batch_set_delete_and_view():
    directory = tempfile.mkdtemp()
    try:
        cache = _make_cache(directory)
        cache['keep'] = 'base'
        with cache.batch() as batch:
            batch.set('a', 1, tag='t')
            batch.set('b', 2)
            batch.delete('keep')
            batch['c'] = 3
            assert batch.get('a') == 1
            assert batch.get('missing', 'd') == 'd'
            assert batch['b'] == 2
            assert 'a' in batch
            assert 'keep' not in batch
            assert batch.plan['a'] == ('set', 1, None, 't')
        assert cache['a'] == 1
        assert cache['b'] == 2
        assert cache['c'] == 3
        assert 'keep' not in cache
        assert cache.pending_batches() == []
        cache.check()
        cache.close()
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def test_batch_abort_rolls_back():
    directory = tempfile.mkdtemp()
    try:
        cache = _make_cache(directory)
        cache['a'] = 'old'
        with pytest.raises(RuntimeError):
            with cache.batch() as batch:
                batch.set('a', 'new')
                batch.set('b', 'new')
                raise RuntimeError('abort')
        assert cache['a'] == 'old'
        assert 'b' not in cache
        assert cache.pending_batches() == []
        cache.check()
        cache.close()
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def _dead_pid():
    """Return a PID that no live process holds."""
    pid = 200000
    while True:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return pid
        except PermissionError:
            pid += 1
        except OSError:
            return pid


def test_prepared_batch_rolled_back_after_crash():
    directory = tempfile.mkdtemp()
    try:
        cache = _make_cache(directory)
        batch_id = cache._batch_seq + 1
        cache._journal_con().execute(
            'INSERT INTO Batches (id, state, pid, created) VALUES (?, ?, ?, ?)',
            (
                batch_id,
                dc.fanout.BATCH_PREPARED,
                _dead_pid(),
                time.time(),
            ),
        )
        cache._journal_op(
            batch_id,
            0,
            cache._shard_index('a'),
            pickle.dumps(('set', 'a', 'new', None, None)),
        )
        cache.close()

        reopened = _make_cache(directory)
        assert reopened.pending_batches() == []
        assert 'a' not in reopened
        reopened.check()
        reopened.close()
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def _run_child(script, directory):
    env = dict(os.environ)
    env['BATCH_DIR'] = directory
    return sp.run(
        [sys.executable, '-c', textwrap.dedent(script)],
        env=env,
        stdout=sp.PIPE,
        stderr=sp.PIPE,
        text=True,
    )


_CHILD_PREP = """
    import os
    import diskcache as dc

    directory = os.environ['BATCH_DIR']
    cache = dc.FanoutCache(directory, shards=2)
    picked = {}
    candidate = 0
    while len(picked) < 2:
        picked.setdefault(cache._shard_index(candidate), candidate)
        candidate += 1
    keys = [picked[index] for index in sorted(picked)]
    for key in keys:
        cache[key] = 'old-%d' % key
    cache.close()
"""


def test_crash_between_shard_commits_replays_whole_generation():
    directory = tempfile.mkdtemp()
    try:
        prep = _run_child(_CHILD_PREP, directory)
        assert prep.returncode == 0, prep.stderr

        child = """
            import os
            import diskcache as dc

            directory = os.environ['BATCH_DIR']
            cache = dc.FanoutCache(directory, shards=2)
            picked = {}
            candidate = 0
            while len(picked) < 2:
                picked.setdefault(cache._shard_index(candidate), candidate)
                candidate += 1
            keys = [picked[index] for index in sorted(picked)]

            def hook(batch_id, shard_index):
                os._exit(42)  # Hard exit after the first shard commits.

            cache._commit_hook = hook
            with cache.batch() as batch:
                for key in keys:
                    batch.set(key, 'new-%d' % key)
        """
        result = _run_child(child, directory)
        assert result.returncode == 42, result.stderr

        recovered = _make_cache(directory)
        assert recovered.pending_batches() == []
        # The durable journal already marked the batch committed, so recovery
        # replays every shard: one coherent new generation, no mixed values.
        values = {key: recovered.get(key) for key in _reopen_keys(directory)}
        assert all(value.startswith('new-') for value in values.values()), values
        recovered.check()
        recovered.close()
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def _reopen_keys(directory):
    cache = dc.FanoutCache(directory, shards=2)
    picked = {}
    candidate = 0
    while len(picked) < 2:
        picked.setdefault(cache._shard_index(candidate), candidate)
        candidate += 1
    keys = [picked[index] for index in sorted(picked)]
    cache.close()
    return keys


def test_crash_after_full_confirmation_replays_everything():
    directory = tempfile.mkdtemp()
    try:
        prep = _run_child(_CHILD_PREP, directory)
        assert prep.returncode == 0, prep.stderr

        child = """
            import os
            import diskcache as dc

            directory = os.environ['BATCH_DIR']
            cache = dc.FanoutCache(directory, shards=2)
            picked = {}
            candidate = 0
            while len(picked) < 2:
                picked.setdefault(cache._shard_index(candidate), candidate)
                candidate += 1
            keys = [picked[index] for index in sorted(picked)]

            # Exit once every shard has committed: the journal is still
            # 'committed' and its rows have not yet been discarded.
            seen = set()

            def hook(batch_id, shard_index):
                seen.add(shard_index)
                if len(seen) == 2:
                    os._exit(43)

            cache._commit_hook = hook
            with cache.batch() as batch:
                for key in keys:
                    batch.set(key, 'new-%d' % key)
        """
        result = _run_child(child, directory)
        assert result.returncode == 43, result.stderr

        recovered = _make_cache(directory)
        assert recovered.pending_batches() == []
        values = {key: recovered.get(key) for key in _reopen_keys(directory)}
        assert all(value.startswith('new-') for value in values.values()), values
        recovered.check()
        recovered.close()
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def test_crash_before_commit_decision_rolls_back():
    directory = tempfile.mkdtemp()
    try:
        prep = _run_child(_CHILD_PREP, directory)
        assert prep.returncode == 0, prep.stderr

        child = """
            import os
            import diskcache as dc

            cache = dc.FanoutCache(os.environ['BATCH_DIR'], shards=2)
            picked = {}
            candidate = 0
            while len(picked) < 2:
                picked.setdefault(cache._shard_index(candidate), candidate)
                candidate += 1
            keys = [picked[index] for index in sorted(picked)]
            with cache.batch() as batch:
                for key in keys:
                    batch.set(key, 'new-%d' % key)
                # Staged but never marked committed: crash before the decision.
                state = cache._journal_con().execute(
                    'SELECT state FROM Batches WHERE id = ?', (batch.id,)
                ).fetchone()[0]
                assert state == 'prepared'
                os._exit(44)
        """
        result = _run_child(child, directory)
        assert result.returncode == 44, result.stderr

        recovered = _make_cache(directory)
        assert recovered.pending_batches() == []
        values = {key: recovered.get(key) for key in _reopen_keys(directory)}
        assert all(value.startswith('old-') for value in values.values()), values
        recovered.check()
        recovered.close()
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def test_two_processes_see_one_generation():
    directory = tempfile.mkdtemp()
    try:
        seed = _make_cache(directory)
        keys = _keys_for_shards(seed)
        for key in keys:
            seed[key] = 'old-%d' % key
        seed.close()

        crasher = """
            import os
            import diskcache as dc

            cache = dc.FanoutCache(os.environ['BATCH_DIR'], shards=2)
            picked = {}
            candidate = 0
            while len(picked) < 2:
                picked.setdefault(cache._shard_index(candidate), candidate)
                candidate += 1
            keys = [picked[index] for index in sorted(picked)]

            def hook(batch_id, shard_index):
                os._exit(42)

            cache._commit_hook = hook
            with cache.batch() as batch:
                for key in keys:
                    batch.set(key, 'new-%d' % key)
        """
        result = _run_child(crasher, directory)
        assert result.returncode == 42, result.stderr

        reader = """
            import json
            import os
            import diskcache as dc

            cache = dc.FanoutCache(os.environ['BATCH_DIR'], shards=2)
            picked = {}
            candidate = 0
            while len(picked) < 2:
                picked.setdefault(cache._shard_index(candidate), candidate)
                candidate += 1
            keys = [picked[index] for index in sorted(picked)]
            # Unrelated small read/write keeps working during recovery.
            cache['probe'] = 'ok'
            values = {str(key): cache.get(key) for key in keys}
            print(json.dumps({
                'values': values,
                'pending': cache.pending_batches(),
                'probe': cache['probe'],
            }))
        """
        outputs = []
        for _ in range(2):
            ran = _run_child(reader, directory)
            assert ran.returncode == 0, ran.stderr
            outputs.append(json.loads(ran.stdout.strip().splitlines()[-1]))

        generations = {
            value.split('-')[0]
            for output in outputs
            for value in output['values'].values()
        }
        # Both independent processes resolve to one identical generation.
        assert generations == {'new'}
        for output in outputs:
            assert output['pending'] == []
            assert output['probe'] == 'ok'
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def test_recovery_of_256_groups_under_two_seconds():
    directory = tempfile.mkdtemp()
    try:
        cache = dc.FanoutCache(directory, shards=8)
        groups = 256
        for group in range(groups):
            keys = ['g%d-k0' % group, 'g%d-k1' % group]
            batch_id = cache._batch_seq + 1
            cache._journal_con().execute(
                'INSERT INTO Batches (id, state, pid, created)'
                ' VALUES (?, ?, ?, ?)',
                (
                    batch_id,
                    dc.fanout.BATCH_COMMITTED,
                    os.getpid(),
                    time.time(),
                ),
            )
            for seq, key in enumerate(keys):
                shard = cache._shard_index(key)
                cache._journal_op(
                    batch_id,
                    seq,
                    shard,
                    pickle.dumps(
                        ('set', key, 'new-%d' % group, None, None)
                    ),
                )
            cache._batch_seq = batch_id
        cache.close()

        start = time.time()
        recovered = dc.FanoutCache(directory, shards=8)
        elapsed = time.time() - start
        assert elapsed < 2.0, elapsed
        assert recovered.pending_batches() == []
        for group in range(groups):
            assert recovered['g%d-k0' % group] == 'new-%d' % group
            assert recovered['g%d-k1' % group] == 'new-%d' % group
        recovered.check()
        recovered.close()
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def test_partial_application_replay_is_idempotent():
    directory = tempfile.mkdtemp()
    try:
        cache = _make_cache(directory)
        keys = _keys_for_shards(cache)
        for key in keys:
            cache[key] = 'old-%d' % key
        cache.close()

        first = _make_cache(directory)
        batch_id = first._batch_seq + 1
        first._journal_con().execute(
            'INSERT INTO Batches (id, state, pid, created)'
            ' VALUES (?, ?, ?, ?)',
            (batch_id, dc.fanout.BATCH_COMMITTED, os.getpid(), time.time()),
        )
        payloads = [
            (
                first._shard_index(keys[0]),
                pickle.dumps(('set', keys[0], 'redo-%d' % keys[0], None, None)),
            ),
            (
                first._shard_index(keys[1]),
                pickle.dumps(('set', keys[1], 'redo-%d' % keys[1], None, None)),
            ),
        ]
        for seq, (shard, payload) in enumerate(payloads):
            first._journal_op(batch_id, seq, shard, payload)

        # Apply only the first shard of the committed batch, then stop.
        shard = first._shards[payloads[0][0]]
        op_name, key, value, expire, tag = pickle.loads(payloads[0][1])
        with shard.transact(retry=True):
            shard.set(key, value, expire=expire, tag=tag, retry=True)
        assert first[keys[0]] == 'redo-%d' % keys[0]
        assert first[keys[1]] == 'old-%d' % keys[1]
        first.close()

        # Recovery finishes the second shard and leaves a single generation.
        recovered = _make_cache(directory)
        assert recovered.pending_batches() == []
        for key in keys:
            assert recovered[key] == 'redo-%d' % key
        recovered.check()
        recovered.close()
    finally:
        shutil.rmtree(directory, ignore_errors=True)
