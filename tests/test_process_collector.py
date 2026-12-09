import os
import shutil
import tempfile
import threading
import unittest

from prometheus_client import CollectorRegistry, ProcessCollector
from prometheus_client.exposition import generate_latest


def write_proc_world(proc, pid, generation, utime=1677, stime=44, fds=5,
                     max_fds=2048, btime=1418183276):
    """Create a small synthetic /proc tree for one process generation."""
    pid_dir = os.path.join(proc, str(pid))
    fd_dir = os.path.join(pid_dir, 'fd')
    os.makedirs(fd_dir, exist_ok=True)
    with open(os.path.join(proc, 'stat'), 'wb') as stat:
        stat.write('btime {}\n'.format(btime).encode())
    # Tail fields after the comm's closing parenthesis; parts[11]/[12] are
    # utime/stime, parts[19] is starttime, parts[20]/[21] are vsize/rss.
    fields = (['R'] + ['0'] * 10 + [str(utime), str(stime)] + ['0'] * 6
              + [str(generation), '56274944', str(max(1, fds))])
    stat_line = '{} (svc) {}\n'.format(pid, ' '.join(fields)).encode()
    with open(os.path.join(pid_dir, 'stat'), 'wb') as stat:
        stat.write(stat_line)
    with open(os.path.join(pid_dir, 'limits'), 'wb') as limits:
        limits.write(
            b'Limit                     Soft Limit           Hard Limit           Units\n'
            b'Max open files            %d                 %d                 files\n'
            % (max_fds, max_fds))
    for index in range(fds):
        with open(os.path.join(fd_dir, str(index)), 'wb') as fd_entry:
            fd_entry.write(b'')


def snapshot_samples(registry):
    samples = {}
    for metric in registry.collect():
        for sample in metric.samples:
            samples[sample.name] = sample.value
    return samples


class TestProcessCollector(unittest.TestCase):
    def setUp(self):
        self.registry = CollectorRegistry()
        self.test_proc = os.path.join(os.path.dirname(os.path.realpath(__file__)), 'proc')

    def test_working(self):
        collector = ProcessCollector(proc=self.test_proc, pid=lambda: 26231, registry=self.registry)
        collector._ticks = 100
        collector._pagesize = 4096

        self.assertEqual(17.21, self.registry.get_sample_value('process_cpu_seconds_total'))
        self.assertEqual(56274944.0, self.registry.get_sample_value('process_virtual_memory_bytes'))
        self.assertEqual(8114176, self.registry.get_sample_value('process_resident_memory_bytes'))
        self.assertEqual(1418184099.75, self.registry.get_sample_value('process_start_time_seconds'))
        self.assertEqual(2048.0, self.registry.get_sample_value('process_max_fds'))
        self.assertEqual(5.0, self.registry.get_sample_value('process_open_fds'))
        self.assertEqual(None, self.registry.get_sample_value('process_fake_namespace'))

    def test_namespace(self):
        collector = ProcessCollector(proc=self.test_proc, pid=lambda: 26231, registry=self.registry, namespace='n')
        collector._ticks = 100
        collector._pagesize = 4096

        self.assertEqual(17.21, self.registry.get_sample_value('n_process_cpu_seconds_total'))
        self.assertEqual(56274944.0, self.registry.get_sample_value('n_process_virtual_memory_bytes'))
        self.assertEqual(8114176, self.registry.get_sample_value('n_process_resident_memory_bytes'))
        self.assertEqual(1418184099.75, self.registry.get_sample_value('n_process_start_time_seconds'))
        self.assertEqual(2048.0, self.registry.get_sample_value('n_process_max_fds'))
        self.assertEqual(5.0, self.registry.get_sample_value('n_process_open_fds'))
        self.assertEqual(None, self.registry.get_sample_value('process_cpu_seconds_total'))

    def test_working_584(self):
        collector = ProcessCollector(proc=self.test_proc, pid=lambda: "584\n", registry=self.registry)
        collector._ticks = 100
        collector._pagesize = 4096

        self.assertEqual(0.0, self.registry.get_sample_value('process_cpu_seconds_total'))
        self.assertEqual(10395648.0, self.registry.get_sample_value('process_virtual_memory_bytes'))
        self.assertEqual(634880, self.registry.get_sample_value('process_resident_memory_bytes'))
        self.assertEqual(1418291667.75, self.registry.get_sample_value('process_start_time_seconds'))
        self.assertEqual(None, self.registry.get_sample_value('process_max_fds'))
        self.assertEqual(None, self.registry.get_sample_value('process_open_fds'))

    def test_limits_without_max_open_files(self):
        # A readable limits file is not guaranteed to contain the
        # "Max open files" line, see
        # https://github.com/home-assistant/core/issues/140045.  The collector
        # used to raise UnboundLocalError (and with it break the import of
        # prometheus_client), instead of just omitting process_max_fds.
        with tempfile.TemporaryDirectory() as tmpdir:
            proc = os.path.join(tmpdir, 'proc')
            os.makedirs(os.path.join(proc, '123', 'fd'))
            with open(os.path.join(proc, 'stat'), 'wb') as stat:
                stat.write(b'btime 1234567890\n')
            with open(os.path.join(proc, '123', 'limits'), 'wb') as limits:
                limits.write(b'Limit                     Soft Limit           Hard Limit           Units\n'
                             b'Max cpu time              unlimited            unlimited            seconds\n'
                             b'Max open fides            2048                 4096                 files\n')
            registry = CollectorRegistry(auto_describe=True)
            ProcessCollector(proc=proc, pid=lambda: 123, registry=registry)

            self.assertEqual(0.0, registry.get_sample_value('process_open_fds'))
            self.assertEqual(None, registry.get_sample_value('process_max_fds'))
            # No stat file means the generation cannot be verified, so the
            # explicit attribution state reports missing while the auxiliary
            # fd family stays available for backwards compatibility.
            self.assertEqual(0.0, registry.get_sample_value('process_up'))

    def test_working_fake_pid(self):
        collector = ProcessCollector(proc=self.test_proc, pid=lambda: 123, registry=self.registry)
        collector._ticks = 100
        collector._pagesize = 4096

        self.assertEqual(None, self.registry.get_sample_value('process_cpu_seconds_total'))
        self.assertEqual(None, self.registry.get_sample_value('process_virtual_memory_bytes'))
        self.assertEqual(None, self.registry.get_sample_value('process_resident_memory_bytes'))
        self.assertEqual(None, self.registry.get_sample_value('process_start_time_seconds'))
        self.assertEqual(None, self.registry.get_sample_value('process_max_fds'))
        self.assertEqual(None, self.registry.get_sample_value('process_open_fds'))
        self.assertEqual(None, self.registry.get_sample_value('process_fake_namespace'))


class TestProcessCollectorGenerationIdentity(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.proc = os.path.join(self._tmpdir.name, 'proc')
        os.makedirs(self.proc)
        with open(os.path.join(self.proc, 'stat'), 'wb') as stat:
            stat.write(b'btime 1418183276\n')

    def tearDown(self):
        self._tmpdir.cleanup()

    def _collector(self, registry, pid=1001, namespace=''):
        collector = ProcessCollector(proc=self.proc, pid=lambda: pid,
                                     namespace=namespace, registry=registry)
        collector._ticks = 100
        return collector

    def test_verified_scrape_pins_all_samples_to_one_generation(self):
        write_proc_world(self.proc, 1001, generation=82375,
                         utime=1677, stime=44, fds=5)
        registry = CollectorRegistry()
        self._collector(registry)

        samples = snapshot_samples(registry)

        self.assertEqual(1.0, samples['process_up'])
        self.assertEqual(17.21, samples['process_cpu_seconds_total'])
        self.assertEqual(5.0, samples['process_open_fds'])
        self.assertEqual(2048.0, samples['process_max_fds'])
        self.assertEqual(1418184099.75, samples['process_start_time_seconds'])
        body = generate_latest(registry).decode()
        self.assertIn('process_up 1.0', body)

    def test_namespace_uses_prefixed_attribution_metric(self):
        write_proc_world(self.proc, 1001, generation=82375, fds=2)
        registry = CollectorRegistry()
        self._collector(registry, namespace='mydaemon')

        samples = snapshot_samples(registry)

        self.assertEqual(1.0, samples['mydaemon_process_up'])
        self.assertEqual(2.0, samples['mydaemon_process_open_fds'])
        self.assertEqual(17.21, samples['mydaemon_process_cpu_seconds_total'])
        self.assertNotIn('process_up', samples)

    def test_drift_during_scrape_emits_explicit_missing_state(self):
        write_proc_world(self.proc, 1001, generation=82375, fds=5)
        registry = CollectorRegistry()
        collector = self._collector(registry)
        real_read_stat = collector._read_stat
        call_count = {'n': 0}

        def drifting_read_stat(pid_path):
            call_count['n'] += 1
            snapshot = real_read_stat(pid_path)
            # The verification read after the auxiliary reads sees a reused
            # PID generation, as can happen during an online service cutover.
            if call_count['n'] % 2 == 0:
                snapshot = dict(snapshot)
                snapshot['generation'] = snapshot['generation'] + 1_000_000
            return snapshot

        collector._read_stat = drifting_read_stat

        samples = snapshot_samples(registry)
        self.assertEqual({'process_up': 0.0}, samples)

        # The HTTP exposition path must keep rendering the missing state and
        # must not include any mixed-generation process samples.
        body = generate_latest(registry).decode()
        self.assertIn('process_up 0.0', body)
        self.assertNotIn('process_cpu_seconds_total', body)
        self.assertNotIn('process_start_time_seconds', body)
        self.assertNotIn('process_open_fds', body)
        self.assertNotIn('process_max_fds', body)

    def test_pid_reuse_between_scrapes_tracks_new_generation(self):
        write_proc_world(self.proc, 1001, generation=82375,
                         utime=1677, stime=44, fds=5)
        registry = CollectorRegistry()
        self._collector(registry)

        first = snapshot_samples(registry)
        self.assertEqual(1.0, first['process_up'])
        self.assertEqual(17.21, first['process_cpu_seconds_total'])
        self.assertEqual(5.0, first['process_open_fds'])
        self.assertEqual(1418184099.75, first['process_start_time_seconds'])

        # Online shift: the old generation is replaced and the same PID number
        # is reused by a fresh process with a new start marker.
        shutil.rmtree(os.path.join(self.proc, '1001'))
        write_proc_world(self.proc, 1001, generation=500000,
                         utime=20, stime=2, fds=3)

        second = snapshot_samples(registry)
        self.assertEqual(1.0, second['process_up'])
        self.assertEqual(0.22, second['process_cpu_seconds_total'])
        self.assertEqual(3.0, second['process_open_fds'])
        self.assertEqual(1418188276.0, second['process_start_time_seconds'])

    def test_pid_resolver_failure_is_missing_state_without_raising(self):
        registry = CollectorRegistry()

        def broken_pid():
            raise LookupError('system service name cannot be resolved')

        ProcessCollector(proc=self.proc, pid=broken_pid, registry=registry)

        self.assertEqual({'process_up': 0.0}, snapshot_samples(registry))
        body = generate_latest(registry).decode()
        self.assertIn('process_up 0.0', body)

    def test_unknown_pid_emits_missing_state(self):
        registry = CollectorRegistry()
        self._collector(registry, pid=424242)

        self.assertEqual({'process_up': 0.0}, snapshot_samples(registry))

    def test_concurrent_scrapes_on_stable_world_never_mix_or_raise(self):
        write_proc_world(self.proc, 1001, generation=82375,
                         utime=1677, stime=44, fds=5)
        registry = CollectorRegistry()
        self._collector(registry)
        failures = []

        def worker():
            try:
                for _ in range(200):
                    samples = snapshot_samples(registry)
                    if samples.get('process_up') != 1.0 or len(samples) != 7:
                        failures.append(samples)
                        return
                    self.assertAlmostEqual(17.21, samples['process_cpu_seconds_total'], places=6)
                    self.assertEqual(5.0, samples['process_open_fds'])
            except Exception as exc:  # pragma: no cover - reported via failures
                failures.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(16)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        self.assertEqual([], failures)


if __name__ == '__main__':
    unittest.main()
