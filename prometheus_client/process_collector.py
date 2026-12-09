import os
from typing import Callable, Iterable, List, Optional, Union

from .metrics_core import CounterMetricFamily, GaugeMetricFamily, Metric
from .registry import Collector, CollectorRegistry, REGISTRY

try:
    import resource

    _PAGESIZE = resource.getpagesize()
except ImportError:
    # Not Unix
    _PAGESIZE = 4096


_UP_DOCUMENTATION = (
    'Whether the process metrics of this scrape belong to one verified process '
    'generation. Value 1 means the start marker of /proc/<pid>/stat matched '
    'across all proc reads of the scrape. Value 0 is an explicit missing state '
    'for a scrape whose target is absent or whose identity drifted while the '
    'files were read (service cutover with a still-running old process or PID '
    'reuse); in that case the other process metrics are omitted instead of '
    'mixing readings from different process generations.'
)


class ProcessCollector(Collector):
    """Collector for Standard Exports such as cpu and memory."""

    def __init__(self,
                 namespace: str = '',
                 pid: Callable[[], Union[int, str]] = lambda: 'self',
                 proc: str = '/proc',
                 registry: Optional[CollectorRegistry] = REGISTRY):
        self._namespace = namespace
        self._pid = pid
        self._proc = proc
        if namespace:
            self._prefix = namespace + '_process_'
        else:
            self._prefix = 'process_'
        self._up_name = self._prefix + 'up'
        self._ticks = 100.0
        try:
            self._ticks = os.sysconf('SC_CLK_TCK')
        except (ValueError, TypeError, AttributeError, OSError):
            pass

        self._pagesize = _PAGESIZE

        # This is used to test if we can access /proc.
        self._btime = 0
        try:
            self._btime = self._boot_time()
        except OSError:
            pass
        if registry:
            registry.register(self)

    def _boot_time(self):
        with open(os.path.join(self._proc, 'stat'), 'rb') as stat:
            for line in stat:
                if line.startswith(b'btime '):
                    return float(line.split()[1])

    @staticmethod
    def _parse_stat(stat_bytes: bytes) -> dict:
        # The comm field is enclosed in parentheses and may itself contain
        # parentheses and spaces, so the fields following it are taken after
        # the final closing parenthesis. The returned indices are relative to
        # the first field after ')' (the state field), i.e. parts[i] is the
        # (i + 3)-th field of the full stat line.
        parts = stat_bytes.split(b')')[-1].split()
        return {
            # Field 22, starttime in clock ticks since boot: the process
            # generation marker that distinguishes PID incarnations.
            'generation': int(parts[19]),
            # Field 14 utime and field 15 stime, in clock ticks.
            'utime': float(parts[11]),
            'stime': float(parts[12]),
            # Field 23 vsize in bytes and field 24 rss in pages.
            'virtual_memory': float(parts[20]),
            'resident_memory': float(parts[21]),
        }

    def _read_stat(self, pid_path: str) -> dict:
        with open(os.path.join(pid_path, 'stat'), 'rb') as stat:
            return self._parse_stat(stat.read())

    def _missing_state(self) -> GaugeMetricFamily:
        return GaugeMetricFamily(self._up_name, _UP_DOCUMENTATION, value=0.0)

    def collect(self) -> Iterable[Metric]:
        if not self._btime:
            return []

        # Attribution failures must never break a scrape or a health request:
        # an uncertain ownership is exported as the explicit missing state
        # (the <prefix>up gauge at 0) rather than raised.
        try:
            return self._collect_verified()
        except Exception:
            return [self._missing_state()]

    def _read_max_fds(self, pid_path: str) -> Optional[float]:
        try:
            with open(os.path.join(pid_path, 'limits'), 'rb') as limits:
                for line in limits:
                    if line.startswith(b'Max open file'):
                        return float(line.split()[3])
        except OSError:
            pass
        return None

    def _read_open_fds(self, pid_path: str) -> Optional[int]:
        try:
            return len(os.listdir(os.path.join(pid_path, 'fd')))
        except OSError:
            return None

    def _collect_aux_only(self, pid_path: str) -> List[Metric]:
        # Fallback for proc views that expose limits/fd but no parseable
        # stat (for example minimal test fixtures): keep the historical
        # independent collection of the auxiliary families. The generation
        # cannot be verified here, so the attribution state stays missing.
        result: List[Metric] = []
        max_fds_value = self._read_max_fds(pid_path)
        open_fds_value = self._read_open_fds(pid_path)
        if open_fds_value is not None:
            open_fds = GaugeMetricFamily(self._prefix + 'open_fds',
                                         'Number of open file descriptors.',
                                         value=float(open_fds_value))
            result.append(open_fds)
        if max_fds_value is not None:
            max_fds = GaugeMetricFamily(self._prefix + 'max_fds',
                                        'Maximum number of open file descriptors.',
                                        value=max_fds_value)
            result.append(max_fds)
        result.append(self._missing_state())
        return result

    def _collect_verified(self) -> List[Metric]:
        try:
            pid_value = self._pid()
        except Exception:
            # The service-name/PID resolution itself failed; the target
            # ownership cannot be established.
            return [self._missing_state()]

        pid_path = os.path.join(self._proc, str(pid_value).strip())

        try:
            anchor = self._read_stat(pid_path)
        except (OSError, ValueError, IndexError):
            # No usable generation marker: fall back to the auxiliary-only
            # view instead of failing the scrape.
            return self._collect_aux_only(pid_path)

        generation = anchor['generation']

        max_fds = self._read_max_fds(pid_path)
        open_fds = self._read_open_fds(pid_path)

        # Cross-check the start marker with a second stat reading taken after
        # the independent limits/fd reads. If the marker changed, the PID number
        # now names a different process generation (process exit plus PID reuse
        # or a service cutover that moved the name resolution mid-scrape); the
        # anchor CPU/start-time and the fd reading would then describe two
        # different actual processes, so the scrape must be reported as
        # missing instead of emitting a mixed view.
        try:
            current = self._read_stat(pid_path)
        except OSError:
            return [self._missing_state()]
        if current['generation'] != generation:
            return [self._missing_state()]

        start_time_secs = generation / self._ticks
        vmem = GaugeMetricFamily(self._prefix + 'virtual_memory_bytes',
                                 'Virtual memory size in bytes.',
                                 value=anchor['virtual_memory'])
        rss = GaugeMetricFamily(self._prefix + 'resident_memory_bytes',
                                'Resident memory size in bytes.',
                                value=anchor['resident_memory'] * self._pagesize)
        start_time = GaugeMetricFamily(self._prefix + 'start_time_seconds',
                                       'Start time of the process since unix epoch in seconds.',
                                       value=start_time_secs + self._btime)
        cpu = CounterMetricFamily(self._prefix + 'cpu_seconds_total',
                                  'Total user and system CPU time spent in seconds.',
                                  value=(anchor['utime'] + anchor['stime']) / self._ticks)
        result: List[Metric] = [vmem, rss, start_time, cpu]
        if open_fds is not None:
            open_fds_metric = GaugeMetricFamily(self._prefix + 'open_fds',
                                                'Number of open file descriptors.',
                                                value=float(open_fds))
            result.append(open_fds_metric)
        if max_fds is not None:
            max_fds_metric = GaugeMetricFamily(self._prefix + 'max_fds',
                                               'Maximum number of open file descriptors.',
                                               value=max_fds)
            result.append(max_fds_metric)
        result.append(GaugeMetricFamily(self._up_name, _UP_DOCUMENTATION, value=1.0))
        return result


PROCESS_COLLECTOR = ProcessCollector()
"""Default ProcessCollector in default Registry REGISTRY."""
