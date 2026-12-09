"""RSS sampling and latency percentiles for the acceptance thresholds."""

from __future__ import annotations

import ctypes
import os
import resource
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Sequence


class _ProcTaskInfo(ctypes.Structure):
    _fields_ = [
        ("pti_virtual_size", ctypes.c_uint64),
        ("pti_resident_size", ctypes.c_uint64),
        ("pti_total_user", ctypes.c_uint64),
        ("pti_total_system", ctypes.c_uint64),
        ("pti_threads_user", ctypes.c_uint64),
        ("pti_threads_system", ctypes.c_uint64),
        ("pti_policy", ctypes.c_int32),
        ("pti_faults", ctypes.c_int32),
        ("pti_pageins", ctypes.c_int32),
        ("pti_cow_faults", ctypes.c_int32),
        ("pti_messages_sent", ctypes.c_int32),
        ("pti_messages_received", ctypes.c_int32),
        ("pti_syscalls_mach", ctypes.c_int32),
        ("pti_syscalls_unix", ctypes.c_int32),
        ("pti_csw", ctypes.c_int32),
        ("pti_threadnum", ctypes.c_int16),
        ("pti_numrunning", ctypes.c_int16),
        ("pti_priority", ctypes.c_int32),
    ]


def _darwin_rss_kb() -> int | None:
    """Current resident size in KiB via proc_pidinfo(PROC_PIDTASKINFO)."""
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        info = _ProcTaskInfo()
        size = ctypes.c_size_t(ctypes.sizeof(info))
        # PROC_PIDTASKINFO = 4
        result = libc.proc_pidinfo(os.getpid(), 4, 0, ctypes.byref(info), size)
        if result == ctypes.sizeof(info):
            return int(info.pti_resident_size // 1024)
    except (OSError, AttributeError, ctypes.ArgumentError):
        return None
    return None


def percentile(samples: Sequence[float], pct: float) -> float:
    """Nearest-rank percentile (pct in [0, 100]) over an unsorted sample set."""
    if not samples:
        return 0.0
    ordered = sorted(samples)
    if pct <= 0:
        return ordered[0]
    if pct >= 100:
        return ordered[-1]
    rank = int((pct / 100.0) * len(ordered) + 0.999999)
    rank = max(1, min(len(ordered), rank))
    return ordered[rank - 1]


def current_rss_kb() -> int | None:
    """Current resident set size in KiB, or ``None`` if unavailable."""
    try:
        with open("/proc/self/status", "r", encoding="ascii") as handle:
            for line in handle:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])
    except OSError:
        pass
    if sys.platform == "darwin":
        darwin_rss = _darwin_rss_kb()
        if darwin_rss is not None:
            return darwin_rss
    try:
        out = subprocess.run(
            ["ps", "-o", "rss=", "-p", str(os.getpid())],
            capture_output=True, text=True, timeout=2, check=False,
        )
        if out.returncode == 0 and out.stdout.strip():
            return int(out.stdout.strip())
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    return None


class RssSampler:
    """Sample VmRSS every ``interval`` seconds on a background thread.

    On Linux this reads ``/proc/self/status``; elsewhere it falls back to
    the ``ps`` utility.  The reported extra RSS is the peak sample minus the
    baseline taken before the measured work.
    """

    def __init__(self, interval: float = 0.002):
        self.interval = interval
        self.baseline_kb = current_rss_kb() or 0
        self.peak_kb = self.baseline_kb
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.method = "/proc" if os.path.exists("/proc/self/status") else "ps"

    def start(self) -> "RssSampler":
        if os.path.exists("/proc/self/status"):
            self.method = "proc"
        elif sys.platform == "darwin" and _darwin_rss_kb() is not None:
            self.method = "proc_pidinfo"
        elif current_rss_kb() is not None:
            self.method = "ps"
        else:
            self.method = "rusage"
        self._thread = threading.Thread(target=self._run, name="rss-sampler", daemon=True)
        self._thread.start()
        return self

    def _run(self) -> None:
        while not self._stop.is_set():
            rss = current_rss_kb()
            if rss is not None:
                if rss > self.peak_kb:
                    self.peak_kb = rss
            time.sleep(self.interval)

    def stop(self) -> dict[str, float]:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2)
        if self.method == "rusage":
            # macOS fallback: ru_maxrss is reported in bytes on Darwin.
            max_rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
            self.peak_kb = max(self.peak_kb, max_rss // 1024)
        extra_kib = max(0, self.peak_kb - self.baseline_kb)
        return {
            "baseline_kib": float(self.baseline_kb),
            "peak_kib": float(self.peak_kb),
            "extra_mib": round(extra_kib / 1024.0, 3),
            "method": self.method,
        }


@dataclass
class LatencyStats:
    samples_ms: list[float] = field(default_factory=list)
    failures: int = 0

    def record(self, elapsed_seconds: float, failed: bool = False) -> None:
        if failed:
            self.failures += 1
        else:
            self.samples_ms.append(elapsed_seconds * 1000.0)

    def report(self) -> dict[str, float | int]:
        samples = self.samples_ms
        return {
            "count": len(samples),
            "failures": self.failures,
            "p50_ms": round(percentile(samples, 50), 3),
            "p95_ms": round(percentile(samples, 95), 3),
            "p99_ms": round(percentile(samples, 99), 3),
            "max_ms": round(max(samples), 3) if samples else 0.0,
        }
