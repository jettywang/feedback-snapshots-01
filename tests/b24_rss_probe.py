"""Fresh-process RSS probe for the FB-20261209-SS-B24 concurrent scenario.

Usage: python -I b24_rss_probe.py <damaged-archive.7z>

Opens an already-built archive (the generator's payloads are not retained in
this process), runs the two headline consumer routes on one shared
SevenZipFile (the damaged solid middle member and the independent healthy
member), and reports the growth of the process high-water RSS. Prints
``RSS_EXTRA_MIB=<float>`` for the pytest wrapper and exits non-zero if the
16 MiB contract or the route expectations are violated.
"""

from __future__ import annotations

import resource
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import py7zr
from py7zr.io import Py7zIO, WriterFactory

MiB = 1024 * 1024
BETA = "group/beta_corrupt.bin"
STANDALONE = "standalone/healthy.bin"
ROUTES = (BETA, STANDALONE)
RSS_BUDGET = 16 * MiB


class DiscardSink(Py7zIO):
    """Output sink that consumes data without retaining it."""

    def __init__(self, name: str):
        self.name = name
        self.written = 0

    def write(self, data):
        self.written += len(data)
        return len(data)

    def read(self, size=None):
        return b""

    def seek(self, offset, whence=0):
        return 0

    def flush(self):
        return None

    def size(self):
        return self.written


class DiscardFactory(WriterFactory):
    def __init__(self):
        self.sinks: dict[str, DiscardSink] = {}

    def create(self, filename: str) -> Py7zIO:
        sink = DiscardSink(filename)
        self.sinks[filename] = sink
        return sink


def highwater_bytes() -> int:
    value = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return value if sys.platform == "darwin" else value * 1024


def run_route(archive, name, factory, barrier):
    barrier.wait(timeout=30)
    try:
        archive.extract(targets=[name], factory=factory)
        return name, True, None
    except BaseException as exc:  # noqa: BLE001 - reported by the probe
        return name, False, f"{type(exc).__name__}: filename={getattr(exc, 'filename', None)}"


def main() -> int:
    archive_path = Path(sys.argv[1]).resolve()
    factory = DiscardFactory()
    before = highwater_bytes()
    barrier = threading.Barrier(len(ROUTES))
    outcomes = {}
    with py7zr.SevenZipFile(archive_path, "r") as archive:
        with ThreadPoolExecutor(max_workers=len(ROUTES)) as executor:
            futures = [executor.submit(run_route, archive, name, factory, barrier) for name in ROUTES]
            for future in futures:
                name, ok, detail = future.result(timeout=300)
                outcomes[name] = (ok, detail)
    after = highwater_bytes()
    extra = after - before
    print("route outcomes:")
    for name in ROUTES:
        ok, detail = outcomes[name]
        print(f"  {name}: {'OK' if ok else 'FAIL ' + str(detail)}")
    print(f"high-water RSS before={before / MiB:.2f} MiB after={after / MiB:.2f} MiB extra={extra / MiB:.2f} MiB")
    print(f"RSS_EXTRA_MIB={extra / MiB:.3f}")

    expected = {
        BETA: False,
        STANDALONE: True,
    }
    for name, should_succeed in expected.items():
        ok, detail = outcomes[name]
        if ok != should_succeed:
            print(f"ROUTE MISMATCH for {name}: expected success={should_succeed}, got ok={ok} ({detail})")
            return 2
    beta_detail = outcomes[BETA][1] or ""
    if "CrcError" not in beta_detail or "filename=group/beta_corrupt.bin" not in beta_detail:
        print(f"BETA did not fail with a named CrcError: {beta_detail}")
        return 3
    if extra > RSS_BUDGET:
        print(f"RSS BUDGET EXCEEDED: {extra / MiB:.2f} MiB > 16 MiB")
        return 5
    print("RSS probe OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
