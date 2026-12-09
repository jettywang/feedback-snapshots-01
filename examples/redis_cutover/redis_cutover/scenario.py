"""Shared helpers for the cutover drill."""

import json
import time


def _write(path, payload):
    tmp = path.with_suffix(path.suffix + '.tmp')
    tmp.write_text(json.dumps(payload, ensure_ascii=False))
    tmp.replace(path)


def _read(path):
    return json.loads(path.read_text())


def make_huey(name, storage):
    """Bind an existing SplitStorage instance to a Huey, bypassing __init__."""
    from huey.api import Huey

    class _Bound(Huey):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)

        def create_storage(self):
            return storage

    huey = _Bound(name=name, utc=False, results=True, storage_class=None)
    return huey


def producer_loop(huey, stop_path, stats_path, report):
    """Continuously submit healthy report tasks until the stop file appears."""
    latencies = []
    attempts = failed = 0
    while not stop_path.exists():
        started = time.perf_counter()
        try:
            report('healthy')
            attempts += 1
        except Exception:  # noqa: BLE001
            failed += 1
        latencies.append(time.perf_counter() - started)
        time.sleep(0.002)
    _write(stats_path, {'attempts': attempts, 'failed': failed,
                        'latencies': latencies})


def percentile(values, p):
    if not values:
        return None
    ordered = sorted(values)
    index = min(len(ordered) - 1,
                max(0, int(round(p / 100.0 * len(ordered))) - 1))
    return ordered[index]
