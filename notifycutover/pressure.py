"""Independent pressure vessel role for a second lab peer (``LAB_PEER=1``).

It continuously accepts short-delay notifications and publishes them with
publisher confirms to whichever broker side the service currently treats as
authority (control/authority.json). Every acceptance is appended to the shared
send log so the service peer can reconcile this independent stream.
"""
from __future__ import annotations

import json
import os
import socket
from typing import Any, Optional

from .clock import SystemClock
from .model import Notification
from .paths import JsonlRecorder, RunPaths, read_json, wait_for_json, write_json_atomic
from .pika_broker import _SidePublisher, endpoints_from_env


def run_pressure(paths: RunPaths, *, rate: float = 15.0,
                 duration: float = 24.0) -> int:
    endpoints = endpoints_from_env()
    publisher = _SidePublisher(endpoints, 'pressure')
    clock = SystemClock()
    recorder = JsonlRecorder(paths.pressure_send_log)
    run_tag = paths.run_id[-12:]

    topology = wait_for_json(paths.topology_ready, timeout=60, poll=0.5)
    if topology is None:
        print('[pressure] topology-ready not observed; proceeding anyway', flush=True)
    write_json_atomic(paths.pressure_ready, {
        'hostname': socket.gethostname(), 'pid': os.getpid(),
        'rate': rate, 'duration_s': duration,
        'started_wall_ms': int(clock.wall() * 1000)})
    print(f'[pressure] role=pressure run_id={paths.run_id} rate={rate} '
          f'duration={duration} host={socket.gethostname()}', flush=True)

    sent = 0
    confirm_failures = 0
    switches = 0
    last_authority: Optional[str] = None
    max_gap_ms = 0.0
    previous_accept_mono: Optional[float] = None
    start = clock.monotonic()
    deadline = start + duration
    next_tick = start
    period = 1.0 / max(0.1, rate)
    seq = 0

    while clock.monotonic() < deadline:
        now = clock.monotonic()
        if now < next_tick:
            clock.sleep(min(0.02, next_tick - now))
            continue
        next_tick += period
        authority_doc = read_json(paths.authority, retries=1) or {}
        authority = authority_doc.get('authority', 'old')
        epoch = int(authority_doc.get('epoch', 0))
        if authority != last_authority:
            if last_authority is not None:
                switches += 1
            last_authority = authority
        seq += 1
        nid = f'{run_tag}-pressure-{seq:05d}'
        note = Notification.accept(
            nid, cohort='steady-pressure', origin=authority, delay_ms=800,
            clock=clock, epoch=epoch, payload={'path_hint': authority})
        if previous_accept_mono is not None:
            max_gap_ms = max(max_gap_ms, (clock.monotonic() - previous_accept_mono) * 1000)
        previous_accept_mono = clock.monotonic()
        ok = False
        error = None
        try:
            publisher.publish_delay(authority, note, note.delay_ms,
                                   headers={'nid': nid, 'cohort': 'steady-pressure',
                                            'origin': authority, 'pressure': '1'})
            ok = True
            sent += 1
        except Exception as exc:  # noqa: BLE001 - pressure must record every failure
            confirm_failures += 1
            error = f'{type(exc).__name__}: {exc}'[:200]
            with _suppress_reconnect(publisher):
                publisher.close()
            publisher = _SidePublisher(endpoints, f'pressure-retry-{seq}')
        recorder.write('accept', note=note.to_dict(), side=authority, confirm=ok,
                       error=error, rate_hint=rate)

    recorder.flush()
    recorder.close()
    elapsed = clock.monotonic() - start
    summary = {
        'hostname': socket.gethostname(), 'pid': os.getpid(),
        'sent': sent, 'confirm_failures': confirm_failures,
        'switches': switches, 'max_gap_ms': round(max_gap_ms, 2),
        'actual_rate_per_s': round(sent / max(elapsed, 1e-6), 2),
        'duration_s': round(elapsed, 2),
    }
    write_json_atomic(paths.pressure_summary, summary)
    publisher.close()
    print('PRESSURE_DONE ' + json.dumps(summary, ensure_ascii=False), flush=True)
    return 0 if confirm_failures == 0 else 1


class _suppress_reconnect:
    def __init__(self, publisher: _SidePublisher):
        self.publisher = publisher

    def __enter__(self) -> None:
        return None

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        return True
