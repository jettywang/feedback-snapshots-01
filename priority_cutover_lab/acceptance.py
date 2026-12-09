"""Acceptance entry point for T26.

Modes
-----
``full``   : start two disposable loopback ``redis-server`` processes and run
             the complete drill in-process (used by the desktop reviewer and
             local verification).
``focused``: fast policy + idempotency/terminal state edge checks against two
             disposable Redis servers (no long workload).
``live``   : run the full drill against ``LAB_OLD_*`` / ``LAB_NEW_*`` as
             provisioned by ``.feedback/lab.py`` inside the Linux fixture.

Exit code is 0 only when every acceptance check passes.
"""
from __future__ import annotations

import argparse
import contextlib
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

from redis import Redis
from redis.exceptions import ConnectionError as RedisConnectionError

from .config import Endpoint, LabConfig, load_config, PACKAGE_ROOT
from .metrics import now_ms
from .policy import BandView, FairnessPolicy
from .state import StateStore, WON_NEW, LOST_IN_FLIGHT, LOST_TERMINAL, WON_REACQUIRED


def find_redis_server() -> str:
    for candidate in (os.environ.get('PCL_REDIS_SERVER'),
                     shutil.which('redis-server'),
                     '/opt/homebrew/bin/redis-server',
                     '/usr/local/bin/redis-server',
                     '/usr/bin/redis-server'):
        if candidate and Path(candidate).exists():
            return candidate
    raise SystemExit('redis-server binary not found; set PCL_REDIS_SERVER')


@contextlib.contextmanager
def redis_server(directory: Path, side: str):
    """Start a disposable redis-server on an ephemeral loopback port."""
    directory.mkdir(parents=True, exist_ok=True)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    log = (directory / f'{side}-redis.log').open('w', encoding='utf-8')
    process = subprocess.Popen(
        [find_redis_server(), '--bind', '127.0.0.1', '--port', str(port),
         '--dir', str(directory), '--save', '', '--appendonly', 'no',
         '--daemonize', 'no'],
        stdout=log, stderr=subprocess.STDOUT,
    )
    client = Redis(host='127.0.0.1', port=port, decode_responses=True)
    try:
        deadline = time.monotonic() + 8
        while True:
            try:
                client.ping()
                break
            except RedisConnectionError:
                if process.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError(
                        f'redis {side} failed to start; see {directory / (side + "-redis.log")}')
                time.sleep(0.05)
        version = client.info('server').get('redis_version', '?')
        print(f'{side}: redis {version} on 127.0.0.1:{port}', flush=True)
        yield client, Endpoint(name=side, host='127.0.0.1', port=port)
    finally:
        client.close()
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
        log.close()


def _config_for_servers(run_id: str, old: Endpoint, new: Endpoint,
                        run_dir: Path) -> LabConfig:
    cfg = load_config(run_id=run_id, old=old, new=new, run_dir=run_dir)
    # The checker drives two local servers; never inherit lab peer semantics.
    cfg.peer = 0
    cfg.peers = 1
    return cfg


def run_focused(old_client, new_client, cfg: LabConfig) -> None:
    # --- pure scheduling policy -----------------------------------------
    policy = FairnessPolicy(promote_after_ms=500, fair_slice_streak=2)
    bands = [
        BandView(0, 0, 'q', 10, oldest_age_ms=20),    # low, fresh
        BandView(1, 3, 'q3', 0),
        BandView(2, 6, 'q6', 1, oldest_age_ms=10),
        BandView(3, 9, 'q9', 3, oldest_age_ms=5),     # urgent
    ]
    decision = policy.decide(bands, high_streak=0)
    assert decision.chosen == 3, decision
    assert decision.order[0] == 3 and decision.reason == 'urgent-first'
    print('focused policy: healthy traffic chooses urgent band first')

    aged = [
        BandView(0, 0, 'q', 5, oldest_age_ms=900),    # starved low
        BandView(3, 9, 'q9', 3, oldest_age_ms=5),
    ]
    decision = policy.decide(aged, high_streak=0)
    assert decision.chosen == 0 and decision.reason == 'aging-promotion', decision
    print('focused policy: aged low band promoted ahead of urgent')

    slice_bands = [
        BandView(0, 0, 'q', 5, oldest_age_ms=10),
        BandView(3, 9, 'q9', 3, oldest_age_ms=5),
    ]
    decision = policy.decide(slice_bands, high_streak=2)
    assert decision.chosen == 0 and decision.reason == 'fair-slice', decision
    print('focused policy: fair slice serves a lower band after high streak')

    # --- idempotency / terminal state against real Redis -----------------
    store = StateStore(authority=new_client, prefix=cfg.prefix, mirror=old_client)
    store.purge()
    biz = f'{cfg.run_id}-focused-biz'
    first = store.claim(biz, 'consumer-A', 'new')
    assert first.won and first.kind == WON_NEW and first.attempts == 1
    mirror_dup = store.claim(biz, 'consumer-B', 'old')
    assert not mirror_dup.won and mirror_dup.kind == LOST_IN_FLIGHT
    print('focused state: concurrent dual-write mirror loses claim')

    effect1, created1 = store.complete_succeeded(
        biz, owner='consumer-A', side='new', attempts=1, wait_ms=12.5)
    assert created1 and effect1['seq'] == 1
    again = store.claim(biz, 'consumer-B', 'old')
    assert again.terminal and again.kind == LOST_TERMINAL
    effect2, created2 = store.complete_succeeded(
        biz, owner='consumer-B', side='old', attempts=1)
    assert not created2 and effect2['seq'] == effect1['seq']
    term = store.get_terminal(biz)
    assert term['state'] == 'succeeded' and term['effect_seq'] == 1
    assert old_client.hget(store.k_terminal, biz) is not None
    print('focused state: business number effects once; terminal mirrored')

    # Redelivery reacquires and eventually dead-letters.
    poison = f'{cfg.run_id}-focused-poison'
    claim1 = store.claim(poison, 'c', 'new')
    assert claim1.won
    store.record_retry(poison, owner='c', side='new', attempts=1, reason='boom')
    claim2 = store.claim(poison, 'c', 'new', redelivered=True)
    assert claim2.won and claim2.kind == WON_REACQUIRED and claim2.attempts == 2
    store.mark_terminal(poison, 'dead', owner='c', side='new', attempts=2,
                        reason='exhausted')
    assert poison in store.dead_biz()
    assert store.get_terminal(poison)['state'] == 'dead'
    assert old_client.sismember(store.k_dead, poison)
    print('focused state: redelivery reacquires; poison reaches queryable dead')

    # Start records on both lists.
    store.record_start({'biz': biz, 'role': 'focused'}, side_client=old_client,
                        side='old')
    assert len(store.start_records()) == 1
    assert len(store.side_start_records('old', old_client)) == 1
    print('FOCUSED PASS')


def run_full_mode() -> int:
    run_id = f'acceptance-{int(now_ms())}'
    base_dir = PACKAGE_ROOT / 'local-results' / 'full'
    with contextlib.ExitStack() as stack:
        old_client, old_ep = stack.enter_context(redis_server(base_dir / 'old', 'old'))
        new_client, new_ep = stack.enter_context(redis_server(base_dir / 'new', 'new'))
        cfg = _config_for_servers(run_id, old_ep, new_ep, base_dir)
        from .drill import run_full
        report = run_full(cfg)
    report_path = Path(report.get('run_dir', base_dir)) / 'report.json'
    if not report['acceptance_pass']:
        print('FULL FAIL: see', report_path, file=sys.stderr)
        return 1
    print('CHECKER FULL PASS:', report_path)
    return 0


def run_focused_mode() -> int:
    run_id = f'focused-{int(now_ms())}'
    base_dir = PACKAGE_ROOT / 'local-results' / 'focused'
    with contextlib.ExitStack() as stack:
        old_client, old_ep = stack.enter_context(redis_server(base_dir / 'old', 'old'))
        new_client, new_ep = stack.enter_context(redis_server(base_dir / 'new', 'new'))
        cfg = _config_for_servers(run_id, old_ep, new_ep, base_dir)
        run_focused(old_client, new_client, cfg)
    return 0


def run_live_mode() -> int:
    from .drill import run_full
    cfg = load_config()
    print(f"live run {cfg.run_id} old={cfg.old.host}:{cfg.old.port} "
          f"new={cfg.new.host}:{cfg.new.port} dir={cfg.run_dir}", flush=True)
    report = run_full(cfg)
    return 0 if report['acceptance_pass'] else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='T26 cutover acceptance')
    parser.add_argument('mode', choices=['full', 'focused', 'live'])
    args = parser.parse_args(argv)
    if args.mode == 'full':
        return run_full_mode()
    if args.mode == 'focused':
        return run_focused_mode()
    return run_live_mode()


if __name__ == '__main__':
    raise SystemExit(main())
