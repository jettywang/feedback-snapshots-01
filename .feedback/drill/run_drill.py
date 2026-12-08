'''End-to-end cutover drill orchestration.

Runs inside one Linux lab container. One publisher process per sender runs in
parallel, attached to the old and the new broker respectively, while one
idempotent ingestor per broker drains staging into takeover. Phases:

1. Baseline throughput before any broker switch.
2. Scenario A: the old-side sender loses its TCP connection before confirms
   arrive, then replays the inflight requests.
3. Scenario B: a small unroutable class is returned while the rest of the
   batch is confirmed; the binding is then added and the returns are replayed.
4. Cutover consolidation of both brokers into the new takeover queue.
5. Cross-checks of the outbox ledger against both brokers.
'''
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PYTHON = sys.executable
SENDERS = (('senderA', 'old'), ('senderB', 'new'))


def run(cmd: list[str]) -> dict:
    started = time.monotonic()
    proc = subprocess.run(cmd, cwd=HERE, capture_output=True, text=True)
    return {
        'cmd': ' '.join(os.path.basename(part) for part in cmd),
        'code': proc.returncode,
        'elapsed_s': round(time.monotonic() - started, 3),
        'stdout': proc.stdout,
        'stderr': proc.stderr,
    }


def _outbox(workdir: str, phase: str, sender: str) -> str:
    return os.path.join(workdir, f'outbox-{phase}-{sender}.db')


def prepare_requests(workdir: str, phase: str, count: int,
                     unroutable_every: int) -> list[str]:
    paths = []
    for sender, _role in SENDERS:
        workload = run([
            PYTHON, 'workload.py', '--workdir', workdir, '--phase', phase,
            '--sender', sender, '--count', str(count),
            '--unroutable-every', str(unroutable_every)
        ])
        if workload['code']:
            raise RuntimeError(workload['stderr'])
        paths.append(
            os.path.join(workdir, f'requests-{phase}-{sender}.json'))
    return paths


def launch_publishers(phase: str, workdir: str, experiment: str,
                      request_paths: list[str], drop_after: int,
                      bind_unroutable: bool, replay_returned: bool) -> list[dict]:
    procs = []
    for ((sender, role), request_path) in zip(SENDERS, request_paths):
        cmd = [
            PYTHON, 'publisher.py', '--role', role, '--experiment',
            experiment, '--sender', sender, '--requests', request_path,
            '--outbox', _outbox(workdir, phase, sender), '--drop-after',
            str(drop_after if role == 'old' else 0)
        ]
        if bind_unroutable:
            cmd.append('--bind-unroutable')
        if replay_returned:
            cmd.append('--replay-returned')
        log = open(os.path.join(workdir, f'{phase}-{sender}.log'), 'w',
                   encoding='utf-8')
        procs.append((sender, subprocess.Popen(cmd, cwd=HERE, stdout=log,
                                               stderr=log), log))
    results = []
    for sender, proc, log in procs:
        code = proc.wait()
        log.close()
        output = open(os.path.join(workdir, f'{phase}-{sender}.log'),
                      encoding='utf-8').read()
        result_line = next(
            (line for line in output.splitlines() if line.startswith('RESULT ')),
            None)
        results.append({
            'sender': sender,
            'code': code,
            'result': json.loads(result_line.split(' ', 1)[1])
            if result_line else None,
        })
        if code:
            raise RuntimeError(f'{phase} {sender} failed: {output}')
    return results


def start_ingestors(workdir: str, experiment: str,
                    bind_unroutable: bool) -> list[subprocess.Popen]:
    procs = []
    for role in ('old', 'new'):
        log = open(os.path.join(workdir, f'ingestor-{role}.log'), 'a',
                   encoding='utf-8')
        log.write(f'--- ingestor {role} start bind_unroutable='
                  f'{bind_unroutable} ---\n')
        cmd = [
            PYTHON, 'ingestor.py', '--role', role, '--experiment',
            experiment, '--seen-db',
            os.path.join(workdir, f'seen-{role}.db'),
            '--idle-seconds', '3600'
        ]
        if bind_unroutable:
            cmd.append('--bind-unroutable')
        procs.append(subprocess.Popen(cmd, cwd=HERE, stdout=log, stderr=log))
    return procs


def stop_ingestors(procs: list[subprocess.Popen], workdir: str) -> list[dict]:
    for proc in procs:
        proc.terminate()
    summaries = []
    for proc in procs:
        proc.wait(timeout=60)
    for role in ('old', 'new'):
        output = open(os.path.join(workdir, f'ingestor-{role}.log'),
                      encoding='utf-8').read()
        summaries.append([
            json.loads(line.split(' ', 1)[1])
            for line in output.splitlines()
            if line.startswith('INGESTOR ')
        ])
    return summaries


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('--workdir', required=True)
    parser.add_argument('--experiment', required=True)
    parser.add_argument('--baseline-count', type=int, default=1500)
    parser.add_argument('--scenario-a-count', type=int, default=1500)
    parser.add_argument('--scenario-b-count', type=int, default=900)
    parser.add_argument('--unroutable-every', type=int, default=25)
    parser.add_argument('--drop-after', type=int, default=300)
    args = parser.parse_args()

    args.workdir = os.path.abspath(args.workdir)
    os.makedirs(args.workdir, exist_ok=True)
    report: dict = {'experiment': args.experiment, 'phases': {}}

    ingestors = start_ingestors(args.workdir, args.experiment, False)

    baseline_requests = prepare_requests(args.workdir, 'baseline',
                                         args.baseline_count, 0)
    start = time.monotonic()
    baseline = launch_publishers('baseline', args.workdir, args.experiment,
                                 baseline_requests, 0, False, False)
    _wait_drained(args.experiment, args.baseline_count)
    baseline_window = time.monotonic() - start
    report['phases']['baseline'] = {
        'senders': baseline,
        'throughput': _throughput(baseline, baseline_window),
    }

    scenario_a_requests = prepare_requests(args.workdir, 'scenarioA',
                                           args.scenario_a_count, 0)
    start = time.monotonic()
    scenario_a = launch_publishers('scenarioA', args.workdir, args.experiment,
                                   scenario_a_requests, args.drop_after,
                                   False, False)
    _wait_drained(args.experiment,
                  args.baseline_count + args.scenario_a_count)
    scenario_a_window = time.monotonic() - start
    report['phases']['scenario_a'] = {
        'senders': scenario_a,
        'throughput': _throughput(scenario_a, scenario_a_window),
    }

    scenario_b_routable = (
        args.scenario_b_count
        - args.scenario_b_count // args.unroutable_every)
    scenario_b_requests = prepare_requests(args.workdir, 'scenarioB',
                                           args.scenario_b_count,
                                           args.unroutable_every)
    start = time.monotonic()
    scenario_b = launch_publishers('scenarioB', args.workdir, args.experiment,
                                   scenario_b_requests, 0, False, False)
    _wait_drained(args.experiment,
                  args.baseline_count + args.scenario_a_count
                  + scenario_b_routable)
    report['phases']['scenario_b_first_pass'] = {
        'senders': scenario_b,
        'throughput': _throughput(scenario_b, time.monotonic() - start),
    }

    # Add the missing binding by restarting the ingestors with it bound, then
    # replay the returned requests on the same outboxes.
    stop_ingestors(ingestors, args.workdir)
    ingestors = start_ingestors(args.workdir, args.experiment, True)
    replay = launch_publishers('scenarioB', args.workdir, args.experiment,
                               scenario_b_requests, 0, True, True)
    _wait_drained(
        args.experiment,
        args.baseline_count + args.scenario_a_count
        + args.scenario_b_count)
    report['phases']['scenario_b_replay'] = {
        'senders': replay,
    }

    ingestor_summary = stop_ingestors(ingestors, args.workdir)
    report['phases']['ingestors'] = ingestor_summary

    outboxes = sorted(
        os.path.join(args.workdir, name)
        for name in os.listdir(args.workdir)
        if name.startswith('outbox-') and name.endswith('.db'))
    migration = run([
        PYTHON, 'migrate.py', '--experiment', args.experiment, '--seen-db',
        os.path.join(args.workdir, 'seen-consolidation.db')
    ] + [part for path in outboxes for part in ('--outbox', path)])
    if migration['code']:
        raise RuntimeError(migration['stderr'])
    report['phases']['migration'] = json.loads(
        migration['stdout'].strip().splitlines()[-1].split(' ', 1)[1])

    verify_cmd = [PYTHON, 'verify.py', '--experiment', args.experiment]
    verify_new = run(verify_cmd + ['--role', 'new'] +
                     [part for path in outboxes for part in ('--outbox', path)])
    verify_old = run(verify_cmd + ['--role', 'old'] +
                     [part for path in outboxes for part in ('--outbox', path)])
    for verification in (verify_new, verify_old):
        if 'VERIFY ' not in verification['stdout']:
            raise RuntimeError(
                f"verifier failed: {verification['stderr'] or verification['stdout']}")
    report['phases']['verify_new'] = {
        'code': verify_new['code'],
        'report': json.loads(
            verify_new['stdout'].strip().split(' ', 1)[1]),
    }
    report['phases']['verify_old'] = {
        'code': verify_old['code'],
        'report': json.loads(
            verify_old['stdout'].strip().split(' ', 1)[1]),
    }

    baseline_rate = report['phases']['baseline']['throughput']['msg_per_s']
    cutover_rate = report['phases']['scenario_a']['throughput']['msg_per_s']
    report['throughput_gate'] = {
        'baseline_msg_per_s': baseline_rate,
        'cutover_msg_per_s': cutover_rate,
        'ratio': round(cutover_rate / baseline_rate, 4),
        'minimum_ratio': 0.85,
        'passed': cutover_rate / baseline_rate >= 0.85,
    }
    report['business_failure_gate'] = {
        'nacked': report['phases']['verify_new']['report']['nacked_total'],
        'non_terminal':
            report['phases']['verify_new']['report']['non_terminal_total'],
        'passed': (
            report['phases']['verify_new']['report']['nacked_total'] == 0
            and report['phases']['verify_new']['report']
            ['non_terminal_total'] == 0),
    }
    report['all_passed'] = (
        verify_new['code'] == 0 and verify_old['code'] == 0
        and report['throughput_gate']['passed']
        and report['business_failure_gate']['passed'])

    path = os.path.join(args.workdir, 'drill-report.json')
    with open(path, 'w', encoding='utf-8') as handle:
        json.dump(report, handle, indent=2, sort_keys=True)
    print('REPORT ' + path)
    print(json.dumps(report['throughput_gate'], sort_keys=True))
    print(json.dumps(report['business_failure_gate'], sort_keys=True))
    return 0 if report['all_passed'] else 1


def _throughput(results: list[dict], window_s: float) -> dict:
    messages = sum(item['result']['outbox']['total'] for item in results)
    return {'messages': messages, 'elapsed_s': round(window_s, 4),
            'msg_per_s': round(messages / window_s, 2)}


def _wait_drained(experiment: str, expected_per_broker: int,
                  timeout: float = 120.0) -> None:
    from topology import connect, names, queue_depth
    n = names(experiment)
    connections = {role: connect(role) for role in ('old', 'new')}
    channels = {role: connection.channel()
                for role, connection in connections.items()}
    deadline = time.monotonic() + timeout
    try:
        while time.monotonic() < deadline:
            depths = {}
            for role, connection in connections.items():
                if not connection.is_open:
                    connection = connect(role)
                    connections[role] = connection
                    channels[role] = connection.channel()
                depths[role] = queue_depth(channels[role],
                                           n['takeover_queue'])
            if all(depth >= expected_per_broker for depth in depths.values()):
                return
            time.sleep(0.05)
        raise TimeoutError(
            f'staging not drained; takeover depths={depths}')
    finally:
        for connection in connections.values():
            try:
                connection.close()
            except Exception:
                pass


if __name__ == '__main__':
    raise SystemExit(main())
