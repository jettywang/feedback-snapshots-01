"""Terminal walk-through of the cached-rule / stats-write hazard.

Run with::

    python demo/pricing_read_dependency.py [workdir]

It uses a real ``FileStorage`` and prints, for both supported interleavings
(``crash`` and ``pack``), the begin / read / commit-or-conflict timeline of the
two transactions, the safe control, the independent reopen comparison, and the
throughput ratio.  ``pytest`` does not collect this directory; the executable
checks live in ``src/ZODB/tests/test_read_current_dependency.py``.
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from ZODB.tests import test_read_current_dependency as harness


def _fmt_tid(value):
    return value[:12] if value else '-'


def _print_events(label, result):
    print('  %s' % label)
    for event in result['events']:
        step = event['step']
        if step == 'seed':
            print('    seed        rule=%s tid=%s'
                  % (event['rule'], _fmt_tid(event['tid'])))
        elif step == 'A.begin':
            print('    A.begin     read rule=%s serial=%s snapshot=%s'
                  % (event['rule'], _fmt_tid(event['serial']),
                     _fmt_tid(event['snapshot'])))
        elif step == 'A.compute':
            print('    A.compute   stats.total=%s from rule=%s'
                  % (event['total'], event['basis']))
        elif step == 'A.readCurrent':
            print('    A.readCur   pin dependency at serial=%s'
                  % _fmt_tid(event['serial']))
        elif step == 'B.commit':
            print('    B.commit    rule=%s tid=%s'
                  % (event['rule'], _fmt_tid(event['tid'])))
        elif step == 'pack':
            print('    pack        compaction drops old rule revision')
        elif step == 'A.commit':
            print('    A.commit    stats.total=%s tid=%s'
                  % (event['total'], _fmt_tid(event['tid'])))
        elif step == 'A.conflict':
            serials = ' vs '.join(_fmt_tid(s) for s in event['serials'])
            print('    A.conflict  %s (%s)'
                  % (event['error'], serials))
        elif step == 'crash':
            print('    crash       child exited rc=%s mid commit'
                  % event['returncode'])


def _print_snapshot(result):
    snap = result['snapshot']
    print('    reopen: rule=%s (tid %s)  stats=%s (tid %s)  txns=%s'
          % (snap['rule'], _fmt_tid(snap['rule_tid']),
             snap['stats'], _fmt_tid(snap['stats_tid']),
             snap['n_txns']))
    tail = ', '.join('%s/%s' % (_fmt_tid(r['tid']), r['status'])
                     for r in snap['log_tail'])
    print('    log tail: %s' % tail)
    print('    consistent: %s'
          % ('YES' if result['consistent'] else 'NO (stale derived value)'))


def main(argv):
    workdir = argv[0] if argv else None
    evidence = harness.run_evidence(workdir)
    print('FileStorage workdir: %s' % evidence['directory'])
    print()

    print('=== interleavings (without guard: the hazard) ===')
    for result in evidence['interleavings']:
        if result['guard']:
            continue
        print('[%s]' % result['kind'])
        _print_events('timeline', result)
        _print_snapshot(result)
        print()

    print('=== interleavings (with readCurrent: rejected, no residue) ===')
    for result in evidence['interleavings']:
        if not result['guard']:
            continue
        print('[%s]' % result['kind'])
        _print_events('timeline', result)
        _print_snapshot(result)
        print()

    print('=== safe control (depends only on an unrelated object) ===')
    for result in evidence['control']:
        print('  [%s] committed=%s rule=%s stats=%s'
              % (result['kind'], result['committed'],
                 result['rule'], result['stats']))
    print()

    throughput = evidence['throughput']
    print('=== throughput (same process, normal read-dependency path) ===')
    print('  plain   %.0f commits/s' % throughput['plain'])
    print('  guarded %.0f commits/s' % throughput['guarded'])
    print('  ratio   %.1f%% (floor 85%%)' % (throughput['ratio'] * 100))
    print()
    print('JSON summary:')
    print(json.dumps(evidence, indent=2, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main(sys.argv[1:]))
