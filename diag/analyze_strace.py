# Summarize GVL/lock parking per thread from a strace -f -tt -T capture.
import re, sys, collections
path = sys.argv[1]
pending = {}
# long waits per tid, and per (tid, addr)
long_by_tid = collections.Counter()
ms_by_tid = collections.Counter()
gvl_addr_hits = collections.Counter()
with open(path) as f:
    for line in f:
        m = re.match(r'^(\d+)\s+([\d:.]+)\s+(.*)$', line)
        if not m: continue
        tid, ts, rest = m.groups()
        if '<unfinished' in rest and 'FUTEX_WAIT' in rest:
            addr = re.search(r'futex\((0x[0-9a-f]+)', rest).group(1)
            pending[tid] = addr; continue
        m2 = re.match(r'<... futex resumed>.*<([\d.]+)>', rest)
        if m2 and tid in pending:
            addr = pending.pop(tid); dur = float(m2.group(1))
            if dur > 0.05:
                long_by_tid[tid] += 1
                ms_by_tid[tid] += dur * 1000
                if 0.05 < dur < 0.3:  # GC-sized pause window
                    gvl_addr_hits[addr] += 1
print(f'file={path}')
print(' threads with >50ms futex waits:', dict(sorted(long_by_tid.items(), key=lambda x:-x[1])))
print(' total parked ms per such thread:', {k: round(v) for k,v in sorted(ms_by_tid.items(), key=lambda x:-x[1])})
print(' GC-sized(50-300ms) wait addrs (hot = GVL/lock):', dict(gvl_addr_hits.most_common(4)))
