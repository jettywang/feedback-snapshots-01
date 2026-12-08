#!/usr/bin/env python3
"""Aggressive baseline probe: many rapid rotations under mixed load.

Purpose: reliably expose the same-thread reopen/emit race (lost access
records + "I/O operation on closed file" logging errors) and any long-lived
stale inode handles. Not the acceptance scenario itself (see scenario.py).
Stdlib only; run inside the Linux lab with PYTHONPATH including this dir
and /work (the script dir is on sys.path automatically).
"""
import argparse, json, os, re, signal, sys, threading, time
from pathlib import Path

import scenario as S


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", default="probe")
    ap.add_argument("--root", default="/tmp/rotprobe")
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--worker-class", default="sync")
    ap.add_argument("--concurrency", type=int, default=48)
    ap.add_argument("--rotations", type=int, default=24)
    ap.add_argument("--interval", type=float, default=0.6)
    ap.add_argument("--duration", type=float, default=22.0)
    ap.add_argument("--streams", type=int, default=6)
    args = ap.parse_args()

    wd = Path(args.root) / ("%s-%d" % (args.tag, int(time.time())))
    wd.mkdir(parents=True, exist_ok=True)
    (wd / "app.py").write_text((Path(__file__).parent / "app.py").read_text())
    port = S.find_free_port()
    ns = argparse.Namespace(workers=args.workers, worker_class=args.worker_class,
                            threads=16)
    print("starting", args.worker_class, args.workers, "workers on", port, flush=True)
    proc, master_pid, _ = S.start_server(wd, port, ns, trace=False)
    print("master", master_pid, flush=True)

    stop = threading.Event()
    traffic = S.Traffic("127.0.0.1", port, args.concurrency, stop)
    t0 = time.monotonic()
    traffic.start_quick()

    stream_threads = []
    stream_stop = threading.Event()
    def stream_keeper():
        while not stream_stop.is_set():
            sid, th = traffic.start_stream(chunks=24, delay=0.12, label="probe")
            stream_threads.append((sid, th))
            time.sleep(1.0)
    sk = threading.Thread(target=stream_keeper, daemon=True)
    sk.start()

    rot_events = []
    def rotator():
        for i in range(args.rotations):
            # pace rotations across the duration
            target = t0 + 1.5 + i * args.interval
            while time.monotonic() < target:
                time.sleep(0.01)
            src = wd / "access.log"
            arch = wd / ("rot-%03d.log" % i)
            try:
                if src.exists():
                    os.rename(str(src), str(arch))
                    os.kill(master_pid, signal.SIGUSR1)
                    rot_events.append((i, time.time()))
            except FileNotFoundError:
                pass
    rt = threading.Thread(target=rotator, daemon=True)
    rt.start()

    while time.monotonic() - t0 < args.duration:
        time.sleep(0.2)
    stop.set()
    stream_stop.set()
    traffic.stop_and_join(join_timeout=60)
    rt.join(timeout=5)
    time.sleep(1.5)

    # fd audit while server still alive: any gunicorn pid holding rot-* inodes?
    rot_inodes = {}
    for arch in sorted(wd.glob("rot-*.log")):
        st = os.stat(arch)
        rot_inodes[st.st_ino] = arch.name
    pids = S.gunicorn_pids(master_pid)
    stale = []
    for pid in pids:
        for fd_path in Path(f"/proc/{pid}/fd").iterdir():
            try:
                link = os.readlink(fd_path)
                st = os.stat(fd_path)
            except OSError:
                continue
            if st.st_ino in rot_inodes or "rot-" in link:
                stale.append(dict(pid=pid, fd=fd_path.name, link=link,
                                  ino=st.st_ino, arch=rot_inodes.get(st.st_ino)))
    # poll a few seconds for release
    for _ in range(10):
        if not stale:
            break
        time.sleep(0.5)
        stale = []
        for pid in pids:
            for fd_path in Path(f"/proc/{pid}/fd").iterdir():
                try:
                    link = os.readlink(fd_path)
                    st = os.stat(fd_path)
                except OSError:
                    continue
                if st.st_ino in rot_inodes or "rot-" in link:
                    stale.append(dict(pid=pid, fd=fd_path.name, link=link,
                                      ino=st.st_ino, arch=rot_inodes.get(st.st_ino)))

    q, s = traffic.counts()
    expected = {r["id"] for r in q if r["status"] == 200}
    expected |= {r["id"] for r in s if r["status"] == 200}

    # parse every log file in wd
    found = {}
    per_file = {}
    for path in sorted(wd.glob("*.log")):
        if path.name == "error.log" or path.name == "gunicorn.out":
            continue
        ids = []
        with open(path, "rb") as fh:
            for line in fh:
                for m in S.ID_RE.finditer(line):
                    rid = int(m.group(1))
                    ids.append(rid)
                    found.setdefault(rid, []).append(path.name)
        per_file[path.name] = len(ids)

    missing = sorted(expected - set(found))
    dups = {rid: files for rid, files in found.items() if len(files) != 1}
    out_text = (wd / "gunicorn.out").read_text(errors="replace") if (wd / "gunicorn.out").exists() else ""
    log_errors = [ln for ln in out_text.splitlines()
                  if "Logging error" in ln or "closed file" in ln or "I/O operation" in ln
                  or "Traceback" in ln or "File \"" in ln or "Error" in ln]
    # Extract the full "--- Logging error ---" blocks for diagnosis.
    blocks = []
    lines = out_text.splitlines()
    for idx, ln in enumerate(lines):
        if "--- Logging error ---" in ln:
            blocks.append("\n".join(lines[idx:idx + 25]))
    err_text = (wd / "error.log").read_text(errors="replace") if (wd / "error.log").exists() else ""

    result = dict(tag=args.tag, wd=str(wd), master=master_pid, pids=pids,
                  quick=len(q), quick_ok=sum(1 for r in q if r["ok"]),
                  streams=len(s), streams_ok=sum(1 for r in s if r["ok"]),
                  rotations_done=len(rot_events),
                  expected=len(expected), found_unique=len(found),
                  missing=missing[:50], missing_count=len(missing),
                  duplicates=dict(list(dups.items())[:50]), duplicate_count=len(dups),
                  per_file=per_file,
                  stale_fds=stale[:50], stale_count=len(stale),
                  logging_error_lines=log_errors[:60], logging_error_count=len(log_errors),
                  logging_error_blocks=blocks[:5],
                  gunicorn_out_size=len(out_text),
                  gunicorn_out_full=out_text[-8000:],
                  error_log_tail=err_text[-1500:])
    print("=== PROBE_RESULT ===")
    print(json.dumps(result, indent=2, ensure_ascii=False))
    print("=== END PROBE ===")
    # share artifacts
    share = Path("/work/.lab/rotation-artifacts") / ("probe-" + args.tag + "-" + str(int(time.time())))
    try:
        share.mkdir(parents=True, exist_ok=True)
        for f in wd.glob("*.log"):
            if f.stat().st_size < 200 * 1024 * 1024:
                import shutil
                shutil.copyfile(f, share / f.name)
        out_f = wd / "gunicorn.out"
        if out_f.exists():
            import shutil
            shutil.copyfile(out_f, share / "gunicorn.out")
        (share / "probe.json").write_text(json.dumps(result, indent=2))
    except OSError as e:
        print("share failed", e)
    S.stop_server(proc)
    bad = bool(missing or dups or stale or log_errors)
    print("PROBE_BASELINE_BUG_PRESENT=%s" % bad)
    sys.exit(0)


if __name__ == "__main__":
    main()
