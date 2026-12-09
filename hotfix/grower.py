"""Append deterministic blocks to the exercise file until signalled.

Control files (paths from env):
  LAB_DATA   data file path
  LAB_PAUSE  while this file exists, appends are paused
  LAB_STOP   when this file appears (or SIGTERM/SIGINT), the grower exits
Prints one JSON status line per appended block on stdout.
"""
import json
import os
import signal
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pattern  # noqa: E402

DATA = os.environ.get("LAB_DATA", "/tmp/lab-grow/data.bin")
PAUSE = os.environ.get("LAB_PAUSE", "/tmp/lab-grow/pause")
STOP = os.environ.get("LAB_STOP", "/tmp/lab-grow/stop")
READY = os.environ.get("LAB_READY", "/tmp/lab-grow/ready")
INTERVAL = float(os.environ.get("LAB_GROW_INTERVAL", "0.02"))
BLOCKS = int(os.environ.get("LAB_GROW_BLOCKS", "100000"))
INITIAL = int(os.environ.get("LAB_INITIAL_BLOCKS", "256"))

stop_requested = False


def _signal(signum, frame):
    global stop_requested
    stop_requested = True


def main():
    signal.signal(signal.SIGTERM, _signal)
    signal.signal(signal.SIGINT, _signal)
    os.makedirs(os.path.dirname(DATA), exist_ok=True)
    try:
        os.remove(READY)
    except OSError:
        pass
    if not os.path.exists(DATA) or os.path.getsize(DATA) == 0:
        size = pattern.initial_file(DATA, INITIAL)
        print(json.dumps({"event": "initial", "blocks": INITIAL, "size": size}),
              flush=True)
    with open(READY, "w", encoding="utf-8") as handle:
        handle.write(str(os.path.getsize(DATA)))
    seq = os.path.getsize(DATA) // pattern.BLOCK
    fd = os.open(DATA, os.O_WRONLY | os.O_APPEND)
    try:
        while not stop_requested and not os.path.exists(STOP) and seq < BLOCKS:
            while (os.path.exists(PAUSE) and not stop_requested
                   and not os.path.exists(STOP)):
                time.sleep(0.02)
            if stop_requested or os.path.exists(STOP):
                break
            os.write(fd, pattern.block_bytes(seq))
            seq += 1
            if seq % 16 == 0:
                print(json.dumps({"event": "grow", "seq": seq,
                                  "size": seq * pattern.BLOCK}), flush=True)
            time.sleep(INTERVAL)
    finally:
        os.close(fd)
        print(json.dumps({"event": "stopped", "blocks": seq,
                          "size": seq * pattern.BLOCK}), flush=True)


if __name__ == "__main__":
    main()
