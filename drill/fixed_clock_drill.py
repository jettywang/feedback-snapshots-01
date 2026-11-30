"""Fixed-clock drill: DST fallback hour, manual rollback, ordinary points.

    TZ=America/New_York .venv/bin/python drill/fixed_clock_drill.py

The producer pins its display zone via TZ. The same wall text "01:30:00" is
emitted twice across the 2026 New York fallback, once in EDT and once in EST,
so the evidence each sink preserves can be compared directly.
"""

import os
import sys
import time
import json
import shutil
from datetime import datetime
from pathlib import Path

os.environ["TZ"] = "America/New_York"
time.tzset()
sys.path.insert(0, str(Path(__file__).resolve().parent))

from loguru import logger
from clock_ctl import FixedClock

HERE = Path(__file__).resolve().parent
OUT = HERE / "logs"
DISPLAY_ZONE = "America/New_York"
EDT, EST = -14400, -18000

SEQ = 0
T0_MONO = time.monotonic_ns()


def next_seq():
    global SEQ
    SEQ += 1
    return SEQ


def patch_record(record):
    seq = next_seq()
    record["extra"]["seq"] = seq
    record["extra"]["mono_ns"] = T0_MONO + seq * 1000
    record["extra"]["epoch"] = record["time"].timestamp()


def main():
    if OUT.exists():
        shutil.rmtree(OUT)
    OUT.mkdir(parents=True)

    logger.remove()
    logger.configure(patcher=patch_record)

    text_aware = OUT / "app.aware.txt"
    text_naive = OUT / "app.legacy-naive.txt"
    jsonl = OUT / "app.jsonl"

    logger.add(
        text_aware,
        format="{time:YYYY-MM-DD HH:mm:ss.SSS Z} | {level:<7} | seq={extra[seq]} "
        "mono={extra[mono_ns]} epoch={extra[epoch]} | {message}",
    )
    logger.add(
        text_naive,
        format="{time:YYYY-MM-DD HH:mm:ss.SSS} | {level:<7} | seq={extra[seq]} "
        "mono={extra[mono_ns]} | {message}",
    )
    logger.add(jsonl, serialize=True)

    # (naive local wall, UTC offset seconds, abbreviation, isdst, note)
    events = [
        (datetime(2026, 10, 31, 20, 30), EDT, "EDT", 1,
         "ordinary point before fallback (-04:00)"),
        (datetime(2026, 11, 1, 1, 30), EDT, "EDT", 1,
         "FIRST 01:30, still EDT -> UTC 05:30"),
        (datetime(2026, 11, 1, 1, 30), EST, "EST", 0,
         "SECOND 01:30 after fallback, EST -> UTC 06:30"),
        (datetime(2026, 11, 1, 3, 30), EST, "EST", 0,
         "ordinary point after fallback (-05:00)"),
    ]

    clock = FixedClock()
    print("== fixed-clock emission (producer display zone: %s) ==" % DISPLAY_ZONE)
    for wall, offset, abbrev, isdst, note in events:
        with clock.freeze(wall, offset, abbrev, isdst):
            logger.info(note)
            now = datetime.now()
            print(f"wall={wall:%Y-%m-%d %H:%M:%S} {abbrev}  epoch={now.timestamp():.0f}  # {note}")

    print("\n== manual wall-clock rollback (monotonic seq keeps true order) ==")
    rollback = [
        (datetime(2026, 11, 2, 10, 0), EST, "EST", 0, "before rollback"),
        (datetime(2026, 11, 2, 9, 0), EST, "EST", 0,
         "after rollback, wall text one hour EARLIER"),
    ]
    for wall, offset, abbrev, isdst, note in rollback:
        with clock.freeze(wall, offset, abbrev, isdst):
            logger.warning(note)
            print(f"wall={wall:%Y-%m-%d %H:%M:%S} {abbrev}  epoch={datetime.now().timestamp():.0f}  # {note}")

    logger.remove()

    # Size rotation inside one frozen instant: the rotated filename timestamp is
    # generated from file ctime via naive fromtimestamp() -> local, no zone marker.
    rot = OUT / "rot-demo.txt"
    with clock.freeze(datetime(2026, 11, 1, 1, 30), EST, "EST", 0):
        rid = logger.add(
            rot, format="{time:YYYY-MM-DD HH:mm:ss.SSS Z} | {message}", rotation=0
        )
        logger.info("rotation demo written during EST side of fallback hour")
        logger.remove(rid)

    print("\n== files produced ==")
    for p in sorted(OUT.iterdir()):
        print(f"{p.name}  ({p.stat().st_size} bytes)")

    print("\n== aware text sink: offset disambiguates the repeated hour ==")
    print(text_aware.read_text())
    print("== legacy naive text sink: identical hour text collides ==")
    print(text_naive.read_text())
    print("== jsonl: repr carries offset; timestamp is the UTC epoch ==")
    for line in jsonl.read_text().splitlines():
        obj = json.loads(line)
        t, msg = obj["record"]["time"], obj["record"]["message"]
        print(f"repr={t['repr']:<28} timestamp={t['timestamp']:<12.0f} msg={msg}")
    print("== rotated file names: local naive time, no zone marker ==")
    for p in sorted(OUT.glob("rot-demo*")):
        print(p.name)


if __name__ == "__main__":
    sys.exit(main())
