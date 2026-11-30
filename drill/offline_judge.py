"""Offline retention judge that never borrows the parser host timezone.

Usage:
    TZ=UTC .venv/bin/python drill/offline_judge.py drill/logs \
        --archive-zone America/New_York --cutoff 2026-11-01T06:00:00Z

Evidence hierarchy used per record:
  1. JSONL record.time.timestamp -> UTC epoch, certain.
  2. Text line carrying an explicit offset -> certain.
  3. Naive text -> re-attach ONLY the zone declared at archive time; the DST
     fallback hour yields two candidate epochs. If the candidates straddle the
     retention cut-off the verdict is UNCERTAIN instead of guessing.
The parser host zone is pinned to UTC on purpose to prove it is never consulted.
"""

import argparse
import json
import sys
from datetime import datetime
from zoneinfo import ZoneInfo

from loguru import logger

AWARE_RE = (
    r"(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3} (?P<off>[+-]\d{2}:\d{2}))"
    r" \| (?P<level>\w+)\s*\| seq=(?P<seq>\d+) mono=(?P<mono>\d+)"
    r"(?: epoch=(?P<epoch>[\d.]+))? \| (?P<msg>.*)"
)
NAIVE_RE = (
    r"(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3})"
    r" \| (?P<level>\w+)\s*\| seq=(?P<seq>\d+) mono=(?P<mono>\d+) \| (?P<msg>.*)"
)


def cutoff_epoch(text):
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    return datetime.fromisoformat(text).timestamp()


def verdict(epochs, cut, source):
    earliest, latest = min(epochs), max(epochs)
    ambiguous = len(epochs) > 1 and earliest != latest
    if ambiguous and earliest < cut <= latest:
        return "UNCERTAIN", "two DST candidates straddle cut-off"
    if latest < cut:
        return "EXPIRED", source
    return "KEEP", source


def judge_jsonl(path, cut):
    rows = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            rec = json.loads(line)["record"]
            ep = rec["time"]["timestamp"]
            v, why = verdict([ep], cut, "json epoch")
            rows.append((rec["extra"].get("seq"), rec["time"]["repr"], [ep], v, why))
    return rows


def judge_text(path, pattern, cast, cut, archive_zone):
    zone = ZoneInfo(archive_zone)
    rows = []
    for parsed in logger.parse(path, pattern, cast=cast):
        seq = parsed["seq"]
        display = parsed["ts"]
        if "off" in parsed and parsed.get("off"):
            dt = datetime.strptime(parsed["ts"], "%Y-%m-%d %H:%M:%S.%f %z")
            epochs = [dt.timestamp()]
            why = "explicit offset in line"
        else:
            naive = datetime.strptime(parsed["ts"], "%Y-%m-%d %H:%M:%S.%f")
            epochs = [
                naive.replace(tzinfo=zone, fold=fold).timestamp() for fold in (0, 1)
            ]
            why = "naive line; zone %s re-attached, fold 0/1" % archive_zone
        v, why = verdict(epochs, cut, why)
        rows.append((seq, display, epochs, v, why))
    return rows


def print_rows(title, rows):
    print(f"\n== {title} ==")
    for seq, display, epochs, v, why in rows:
        ep_text = ", ".join(f"{ep:.0f}" for ep in epochs)
        print(f"seq={seq:<2} display='{display}' epoch=[{ep_text}] -> {v:<9} ({why})")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("logs_dir")
    ap.add_argument("--archive-zone", required=True)
    ap.add_argument("--cutoff", required=True, help="ISO-8601 retention cut-off, e.g. ...Z")
    args = ap.parse_args()

    cut = cutoff_epoch(args.cutoff)
    print(f"parser host tz={__import__('time').tzname}  cut-off epoch={cut:.0f} ({args.cutoff})")

    def safe_cast(groups):
        groups["seq"] = int(groups["seq"])
        groups["mono"] = int(groups["mono"])
        if groups.get("epoch"):
            groups["epoch"] = int(float(groups["epoch"]))

    text_cast = safe_cast
    print_rows(
        "JSONL: epoch embedded, host zone irrelevant",
        judge_jsonl(f"{args.logs_dir}/app.jsonl", cut),
    )
    print_rows(
        "aware text: offset embedded in each line",
        judge_text(f"{args.logs_dir}/app.aware.txt", AWARE_RE, text_cast, cut, args.archive_zone),
    )
    print_rows(
        "legacy naive text: archive zone re-attached, UNCERTAIN allowed",
        judge_text(f"{args.logs_dir}/app.legacy-naive.txt", NAIVE_RE, text_cast, cut, args.archive_zone),
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
