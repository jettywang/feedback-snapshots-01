"""Command line entry point for the T10 delivery-alignment drill.

Examples (inside the Linux lab fixture, worktree mounted at /work):

    python -m cutover_lab.drill --mode aligned --events 500
    python -m cutover_lab.drill --mode legacy  --events 500

From the host, drive the prepared Linux fixture through the lab mailbox:

    python3 .feedback/lab.py --seconds 240 -- \
        python /work/cutover_lab/drill.py --mode aligned --events 500
"""
from __future__ import annotations

import argparse
import sys
import traceback
from pathlib import Path

# Allow ``python /work/cutover_lab/drill.py`` without installing the package.
_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from cutover_lab.config import load_config  # noqa: E402
from cutover_lab.verify import print_summary, write_report  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="T10 broadcast cutover alignment drill")
    parser.add_argument("--mode", choices=["aligned", "legacy"], default="aligned")
    parser.add_argument("--events", type=int, default=500)
    parser.add_argument("--pace-ms", type=float, default=20.0)
    parser.add_argument("--run-id", default=None)
    args = parser.parse_args(argv)

    config = load_config(
        mode=args.mode,
        events=args.events,
        pace_ms=args.pace_ms,
        run_id=args.run_id,
    )
    print(f"[drill] mode={args.mode} run_id={config.run_id} events={config.events}")
    print(f"[drill] old broker={config.old.host}:{config.old.port} "
          f"new broker={config.new.host}:{config.new.port}")
    print(f"[drill] run artifacts: {config.run_dir}")

    try:
        if args.mode == "aligned":
            from cutover_lab.aligned import AlignedDrill

            report = AlignedDrill(config).run()
            print_summary(report)
            report_path = write_report(report, config.run_dir / "report-aligned.json")
            print(f"[drill] report written: {report_path}")
            return 0 if report.get("acceptance_pass") else 1
        else:
            from cutover_lab.legacy import LegacyDrill

            report = LegacyDrill(config).run()
            print(f"[drill] legacy symptoms_reproduced={report.get('symptoms_reproduced')}")
            return 0 if report.get("symptoms_reproduced") else 3
    except Exception as exc:
        print(f"[drill] FATAL: {type(exc).__name__}: {exc}", file=sys.stderr)
        traceback.print_exc()
        error_path = config.run_dir / "drill-error.txt"
        error_path.write_text(traceback.format_exc(), encoding="utf-8")
        print(f"[drill] traceback written: {error_path}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
