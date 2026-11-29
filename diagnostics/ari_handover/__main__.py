"""CLI for the offline ARI handover diagnostic."""
from __future__ import annotations

import argparse
import pathlib

from .report import render_json, render_markdown
from .scenarios import run_scenario

DEFAULT_DIR = pathlib.Path(__file__).resolve().parent
MARKDOWN = DEFAULT_DIR / "report.md"
JSON = DEFAULT_DIR / "report.json"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true",
                        help="write report.md and report.json next to this package")
    parser.add_argument("--check", action="store_true",
                        help="fail if generated output differs from committed artifacts")
    args = parser.parse_args()

    result = run_scenario()
    markdown = render_markdown(result)
    json_text = render_json(result)

    if args.check:
        missing = not MARKDOWN.exists() or not JSON.exists()
        if missing:
            print("missing generated report; run with --write")
            return 1
        if MARKDOWN.read_text() != markdown or JSON.read_text() != json_text:
            print("generated report is out of date; run with --write")
            return 1
        print("ARI handover report is up to date")
        return 0

    if args.write:
        MARKDOWN.write_text(markdown)
        JSON.write_text(json_text)
        print(f"wrote {MARKDOWN.name} and {JSON.name}")
        return 0

    print(markdown)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
