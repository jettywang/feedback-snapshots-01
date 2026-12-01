#!/usr/bin/env python
"""Print a traceable field classification for a PDF report.

Usage:
    python examples/classify_report.py path/to/report.pdf [--json]
"""

import argparse
import json
import sys

import pdfplumber
from pdfplumber.classification import classify_pdf


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "infile", nargs="?", default="examples/pdfs/compliance-report-synthetic.pdf"
    )
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    with pdfplumber.open(args.infile) as pdf:
        result = classify_pdf(pdf)

    if args.json:
        print(result.to_json(indent=2))
        return 0

    print("Summary:", json.dumps(result.to_dict()["summary"], ensure_ascii=False))
    for field in result.fields:
        print(
            f"{field.field_id}  p{field.page_number}  {field.tier:<10}  "
            f"{field.field_name:<32}  bbox={field.bbox}"
        )
        for evidence in field.evidence:
            print(f"    - {evidence['source']}: {evidence['summary']}")
    if result.unresolved:
        print("\nPending review:")
        for item in result.unresolved:
            print(
                f"  p{item['page_number']}  {item.get('kind', 'text')}  "
                f"bbox={item['bbox']}  {item['text']!r}  ({item['reason']})"
            )
    return 0


if __name__ == "__main__":
    sys.exit(main())
