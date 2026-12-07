#!/usr/bin/env python
"""Produce and verify a shareable excerpt of a legacy .xls ledger.

Run from the repository root:

    .venv/bin/python scripts/share_ledger_excerpt.py \
        local_archive/ledger_old.xls local_archive/out

The script writes three files into the output directory:

* ``shared_excerpt.csv``  - externally shareable values and neutral types;
* ``internal_audit.json`` - finance-only origin audit (never shared);
* ``verification.json``   - proof that the shared file holds approved data.

Pass ``--diagnostics`` to tag each audit finding with the xlrd read path that
established it. Diagnostics never appear in the shared excerpt.
"""

from __future__ import print_function

import argparse
import json
import os
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_ROOT)

from xlrd import ledger_sharing as sharing  # noqa: E402

# Neutral external column names keyed by zero-based internal column index.
COLUMN_MAP = {
    0: "account",
    1: "account_name",
    2: "entered_amount",
    3: "saved_amount",
    4: "entered_note",
    5: "saved_note",
    6: "entered_flag",
    7: "saved_flag",
}

# Terms that must never appear in an externally shared file.
FORBIDDEN_TERMS = [
    "_internal",
    "FORMULA",
    "formula",
    "diagnostic",
    "read_path",
    "source_record",
    "proven_origin",
]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source_xls")
    parser.add_argument("output_dir")
    parser.add_argument(
        "--diagnostics",
        action="store_true",
        help="tag audit findings with the xlrd read path used",
    )
    args = parser.parse_args(argv)

    os.makedirs(args.output_dir, exist_ok=True)

    excerpt = sharing.build_shareable_excerpt(
        args.source_xls, column_map=COLUMN_MAP
    )
    shared_csv = os.path.join(args.output_dir, "shared_excerpt.csv")
    sharing.write_shareable_csv(excerpt, shared_csv)

    audit = sharing.build_origin_audit(
        args.source_xls, enable_diagnostics=args.diagnostics
    )
    audit_path = os.path.join(args.output_dir, "internal_audit.json")
    with open(audit_path, "w", encoding="utf-8") as handle:
        json.dump(audit, handle, ensure_ascii=False, indent=2, sort_keys=True)

    cross_check = sharing.cross_check_saved_values(
        args.source_xls, text_cell=(1, 5), number_cell=(1, 3)
    )
    verification = sharing.verify_shared_file_contains_only_approved_data(
        shared_csv, FORBIDDEN_TERMS
    )
    verification["saved_value_cross_check"] = cross_check
    verification["diagnostics_enabled_in_excerpt"] = False
    verification_path = os.path.join(args.output_dir, "verification.json")
    with open(verification_path, "w", encoding="utf-8") as handle:
        json.dump(verification, handle, ensure_ascii=False, indent=2, sort_keys=True)

    print("shared excerpt :", shared_csv)
    print("internal audit :", audit_path, "(finance only)")
    print("verification   :", verification_path)
    print("approved data only:", verification["approved_only"])
    if not verification["approved_only"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
