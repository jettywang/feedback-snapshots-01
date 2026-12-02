"""Re-open every installed RECORD with installer's own parser, resolve each row
against its mapping's purelib scheme root, and re-verify hashes on disk.

Also prints the dual-resolution trap: the same relative RECORD row
(``locprobe/__init__.py``) resolves inside BOTH stage and release roots and
both files exist with identical content hash.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import sys
from pathlib import Path

LAB_DIR = Path(__file__).resolve().parent
ROOTS_DIR = LAB_DIR / "roots"
EVIDENCE_DIR = LAB_DIR / "evidence"
LOGS_DIR = LAB_DIR / "logs"

sys.path.insert(0, str(LAB_DIR.parent / "src"))

from installer.records import RecordEntry, parse_record_file  # noqa: E402


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256(path.read_bytes()).digest()
    return "sha256=" + base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def audit_record(record_path: Path, out: list[str], structured: dict) -> None:
    scheme_root = record_path.parent.parent  # <purelib>/<dist-info>/RECORD
    out.append(f"\n### RECORD: {record_path.relative_to(LAB_DIR)}")
    out.append(f"    rows resolve relative to purelib scheme root: {scheme_root}")

    rows = list(parse_record_file(record_path.read_text(encoding="utf-8").splitlines()))
    rec_entries = [RecordEntry.from_elements(*row) for row in rows]
    structured[str(record_path)] = {"scheme_root": str(scheme_root), "rows": []}

    ok = missing = hash_bad = 0
    for entry in rec_entries:
        resolved = os.path.normpath(str(scheme_root / entry.path))
        resolved_path = Path(resolved)
        exists = resolved_path.exists()
        hash_ok = None
        if exists and entry.hash_ is not None:
            with resolved_path.open("rb") as fh:
                hash_ok = entry.validate_stream(fh)
            if hash_ok:
                ok += 1
            else:
                hash_bad += 1
        elif exists:
            ok += 1
        else:
            missing += 1
        status = "OK" if exists and hash_ok is not False else (
            "HASH-MISMATCH" if hash_ok is False else "MISSING")
        out.append(
            f"    [{status:12s}] row={entry.path:55s} -> {resolved}"
            + (f"  hash={entry.hash_}" if entry.hash_ else "  (RECORD self row)")
        )
        structured[str(record_path)]["rows"].append({
            "row": entry.path, "resolved": resolved, "exists": exists,
            "hash_ok": hash_ok,
        })

    out.append(f"    summary: {ok} present/verified, {missing} missing, "
               f"{hash_bad} hash mismatches (of {len(rec_entries)} rows)")


def dual_resolution(out: list[str], structured: dict) -> None:
    out.append("\n" + "=" * 88)
    out.append("DUAL-RESOLUTION CHECK — same RECORD-relative path, two deployment roots")
    out.append("=" * 88)

    targets = [
        ("locprobe", "locprobe/__init__.py"),
        ("locops", "locops/__init__.py"),
    ]
    dual: dict[str, list[dict]] = {}
    for dist, row in targets:
        out.append(f"\nlogical RECORD row {row!r} across roots:")
        dual[row] = []
        for record_path in sorted(ROOTS_DIR.rglob(f"{dist}-1.0.0.dist-info/RECORD")):
            scheme_root = record_path.parent.parent
            resolved = Path(os.path.normpath(str(scheme_root / row)))
            exists = resolved.exists()
            digest = sha256_file(resolved) if exists else None
            out.append(f"  RECORD {record_path.relative_to(LAB_DIR)}")
            out.append(f"    scheme root {scheme_root}")
            out.append(f"    resolves -> {resolved}")
            out.append(f"    exists={exists} sha256={digest}")
            dual[row].append({
                "record": str(record_path), "resolved": str(resolved),
                "exists": exists, "sha256": digest,
            })
    structured["dual_resolution"] = dual

    out.append("\ncross-scheme relative prefixes actually written by installer:")
    for record_path in sorted(ROOTS_DIR.rglob("*.dist-info/RECORD")):
        for line in record_path.read_text(encoding="utf-8").splitlines():
            if "/bin/" in line and ("loc-worker" in line or "loc-ops" in line
                                    or "locops-helper" in line):
                out.append(f"  {record_path.relative_to(LAB_DIR)}: {line.split(',')[0]}")


def main() -> int:
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    out: list[str] = []
    out.append("EVIDENCE 04 — RE-OPENED RECORD AUDIT (installer.records parser + hash verify)")
    out.append("=" * 88)

    structured: dict = {}
    records = sorted(ROOTS_DIR.rglob("*.dist-info/RECORD"))
    if not records:
        out.append("no installed RECORD found; run install_mappings.py first")
    for record_path in records:
        audit_record(record_path, out, structured)

    dual_resolution(out, structured)

    text = "\n".join(out) + "\n"
    (EVIDENCE_DIR / "04-record-reopen.txt").write_text(text, encoding="utf-8")
    (LOGS_DIR / "record-reopen.json").write_text(
        json.dumps(structured, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8")
    print(text)
    print(f"\nwrote evidence/04-record-reopen.txt and logs/record-reopen.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
