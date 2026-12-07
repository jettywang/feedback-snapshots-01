"""Mutation experiment: change ONLY the format assignment of one numeric cell.

Target: customer_ids_a.xls!A3 (NUMBER 123.0, currently XF index 3 -> FORMAT
key 164 ``00000``).  Its cell record's ixfe field is repointed to the XF index
already used by A5 (XF 4 -> FORMAT key 165 ``"CUST-"00000``).  No value, type,
FORMAT record or XF record is touched; the file-level byte diff is confined to
the single ixfe low byte.  All semantic confirmation is done afterwards by
extract_evidence.py / verify_all.py via xlrd reads.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from biff8_cfb import sha256_file  # noqa: E402
from biff_audit import walk_records, find_cell_record  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "fixtures" / "customer_ids_a.xls"
DST = ROOT / "fixtures" / "customer_ids_a_mutated_one_format.xls"
AUDIT_OUT = ROOT / "evidence" / "mutation_audit.json"

TARGET_COORD = "A3"
DONOR_COORD = "A5"
EXPECTED_OLD_XF = 3
EXPECTED_NEW_XF = 4


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def main() -> int:
    raw_before = SRC.read_bytes()
    target = find_cell_record(str(SRC), TARGET_COORD)
    donor = find_cell_record(str(SRC), DONOR_COORD)
    if target is None or donor is None:
        raise RuntimeError("could not locate %s/%s cell records" % (TARGET_COORD, DONOR_COORD))

    target_rec = target["record"]
    donor_rec = donor["record"]
    old_xf = target_rec["parsed"]["xf_index"]
    value = target_rec["parsed"]["value"]
    new_xf = donor_rec["parsed"]["xf_index"]

    audit_before = walk_records(str(SRC))
    xf_records = [r for r in audit_before["records"] if r["opcode"] == 0x00E0]
    xf_chain = [
        {"xf_record_order": i, **r["parsed"]}
        for i, r in enumerate(xf_records)
    ]
    old_xf_detail = xf_chain[old_xf]
    new_xf_detail = xf_chain[new_xf]
    format_records = {
        r["parsed"]["format_key"]: r["parsed"]["format_str"]
        for r in audit_before["records"] if r["opcode"] == 0x041E
    }

    if old_xf != EXPECTED_OLD_XF:
        raise RuntimeError("unexpected old xf %r (expected %r)" % (old_xf, EXPECTED_OLD_XF))
    if new_xf != EXPECTED_NEW_XF:
        raise RuntimeError("unexpected donor xf %r (expected %r)" % (new_xf, EXPECTED_NEW_XF))
    if abs(float(value) - 123.0) > 1e-12:
        raise RuntimeError("target value changed assumption: %r" % value)
    if old_xf_detail["format_key"] != 164 or format_records.get(164) != "00000":
        raise RuntimeError("target chain assumption wrong: %r %r" % (old_xf_detail, format_records))
    if new_xf_detail["format_key"] != 165 or format_records.get(165) != '"CUST-"00000':
        raise RuntimeError("donor chain assumption wrong: %r %r" % (new_xf_detail, format_records))

    field_offset = target["file_offset_of_ixfe_low_byte"]
    if raw_before[field_offset] != (old_xf & 0xFF):
        raise RuntimeError("ixfe low byte at %d is %02x, expected %02x"
                           % (field_offset, raw_before[field_offset], old_xf & 0xFF))
    if raw_before[field_offset + 1] != ((old_xf >> 8) & 0xFF):
        raise RuntimeError("ixfe high byte unexpected")

    patched = bytearray(raw_before)
    patched[field_offset] = new_xf & 0xFF
    DST.write_bytes(bytes(patched))

    diff_offsets = [i for i, (a, b) in enumerate(zip(raw_before, patched)) if a != b]
    audit_after = walk_records(str(DST))
    after_target = None
    for rec in audit_after["records"]:
        if rec["parsed"].get("excel_coord") == TARGET_COORD and rec["opcode"] == 0x0203:
            after_target = rec["parsed"]

    report = {
        "mutation": "repoint one numeric cell's XF/format assignment",
        "source_file": str(SRC.relative_to(ROOT)),
        "mutated_file": str(DST.relative_to(ROOT)),
        "target_cell": TARGET_COORD,
        "donor_cell": DONOR_COORD,
        "target_record": {
            "opcode": target_rec["opcode_hex"],
            "stream_offset": target_rec["stream_offset"],
            "length": target_rec["length"],
            "parsed_before": target_rec["parsed"],
            "ixfe_low_byte_file_offset": field_offset,
            "ixfe_high_byte_file_offset": field_offset + 1,
        },
        "xf_change": {"before_xf_index": old_xf, "after_xf_index": new_xf,
                      "before_format_key": old_xf_detail["format_key"],
                      "before_format_str": format_records[old_xf_detail["format_key"]],
                      "after_format_key": new_xf_detail["format_key"],
                      "after_format_str": format_records[new_xf_detail["format_key"]]},
        "byte_diff": {
            "source_size": len(raw_before),
            "mutated_size": len(patched),
            "changed_byte_offsets": diff_offsets,
            "changed_byte_count": len(diff_offsets),
            "bytes_before": {str(o): raw_before[o] for o in diff_offsets},
            "bytes_after": {str(o): patched[o] for o in diff_offsets},
        },
        "sha256_source": sha256_bytes(raw_before),
        "sha256_mutated": sha256_bytes(bytes(patched)),
        "xlrd_audit_after_target_record": after_target,
        "xf_table_before": xf_chain,
        "format_table_before": [
            {"format_key": k, "format_str": v} for k, v in sorted(format_records.items())
        ],
        "claims": [
            "raw value and cell type of A3 are untouched (NUMBER 123.0)",
            "FORMAT and XF record tables are untouched; only A3's ixfe field changed",
            "exactly %d file byte(s) differ, all inside A3's ixfe field" % len(diff_offsets),
        ],
    }
    AUDIT_OUT.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({k: report[k] for k in (
        "mutation", "target_cell", "xf_change", "byte_diff",
        "sha256_source", "sha256_mutated")}, ensure_ascii=False, indent=2))
    print("wrote", DST.relative_to(ROOT), "and", AUDIT_OUT.relative_to(ROOT))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
