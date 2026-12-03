"""Evidence export with stable absolute address localization for dissect.cstruct.

This example implements the acceptance scenario from the evidence-export task:

* A short device record is registered at a large absolute offset (``0x1000``) in a
  read-only device image.
* The record contains a NORMAL variable-length nested field ``payload.text``
  (length prefix ``payload.text_len``), chosen so its parser-consumed byte range
  crosses a hex line boundary.
* A second field ``payload.twin`` contains the exact same bytes but is **not** on
  the approved allowlist: it is internal-only and must never be exported as the
  selected evidence, even though its content is identical.
* Four projections are generated: two line widths (8 and 16 bytes/row) times two
  window starts (the record base and a two-byte clipped shift). Color, line width
  and clipping only affect the presentation; the stable absolute source range of
  the approved field is identical in all four and every reference back-checks
  to the same segment of the original device file.

Run directly::

    .venv/bin/python examples/evidence_export.py

The module also builds everything at import time and exposes the ``REPORT`` dict
and the individual ``CASES`` / ``INDEX`` globals for probe scripts and the
independent acceptance review.
"""

from __future__ import annotations

import json
import os
import re
import struct
import sys
import tempfile
from pathlib import Path

from dissect.cstruct import (
    EvidenceIndex,
    FieldNotApproved,
    cstruct,
)

DEFINITION = """
struct device_meta {
    uint16 device_id;
    uint16 sequence;
};

struct text_payload {
    uint8 encoding;
    uint8 text_len;
    char  text[text_len];
    uint8 twin_len;
    char  twin[twin_len];
};

struct evidence_record {
    uint32 magic;
    device_meta meta;
    text_payload payload;
    uint16 crc;
};
"""

# The approved variable field content. 12 bytes at relative offset 10 makes the
# field straddle a line boundary for every (width, window-start) combination below.
CONTENT = b"EVID-CROSS!!"
CONTENT_TEXT = CONTENT.decode("ascii")
CONTENT_LENGTH = len(CONTENT)

# Absolute position of the short fragment inside the device file ("large offset").
BASE_OFFSET = 0x1000
IMAGE_EXTRA = 96
WINDOW_LENGTH = 64

# Two display widths (bytes per hex row) and two window origins.
WIDTHS = (16, 8)
STARTS = (BASE_OFFSET, BASE_OFFSET + 2)

APPROVED_PATH = "payload.text"
INTERNAL_TWIN_PATH = "payload.twin"

# Layout constants, independently derivable from the C definition (packed struct).
TEXT_RELATIVE_OFFSET = 10
TWIN_RELATIVE_OFFSET = 23
RECORD_LENGTH = 37

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def build_snippet() -> bytes:
    """Build the packed record bytes exactly as the C definition lays them out."""
    snippet = b""
    snippet += struct.pack("<I", 0x44495645)  # magic = b"EVID" in little-endian
    snippet += struct.pack("<HH", 0x0102, 0x0007)  # meta.device_id / meta.sequence
    snippet += bytes([0x00, CONTENT_LENGTH])  # payload.encoding, payload.text_len
    snippet += CONTENT  # payload.text[text_len] -- the approved variable field
    snippet += bytes([CONTENT_LENGTH])  # payload.twin_len
    snippet += CONTENT  # payload.twin[twin_len] -- internal field, identical content
    snippet += struct.pack("<H", 0xCAFE)  # crc
    if len(snippet) != RECORD_LENGTH:
        raise AssertionError(f"Fixture layout changed: expected {RECORD_LENGTH} bytes, got {len(snippet)}")
    return snippet


def build_device_image(device_path: Path, snippet: bytes) -> None:
    """Write the read-only-ish device archive with the fragment at BASE_OFFSET."""
    image = bytearray(b"\x00" * (BASE_OFFSET + IMAGE_EXTRA))
    image[BASE_OFFSET : BASE_OFFSET + len(snippet)] = snippet
    device_path.write_bytes(bytes(image))
    os.chmod(device_path, 0o444)


def _strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text)


def run_demo(verbose: bool = True) -> dict:
    tmp_dir = os.environ.get("TMPDIR")
    try:
        workdir = Path(tempfile.mkdtemp(prefix="cstruct-evidence-", dir=tmp_dir or None))
    except OSError:
        workdir = Path(tempfile.mkdtemp(prefix="cstruct-evidence-"))
    device_path = workdir / "device.img"
    report_path = workdir / "evidence-report.json"
    snippet = build_snippet()
    build_device_image(device_path, snippet)

    cs = cstruct()
    cs.load(DEFINITION)

    # Parse straight from the archive at the registered absolute offset, so the
    # parser-owned ranges are coordinates in the device file.
    index = EvidenceIndex.open(
        cs.evidence_record,
        str(device_path),
        base_offset=BASE_OFFSET,
        approved=[APPROVED_PATH],
    )
    record = index.obj

    target = index.get(APPROVED_PATH)
    twin = index.get(INTERNAL_TWIN_PATH)
    target_abs = BASE_OFFSET + TEXT_RELATIVE_OFFSET
    twin_abs = BASE_OFFSET + TWIN_RELATIVE_OFFSET

    checks: dict[str, bool] = {}

    # Real parse result is authoritative for the variable field length.
    checks["parse_length_is_real"] = (
        target["length"] == CONTENT_LENGTH
        and bytes(record.payload.text) == CONTENT
        and twin["length"] == CONTENT_LENGTH
        and bytes(record.payload.twin) == CONTENT
    )
    checks["coordinates_match_layout"] = (
        target["relative_offset"] == TEXT_RELATIVE_OFFSET
        and target["offset"] == target_abs
        and target["end"] == target_abs + CONTENT_LENGTH
        and twin["offset"] == twin_abs
        and twin["end"] == twin_abs + CONTENT_LENGTH
        and target["offset"] != twin["offset"]
    )

    cases: list[dict] = []
    backchecks: list[dict] = []
    stable_ranges: set[tuple[int, int]] = set()
    stable_segments: set[bytes] = set()

    for width in WIDTHS:
        for start in STARTS:
            case = index.export(
                APPROVED_PATH,
                width=width,
                window_start=start,
                window_length=WINDOW_LENGTH,
                color=(width == WIDTHS[0] and start == STARTS[0]),
            )
            placement = case["placement"]
            reference = case["reference"]
            back = index.backcheck(reference)
            backchecks.append(
                {
                    "width": width,
                    "window_start": start,
                    "ok": back["ok"],
                    "offset": back["offset"],
                    "length": back["length"],
                    "actual_sha256": back["actual_sha256"],
                    "error": back["error"],
                }
            )

            stable_ranges.add((case["field"]["offset"], case["field"]["length"]))
            stable_segments.add(device_path.read_bytes()[case["field"]["offset"] : case["field"]["end"]])

            # Every placement row must refer to contiguous source bytes that,
            # concatenated, are exactly the approved field's parser span.
            row_bytes = b"".join(
                device_path.read_bytes()[row["source_offset"] : row["source_offset"] + row["length"]]
                for row in placement["rows"]
            )

            checks.setdefault("placement_rows_reconstruct_field", True)
            if row_bytes != CONTENT or sum(row["length"] for row in placement["rows"]) != CONTENT_LENGTH:
                checks["placement_rows_reconstruct_field"] = False
            if not placement["crosses_line"]:
                checks["all_cases_cross_line"] = False

            cases.append(case)

    checks["all_cases_cross_line"] = all(
        case["placement"]["crosses_line"] for case in cases
    )
    checks["stable_absolute_range_across_widths_and_starts"] = stable_ranges == {(target_abs, CONTENT_LENGTH)}
    checks["same_original_segment_every_time"] = stable_segments == {CONTENT}
    checks["all_backchecks_ok"] = all(item["ok"] for item in backchecks)

    # Color must not change the projected coordinates or the plain text.
    color_case = cases[0]
    checks["color_is_decoration_only"] = (
        color_case["rendered_color"] is not None
        and _strip_ansi(color_case["rendered_color"]) == color_case["rendered"]
    )

    # The identical-content twin stays internal and cannot be exported as approved.
    twin_denied: dict[str, object] = {"path": INTERNAL_TWIN_PATH, "denied": False}
    try:
        index.reference(INTERNAL_TWIN_PATH)
    except FieldNotApproved as exc:
        twin_denied = {"path": INTERNAL_TWIN_PATH, "denied": True, "error": str(exc)}
    twin_placement = index.placement_for(INTERNAL_TWIN_PATH, width=16, window_start=BASE_OFFSET)
    twin_source_bytes = device_path.read_bytes()[twin_abs : twin_abs + CONTENT_LENGTH]
    checks["twin_is_internal_and_not_approved"] = (
        twin["approved"] is False
        and index.is_approved(INTERNAL_TWIN_PATH) is False
        and twin_denied["denied"] is True
        and twin_source_bytes == CONTENT
        and twin_abs != target_abs
    )
    # The internal window projection still keeps the twin's position.
    checks["internal_twin_keeps_position"] = twin_placement["offset"] == twin_abs and twin_placement["crosses_line"]

    # Whole-window projection at the shifted start reports the clipped record head.
    shifted_window = index.project(width=16, window_start=STARTS[1], window_length=WINDOW_LENGTH)
    magic_placement = next(p for p in shifted_window["placements"] if p["path"] == "magic")
    checks["window_clip_is_reported_not_indexed"] = magic_placement["clipped_before_window"] is True

    report = {
        "schema": "cstruct-evidence-demo/1",
        "scenario": {
            "content": CONTENT_TEXT,
            "content_length": CONTENT_LENGTH,
            "base_offset": BASE_OFFSET,
            "widths": list(WIDTHS),
            "starts": list(STARTS),
            "window_length": WINDOW_LENGTH,
            "approved_path": APPROVED_PATH,
            "internal_twin_path": INTERNAL_TWIN_PATH,
            "target_absolute_offset": target_abs,
            "twin_absolute_offset": twin_abs,
        },
        "device_path": str(device_path),
        "report_path": str(report_path),
        "definition": DEFINITION.strip(),
        "index": index.to_dict(),
        "cases": cases,
        "backchecks": backchecks,
        "twin_denial": twin_denied,
        "checks": {**checks, "all_passed": all(checks.values())},
    }
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")

    # Live objects for runpy/probe scripts; kept out of the JSON-serialized report.
    report["_index"] = index
    report["_cs"] = cs
    report["_record"] = record
    report["_snippet"] = snippet

    if verbose:
        _print_report(report)

    return report


def _print_report(report: dict) -> None:
    scenario = report["scenario"]
    print("=" * 78)
    print("EVIDENCE EXPORT ACCEPTANCE - stable absolute address projection")
    print("=" * 78)
    print(f"device archive : {report['device_path']}")
    print(f"json report    : {report['report_path']}")
    print(
        f"approved field : {scenario['approved_path']} "
        f"abs=0x{scenario['target_absolute_offset']:x} length={scenario['content_length']} "
        f"content={scenario['content']!r}"
    )
    print(
        f"internal twin  : {scenario['internal_twin_path']} "
        f"abs=0x{scenario['twin_absolute_offset']:x} length={scenario['content_length']} "
        f"(same content, NOT approved)"
    )
    print("-" * 78)
    for case in report["cases"]:
        placement = case["placement"]
        field = case["field"]
        print(
            f"CASE width={case['window']['width']:<2} start=0x{case['window']['start']:04x} "
            f"path={field['path']} abs=0x{field['offset']:x}+{field['length']} "
            f"crosses_line={placement['crosses_line']} rows={len(placement['rows'])}"
        )
        for row in placement["rows"]:
            print(
                f"    row={row['row']} addr=0x{row['address']:08x} "
                f"cols=[{row['column_start']},{row['column_end']}) "
                f"src=0x{row['source_offset']:x} len={row['length']}"
            )
        print(case["rendered"].rstrip("\n"))
        back = next(
            b
            for b in report["backchecks"]
            if b["width"] == case["window"]["width"] and b["window_start"] == case["window"]["start"]
        )
        print(f"    backcheck -> ok={back['ok']} sha256={back['actual_sha256']}")
        print("-" * 78)
    print(f"twin reference denied: {report['twin_denial']}")
    print("-" * 78)
    for name, passed in report["checks"].items():
        print(f"CHECK {name:<52} {'PASS' if passed else 'FAIL'}")
    print("=" * 78)
    print(f"ALL INVARIANTS PASSED: {report['checks']['all_passed']}")
    print("=" * 78)


# Module-level delivery for runpy-based probes and the acceptance test.
REPORT = run_demo()
INDEX_CLASS = EvidenceIndex
INDEX = REPORT["_index"]
index = INDEX
CS = REPORT["_cs"]
cs = CS
RECORD = REPORT["_record"]
record = RECORD
SNIPPET = REPORT["_snippet"]
snippet = SNIPPET
CASES = REPORT["cases"]
CHECKS = REPORT["checks"]
DEVICE_PATH = REPORT["device_path"]
REPORT_PATH = REPORT["report_path"]
APPROVED_PATHS = [APPROVED_PATH]
OK = bool(REPORT["checks"]["all_passed"])


def main() -> int:
    return 0 if OK else 1


if __name__ == "__main__":
    sys.exit(main())
