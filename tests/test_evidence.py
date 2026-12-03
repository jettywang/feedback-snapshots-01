from __future__ import annotations

import json
import re
import runpy
from pathlib import Path

import pytest

from dissect.cstruct import (
    EvidenceIndex,
    FieldApproval,
    FieldNotApproved,
    UnknownFieldPath,
    backcheck_reference,
    compute_placement,
    cstruct,
    dumpstruct,
    hexdump,
    render_window,
)

CONTENT = b"EVID-CROSS!!"
CONTENT_LENGTH = len(CONTENT)
BASE_OFFSET = 0x1000
WINDOW_LENGTH = 64
TARGET_RELATIVE = 10
TWIN_RELATIVE = 23
TARGET_ABS = BASE_OFFSET + TARGET_RELATIVE
TWIN_ABS = BASE_OFFSET + TWIN_RELATIVE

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

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
EXAMPLE_PATH = Path(__file__).resolve().parents[1] / "examples" / "evidence_export.py"


def build_snippet() -> bytes:
    import struct

    snippet = b""
    snippet += struct.pack("<I", 0x44495645)
    snippet += struct.pack("<HH", 0x0102, 0x0007)
    snippet += bytes([0x00, CONTENT_LENGTH])
    snippet += CONTENT
    snippet += bytes([CONTENT_LENGTH])
    snippet += CONTENT
    snippet += struct.pack("<H", 0xCAFE)
    return snippet


@pytest.fixture
def scenario(tmp_path: Path):
    cs = cstruct()
    cs.load(DEFINITION)
    snippet = build_snippet()
    device_path = tmp_path / "device.img"
    image = bytearray(b"\x00" * (BASE_OFFSET + 96))
    image[BASE_OFFSET : BASE_OFFSET + len(snippet)] = snippet
    device_path.write_bytes(bytes(image))
    return {
        "cs": cs,
        "snippet": snippet,
        "device_path": device_path,
        "image": bytes(image),
    }


def make_index(scenario, approved=("payload.text",), *, source=None, base_offset=BASE_OFFSET) -> EvidenceIndex:
    return EvidenceIndex.open(
        scenario["cs"].evidence_record,
        source if source is not None else str(scenario["device_path"]),
        base_offset=base_offset,
        approved=approved,
    )


def test_index_uses_real_parse_ranges_for_nested_variable_field(scenario) -> None:
    index = make_index(scenario)
    record = index.obj

    target = index.get("payload.text")
    twin = index.get("payload.twin")

    assert bytes(record.payload.text) == CONTENT
    assert bytes(record.payload.twin) == CONTENT
    assert target["length"] == CONTENT_LENGTH
    assert target["relative_offset"] == TARGET_RELATIVE
    assert target["offset"] == TARGET_ABS
    assert target["end"] == TARGET_ABS + CONTENT_LENGTH
    assert twin["offset"] == TWIN_ABS
    assert twin["end"] == TWIN_ABS + CONTENT_LENGTH
    assert "payload" in index.paths() and "payload.text" in index.paths()
    assert index.get("payload.encoding")["offset"] == BASE_OFFSET + 8
    assert index.get("payload.text_len")["offset"] == BASE_OFFSET + 9
    assert index.get("crc")["offset"] == BASE_OFFSET + 35


@pytest.mark.parametrize(
    ("width", "start"),
    [(16, BASE_OFFSET), (8, BASE_OFFSET), (16, BASE_OFFSET + 2), (8, BASE_OFFSET + 2)],
    ids=["w16-base", "w8-base", "w16-shift2", "w8-shift2"],
)
def test_two_widths_and_two_starts_keep_same_absolute_segment(scenario, width, start) -> None:
    index = make_index(scenario)
    case = index.export(
        "payload.text",
        width=width,
        window_start=start,
        window_length=WINDOW_LENGTH,
    )

    field = case["field"]
    placement = case["placement"]
    assert (field["offset"], field["length"], field["end"]) == (TARGET_ABS, CONTENT_LENGTH, TARGET_ABS + CONTENT_LENGTH)
    assert placement["width"] == width
    assert placement["window_start"] == start
    assert placement["crosses_line"] is True
    assert sum(row["length"] for row in placement["rows"]) == CONTENT_LENGTH

    device = scenario["device_path"].read_bytes()
    reconstructed = b"".join(
        device[row["source_offset"] : row["source_offset"] + row["length"]] for row in placement["rows"]
    )
    assert reconstructed == CONTENT
    assert device[field["offset"] : field["end"]] == CONTENT

    back = index.backcheck(case["reference"])
    assert back["ok"] is True
    assert back["bytes_match"] is True
    assert back["actual_sha256"] == case["reference"]["content"]["sha256"]
    assert case["reference"]["locator"].endswith(f"payload.text@{TARGET_ABS:08x}+{CONTENT_LENGTH}")
    assert json.dumps(case)


def test_all_four_exports_backcheck_to_one_original_segment(scenario) -> None:
    index = make_index(scenario)
    device = scenario["device_path"].read_bytes()
    seen_ranges: set[tuple[int, int]] = set()
    seen_segments: set[bytes] = set()
    seen_hashes: set[str] = set()

    for width in (16, 8):
        for start in (BASE_OFFSET, BASE_OFFSET + 2):
            case = index.export("payload.text", width=width, window_start=start, window_length=WINDOW_LENGTH)
            ref = case["reference"]
            back = backcheck_reference(ref)
            assert back["ok"]
            seen_ranges.add((ref["field"]["offset"], ref["field"]["length"]))
            segment = device[ref["field"]["offset"] : ref["field"]["end"]]
            seen_segments.add(segment)
            seen_hashes.add(ref["content"]["sha256"])

    assert seen_ranges == {(TARGET_ABS, CONTENT_LENGTH)}
    assert seen_segments == {CONTENT}
    assert len(seen_hashes) == 1


def test_identical_content_twin_is_internal_and_never_approved(scenario) -> None:
    index = make_index(scenario)
    twin = index.get("payload.twin")
    target = index.get("payload.text")

    assert twin["approved"] is False
    assert target["approved"] is True
    assert index.is_approved("payload.twin") is False
    assert twin["offset"] != target["offset"]

    device = scenario["device_path"].read_bytes()
    assert device[twin["offset"] : twin["end"]] == CONTENT
    assert device[target["offset"] : target["end"]] == CONTENT
    assert twin["length"] == target["length"]

    with pytest.raises(FieldNotApproved):
        index.reference("payload.twin")
    with pytest.raises(FieldNotApproved):
        index.export("payload.twin", width=8, window_start=BASE_OFFSET)

    # The internal field still gets a window position and a catalog record; content
    # equality never merges the two path-keyed entries.
    placement = index.placement_for("payload.twin", width=16, window_start=BASE_OFFSET)
    assert placement["offset"] == TWIN_ABS
    assert placement["crosses_line"] is True

    catalog = index.to_dict()
    paths = {field["path"]: field for field in catalog["fields"]}
    assert "payload.text" in paths and "payload.twin" in paths
    assert paths["payload.text"]["approved"] is True
    assert paths["payload.twin"]["approved"] is False
    assert len({field["path"] for field in catalog["fields"]}) == len(catalog["fields"])


def test_index_accepts_structure_class_with_source(scenario) -> None:
    index = EvidenceIndex(
        scenario["cs"].evidence_record,
        source=str(scenario["device_path"]),
        base_offset=BASE_OFFSET,
        approved=["payload.text"],
    )
    assert isinstance(index.obj, scenario["cs"].evidence_record)
    case = index.export("payload.text", width=16, window_start=BASE_OFFSET, window_length=WINDOW_LENGTH)
    assert case["field"]["offset"] == TARGET_ABS
    assert index.backcheck(case["reference"])["ok"]


def test_approval_path_matching_exact_and_prefix() -> None:
    approval = FieldApproval(["payload.text"])
    assert approval.allows("payload.text")
    assert not approval.allows("payload.twin")
    assert not approval.allows("payload.text_extra")

    container = FieldApproval(["payload"])
    assert container.allows("payload")
    assert container.allows("payload.text")
    assert container.allows("payload.twin")
    assert container.allows("payload.text_len")
    assert not container.allows("crc")


def test_bytes_source_backcheck_and_tamper_detection(scenario) -> None:
    snippet = scenario["snippet"]
    cs = scenario["cs"]
    record = cs.evidence_record(snippet)
    index = EvidenceIndex(record, source=snippet, base_offset=0, approved=["payload.text"])

    case = index.export("payload.text", width=16, window_start=0, window_length=len(snippet))
    assert case["field"]["offset"] == TARGET_RELATIVE
    assert index.backcheck(case["reference"])["ok"] is True

    tampered = bytearray(snippet)
    tampered[TARGET_RELATIVE] ^= 0xFF
    result = backcheck_reference(case["reference"], source=bytes(tampered))
    assert result["ok"] is False
    assert result["bytes_match"] is False

    # A bytes-only reference cannot re-read without explicit source material.
    missing = backcheck_reference(case["reference"])
    assert missing["ok"] is False and missing["error"]


def test_placement_geometry_and_validation() -> None:
    record = {"path": "payload.text", "offset": TARGET_ABS, "length": CONTENT_LENGTH}

    placement = compute_placement(record, width=16, window_start=BASE_OFFSET)
    assert (placement["start_row"], placement["start_column"]) == (0, 10)
    assert placement["crosses_line"] is True
    assert [(row["row"], row["column_start"], row["column_end"], row["length"]) for row in placement["rows"]] == [
        (0, 10, 16, 6),
        (1, 0, 6, 6),
    ]

    shifted = compute_placement(record, width=8, window_start=BASE_OFFSET + 2)
    assert [(row["row"], row["column_start"], row["column_end"], row["length"]) for row in shifted["rows"]] == [
        (1, 0, 8, 8),
        (2, 0, 4, 4),
    ]

    with pytest.raises(ValueError):
        compute_placement(record, width=0, window_start=BASE_OFFSET)

    index = make_index_from_snippet()
    with pytest.raises(UnknownFieldPath):
        index.get("does.not.exist")


def make_index_from_snippet() -> EvidenceIndex:
    cs = cstruct()
    cs.load(DEFINITION)
    return EvidenceIndex(cs.evidence_record(build_snippet()), source=build_snippet(), base_offset=0)


def test_hexdump_width_is_presentation_only(scenario) -> None:
    snippet = scenario["snippet"]

    classic = hexdump(snippet, output="string", pretty=False)
    assert classic.splitlines()[0] == "00000000  45 56 49 44 02 01 07 00  00 0c 45 56 49 44 2d 43   EVID......EVID-C"
    assert len(classic.splitlines()) == 3

    narrow = hexdump(snippet, output="string", pretty=False, width=8)
    lines = narrow.splitlines()
    assert len(lines) == 5
    assert lines[0].startswith("00000000  45 56 49 44  02 01 07 00")

    rendered = render_window(snippet, width=8, offset=0)
    assert rendered == narrow

    colored = render_window(
        snippet,
        width=16,
        offset=0,
        highlights=[(TARGET_RELATIVE, TARGET_RELATIVE + CONTENT_LENGTH, "\x1b[1;42m\x1b[1;37m")],
        color=True,
    )
    assert ANSI_RE.sub("", colored) == classic

    dumped = dumpstruct(
        scenario["cs"].evidence_record,
        snippet,
        output="string",
        color=False,
        width=8,
    )
    assert "00000000  45 56 49 44  02 01 07 00" in dumped
    assert "  - text[text_len]: b'EVID-CROSS!!'" in dumped
    assert "  - twin[twin_len]: b'EVID-CROSS!!'" in dumped


def test_export_and_index_are_json_serializable(scenario) -> None:
    index = make_index(scenario)
    case = index.export("payload.text", width=16, window_start=BASE_OFFSET, window_length=WINDOW_LENGTH)
    assert json.loads(json.dumps(case))["placement"]["crosses_line"] is True
    catalog = json.loads(json.dumps(index.to_dict()))
    assert catalog["schema"] == "cstruct-evidence-index/1"
    assert catalog["approval"]["approved_paths"] == ["payload.text"]


def test_example_acceptance_script_passes_under_runpy() -> None:
    namespace = runpy.run_path(str(EXAMPLE_PATH))
    report = namespace["REPORT"]
    assert namespace["OK"] is True
    assert report["checks"]["all_passed"] is True
    assert len(namespace["CASES"]) == 4
    assert {case["window"]["width"] for case in namespace["CASES"]} == {8, 16}
    assert {case["window"]["start"] for case in namespace["CASES"]} == {BASE_OFFSET, BASE_OFFSET + 2}

    device = Path(namespace["DEVICE_PATH"]).read_bytes()
    assert device[TARGET_ABS : TARGET_ABS + CONTENT_LENGTH] == CONTENT
    assert device[TWIN_ABS : TWIN_ABS + CONTENT_LENGTH] == CONTENT
    assert report["twin_denial"]["denied"] is True
