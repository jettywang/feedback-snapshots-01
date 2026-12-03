from __future__ import annotations

import json
import shutil
import textwrap
from typing import TYPE_CHECKING

from dissect.cstruct.tools import audit, stubgen

if TYPE_CHECKING:
    from pathlib import Path

    import pytest


SENSOR_V1 = textwrap.dedent("""\
    #define SENSOR_MAGIC 0x534E

    enum SensorKind : uint8 {
        KIND_TEMPERATURE = 1,
        KIND_PRESSURE = 2,
    };

    struct SensorReading {
        uint16 value;
        int16 calibration;
        uint8 quality;
    };

    struct SensorPayload {
        SensorKind kind;
        SensorReading reading;
        uint16 sample_count;
    };

    typedef SensorPayload sensor_payload_t;
    typedef uint16 sensor_value_t;
    """)

SENSOR_V2 = textwrap.dedent("""\
    #define SENSOR_MAGIC 0x534E

    enum SensorKind : uint8 {
        KIND_TEMPERATURE = 1,
        KIND_PRESSURE = 2,
    };

    struct SensorReading {
        uint32 value;
        int16 calibration;
        uint8 quality;
        uint8 unit;
    };

    struct SensorPayload {
        SensorKind kind;
        SensorReading reading;
        uint32 sample_count;
    };

    typedef SensorPayload sensor_payload_t;
    typedef uint32 sensor_value_t;
    """)

FRAME_CS = textwrap.dedent("""\
    struct FrameHeader {
        uint16 sync;
        uint8 version;
        uint8 flags;
    };

    struct Frame {
        FrameHeader header;
        SensorPayload payload;
        uint16 crc;
    };

    typedef Frame frame_t;
    typedef FrameHeader frame_header_t;
    """)

DEVICE_CS = textwrap.dedent("""\
    #define DEVICE_PROTOCOL_VERSION 3

    struct DevicePacket {
        uint32 sequence;
        frame_t frame;
        uint8 address[6];
        char label[8];
    };

    typedef DevicePacket device_packet_t;
    """)


def _line_of(text: str, needle: str) -> int:
    for line_number, line in enumerate(text.splitlines(), start=1):
        if needle in line:
            return line_number
    raise AssertionError(f"line containing {needle!r} not found")


def _write_definition_tree(root: Path, sensor_text: str = SENSOR_V1) -> Path:
    (root / "sensor").mkdir(parents=True, exist_ok=True)
    (root / "link").mkdir(parents=True, exist_ok=True)
    (root / "device").mkdir(parents=True, exist_ok=True)
    (root / "sensor" / "sensor.cs").write_text(sensor_text, encoding="utf-8")
    (root / "link" / "frame.cs").write_text(FRAME_CS, encoding="utf-8")
    (root / "device" / "device.cs").write_text(DEVICE_CS, encoding="utf-8")
    return root


def _generate_description(tmp_path: Path, generator_source: str) -> Path:
    """Run the preserved stubgen core against a tiny generator module in tmp_path."""
    package_dir = tmp_path / "package"
    package_dir.mkdir(parents=True, exist_ok=True)
    generator = package_dir / "device_types.py"
    generator.write_text(textwrap.dedent(generator_source), encoding="utf-8")

    stub_text = stubgen.generate_file_stub(generator, package_dir)
    assert stub_text, "stubgen did not produce a stub for the generator module"
    stub_file = package_dir / "device_types.pyi"
    stub_file.write_text(stub_text, encoding="utf-8")
    return stub_file


def _approved_generator(tmp_root: Path) -> str:
    return f"""\
    from pathlib import Path
    from dissect.cstruct import cstruct

    root = Path({str(tmp_root)!r})
    cs = cstruct()
    cs.loadfile(str(root / "approved" / "sensor" / "sensor.cs"))
    cs.loadfile(str(root / "approved" / "link" / "frame.cs"))
    cs.loadfile(str(root / "approved" / "device" / "device.cs"))
    """


def _swapped_generator(tmp_root: Path) -> str:
    return f"""\
    from pathlib import Path
    from dissect.cstruct import cstruct

    root = Path({str(tmp_root)!r})
    cs = cstruct()
    cs.loadfile(str(root / "variant" / "sensor_v2.cs"))
    cs.loadfile(str(root / "approved" / "link" / "frame.cs"))
    cs.loadfile(str(root / "approved" / "device" / "device.cs"))
    """


def test_scan_declarations_binds_names_kinds_and_lines() -> None:
    declarations = audit.scan_declarations(SENSOR_V1)
    by_name = {declaration.name: declaration for declaration in declarations if declaration.name}

    assert by_name["SensorReading"].kind == "struct"
    assert by_name["SensorReading"].line == _line_of(SENSOR_V1, "struct SensorReading")
    assert by_name["SensorPayload"].line == _line_of(SENSOR_V1, "struct SensorPayload")
    assert by_name["SensorKind"].kind == "enum"
    assert by_name["sensor_value_t"].kind == "typedef"
    assert by_name["sensor_value_t"].line == _line_of(SENSOR_V1, "typedef uint16 sensor_value_t")
    assert "struct SensorReading" in by_name["SensorReading"].snippet


def test_verify_matching_description_reports_graph_aliases_and_sources(tmp_path: Path) -> None:
    approved = _write_definition_tree(tmp_path / "approved")
    description = _generate_description(tmp_path / "gen-a", _approved_generator(tmp_path))

    report = audit.run_verify(description, approved, outers=["DevicePacket"])

    assert report.verdict == audit.MATCH
    assert report.findings == []
    assert report.text_check is not None
    assert report.text_check["checked"] is True
    assert report.text_check["identical"] is True

    graph = report.graph
    edge_keys = {(edge["owner"], edge["field"], edge["target"]) for edge in graph["edges"]}
    assert ("DevicePacket", "frame", "Frame") in edge_keys
    assert ("Frame", "payload", "SensorPayload") in edge_keys
    assert ("SensorPayload", "reading", "SensorReading") in edge_keys
    assert ("SensorPayload", "kind", "SensorKind") in edge_keys

    aliases = {alias["name"]: alias for alias in report.approved["aliases"]}
    assert aliases["frame_t"]["target"] == "Frame"
    assert aliases["frame_t"]["source"]["file"] == "link/frame.cs"
    assert aliases["sensor_value_t"]["target"] == "uint16"

    usages = report.approved["alias_usages"]["frame_t"]
    assert any(usage["file"] == "device/device.cs" and usage["field"] == "frame" for usage in usages)

    logical_files = {definition_file["logical_path"] for definition_file in report.approved["files"]}
    assert logical_files == {"sensor/sensor.cs", "link/frame.cs", "device/device.cs"}
    assert graph["layout_digest"]
    assert len(graph["layout_digest"]) == 64


def test_relocated_approved_tree_still_matches(tmp_path: Path) -> None:
    approved = _write_definition_tree(tmp_path / "approved")
    description = _generate_description(tmp_path / "gen-a", _approved_generator(tmp_path))

    moved = tmp_path / "relocation" / "some-other-device-defs"
    shutil.copytree(approved, moved)

    original = audit.run_verify(description, approved, outers=["DevicePacket"])
    relocated = audit.run_verify(description, moved, outers=["DevicePacket"])

    assert original.verdict == audit.MATCH
    assert relocated.verdict == audit.MATCH
    assert relocated.findings == []
    assert relocated.approved["content_fingerprint"] == original.approved["content_fingerprint"]
    assert [f["logical_path"] for f in relocated.approved["files"]] == [
        "device/device.cs",
        "link/frame.cs",
        "sensor/sensor.cs",
    ] or sorted(f["logical_path"] for f in relocated.approved["files"]) == [
        "device/device.cs",
        "link/frame.cs",
        "sensor/sensor.cs",
    ]
    assert relocated.approved["root"].endswith("some-other-device-defs")
    assert relocated.graph["layout_digest"] == original.graph["layout_digest"]


def test_indirect_layout_change_is_attributed_to_specific_definition(tmp_path: Path) -> None:
    approved = _write_definition_tree(tmp_path / "approved", SENSOR_V1)
    variant_dir = tmp_path / "variant"
    variant_dir.mkdir()
    (variant_dir / "sensor_v2.cs").write_text(SENSOR_V2, encoding="utf-8")

    description_b = _generate_description(tmp_path / "gen-b", _swapped_generator(tmp_path))

    report = audit.run_verify(description_b, approved, outers=["DevicePacket"])

    assert report.verdict == audit.MISMATCH
    codes = {(finding.code, finding.type_name, finding.field) for finding in report.findings}
    assert ("field-type-changed", "SensorReading", "value") in codes
    assert ("field-type-changed", "SensorPayload", "sample_count") in codes
    assert ("field-added-in-description", "SensorReading", "unit") in codes
    assert ("alias-target-changed", "sensor_value_t", None) in codes

    value_finding = next(
        finding
        for finding in report.findings
        if finding.code == "field-type-changed" and finding.type_name == "SensorReading" and finding.field == "value"
    )
    assert value_finding.source is not None
    assert value_finding.source.file == "sensor/sensor.cs"
    assert value_finding.source.line == _line_of(SENSOR_V1, "uint16 value")
    assert value_finding.expected == "uint16"
    assert "DevicePacket" in (value_finding.impact_path or "")
    assert "SensorReading" in (value_finding.impact_path or "")

    # The outermost name is unchanged and still approved.
    assert not any(finding.code == "outer-not-approved" for finding in report.findings)
    assert not any(finding.code == "outer-not-in-description" for finding in report.findings)

    # The preserved generator diff pins the same indirect hunks.
    assert report.text_check is not None
    assert report.text_check["identical"] is False
    assert "SensorReading" in report.text_check["diff"]


def test_swap_then_rebase_against_new_dependency_matches(tmp_path: Path) -> None:
    _write_definition_tree(tmp_path / "approved", SENSOR_V1)
    variant_dir = tmp_path / "variant"
    variant_dir.mkdir()
    (variant_dir / "sensor_v2.cs").write_text(SENSOR_V2, encoding="utf-8")
    description_b = _generate_description(tmp_path / "gen-b", _swapped_generator(tmp_path))

    reapproved = tmp_path / "reapproved"
    shutil.copytree(tmp_path / "approved", reapproved)
    shutil.copyfile(variant_dir / "sensor_v2.cs", reapproved / "sensor" / "sensor.cs")

    report = audit.run_verify(description_b, reapproved, outers=["DevicePacket"])
    assert report.verdict == audit.MATCH
    assert report.findings == []


def test_inspect_emits_local_type_object_graph(tmp_path: Path) -> None:
    approved = _write_definition_tree(tmp_path / "approved")
    report = audit.run_inspect(approved, outers=["DevicePacket"])

    assert report.command == "inspect"
    assert report.verdict == audit.INSPECT
    type_names = {info["name"] for info in report.graph["types"]}
    assert {"DevicePacket", "Frame", "FrameHeader", "SensorPayload", "SensorReading", "SensorKind"} <= type_names

    device = next(info for info in report.graph["types"] if info["name"] == "DevicePacket")
    frame_field = next(field for field in device["fields"] if field["name"] == "frame")
    assert frame_field["terminal"] == "Frame"
    assert frame_field["projection"] == "Frame"


def test_description_pyi_is_parsed_as_data_not_executed(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    approved = _write_definition_tree(tmp_path / "approved")
    malicious = tmp_path / "untrusted.pyi"
    malicious.write_text("print('EXECUTED_MARKER_SHOULD_NOT_APPEAR')\n", encoding="utf-8")

    rc = audit.main(["verify", str(malicious), "--approved", str(approved), "--outer", "DevicePacket"])
    captured = capsys.readouterr()

    assert rc == 2
    assert "EXECUTED_MARKER_SHOULD_NOT_APPEAR" not in captured.out
    assert "EXECUTED_MARKER_SHOULD_NOT_APPEAR" not in captured.err


def test_cli_json_output_and_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    approved = _write_definition_tree(tmp_path / "approved")
    description_a = _generate_description(tmp_path / "gen-a", _approved_generator(tmp_path))

    rc_match = audit.main(
        [
            "verify",
            str(description_a),
            "--approved",
            str(approved),
            "--outer",
            "DevicePacket",
            "--format",
            "json",
        ]
    )
    output = capsys.readouterr().out
    assert rc_match == 0
    payload = json.loads(output)
    assert payload["verdict"] == "MATCH"
    assert payload["format_version"] == audit.REPORT_FORMAT_VERSION

    variant_dir = tmp_path / "variant"
    variant_dir.mkdir()
    (variant_dir / "sensor_v2.cs").write_text(SENSOR_V2, encoding="utf-8")
    description_b = _generate_description(tmp_path / "gen-b", _swapped_generator(tmp_path))

    rc_mismatch = audit.main(
        [
            "verify",
            str(description_b),
            "--approved",
            str(approved),
            "--outer",
            "DevicePacket",
            "--format",
            "json",
        ]
    )
    assert rc_mismatch == 2
    mismatch_payload = json.loads(capsys.readouterr().out)
    assert mismatch_payload["verdict"] == "MISMATCH"

    rc_error = audit.main(
        [
            "verify",
            str(description_a),
            "--approved",
            str(tmp_path / "does-not-exist"),
        ]
    )
    assert rc_error == 1
    assert "错误" in capsys.readouterr().err


def test_text_report_contains_chinese_summary_and_structure_names(tmp_path: Path) -> None:
    approved = _write_definition_tree(tmp_path / "approved")
    description = _generate_description(tmp_path / "gen-a", _approved_generator(tmp_path))
    report = audit.run_verify(description, approved, outers=["DevicePacket"])

    text = audit.render_text(report)
    assert "核对结论: MATCH" in text
    assert "DevicePacket" in text
    assert "SensorReading" in text
    assert "sensor/sensor.cs" in text
    assert "frame_t" in text
