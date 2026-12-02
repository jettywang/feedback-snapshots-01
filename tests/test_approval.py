"""Acceptance checks for approval facts across deployment destinations.

The scenario from the task: two local destination doubles run the same wheel
through the same ``WheelDestination`` protocol and report the same manifest
(identical ``RecordEntry`` values), but one really lands bytes on disk while
the other only saves a plan.  The audit must compare the approval conclusions
and expose item-by-item, re-checkable evidence -- a shared RECORD/manifest is
not enough for equal approval.
"""

import hashlib
import io
import json
import os
import stat
from pathlib import Path

import pytest
from installer import install
from installer.approval import (
    ApprovalAuditor,
    ApprovalStatus,
    DecisionStatus,
    FilesystemLandingInspector,
    LandingCheck,
    LandingState,
    PlanDestination,
    audit_install,
    compare_reports,
)
from installer.destinations import SchemeDictionaryDestination, WheelDestination
from installer.records import Hash, RecordEntry
from installer.scripts import Script
from installer.sources import WheelFile
from installer.utils import SCHEME_NAMES, construct_record_file

INTERPRETER = "/my/python"
SCRIPT_KIND = "posix"


# ---------------------------------------------------------------------------
# Helpers / fixtures
# ---------------------------------------------------------------------------


@pytest.fixture()
def scheme_roots(tmp_path):
    root = tmp_path / "schemes"
    scheme_dict = {scheme: str(root / scheme) for scheme in SCHEME_NAMES}
    for scheme_path in scheme_dict.values():
        Path(scheme_path).mkdir(parents=True, exist_ok=True)
    return root, scheme_dict


def make_disk_destination(scheme_dict):
    return SchemeDictionaryDestination(
        scheme_dict,
        INTERPRETER,
        SCRIPT_KIND,
        hash_algorithm="sha256",
    )


def reported_signature(report):
    """Map target key -> the exact reported RecordEntry signature."""

    return {
        item.target.key: (
            item.reported.path,
            str(item.reported.hash_) if item.reported.hash_ is not None else None,
            item.reported.size,
        )
        for item in report.items
    }


def sha256_b64(data: bytes) -> tuple[str, int]:
    digest = hashlib.sha256(data).digest()
    import base64

    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("="), len(data)


# ---------------------------------------------------------------------------
# The required two-double comparison
# ---------------------------------------------------------------------------


class TestTwoBackendComparison:
    def test_same_manifest_but_different_landing_and_approval(
        self, fancy_wheel, tmp_path, scheme_roots
    ):
        disk_root, scheme_dict = scheme_roots
        disk_destination = make_disk_destination(scheme_dict)
        plan_destination = PlanDestination(
            interpreter=INTERPRETER, script_kind=SCRIPT_KIND
        )

        metadata = {"INSTALLER": b"installer-approval-acceptance\n"}

        with WheelFile.open(fancy_wheel) as source:
            disk_report = audit_install(
                source,
                disk_destination,
                metadata,
                inspector=FilesystemLandingInspector(scheme_dict),
                backend_name="disk",
            )

        with WheelFile.open(fancy_wheel) as source:
            plan_report = audit_install(
                source,
                plan_destination,
                metadata,
                backend_name="plan",
            )

        comparison = compare_reports([disk_report, plan_report])

        # --- The two doubles output the same manifest -----------------------
        assert comparison.manifest_identical is True
        assert disk_report.manifest_digest == plan_report.manifest_digest
        assert reported_signature(disk_report) == reported_signature(plan_report)
        assert len(disk_report.items) == len(plan_report.items) == 11
        target_keys = {item.target.key for item in disk_report.items}
        assert {("scripts", "fancy"), ("scripts", "fancy-gui")} <= target_keys
        assert ("purelib", "fancy/__init__.py") in target_keys
        assert ("data", "fancy/data.py") in target_keys
        assert ("purelib", "fancy-1.0.0.dist-info/RECORD") in target_keys

        # --- Real disk backend: every reported write fact is proven ---------
        assert disk_report.decision.is_approved is True
        assert disk_report.decision.status.value == "approved"
        assert disk_report.decision.approved == len(disk_report.items)
        assert all(
            item.verdict is ApprovalStatus.APPROVED for item in disk_report.items
        )
        assert all(
            item.landing.state is LandingState.VERIFIED for item in disk_report.items
        )
        for item in disk_report.items:
            if item.reported is not None and item.reported.hash_ is not None:
                assert item.landing.observed_hash == item.reported.hash_.value
                assert item.landing.observed_size == item.reported.size
                assert item.reasons and "matched" in item.reasons[0]

        # The disk double really landed the bytes the audit read back.
        init_file = disk_root / "purelib" / "fancy" / "__init__.py"
        assert init_file.is_file()
        assert "I'm fancy." in init_file.read_text()
        record_file = disk_root / "purelib" / "fancy-1.0.0.dist-info" / "RECORD"
        assert record_file.is_file()
        record_text = record_file.read_text()
        assert "fancy/__init__.py,sha256=" in record_text
        script_file = disk_root / "scripts" / "fancy"
        assert script_file.is_file()
        assert stat.S_IXUSR & script_file.stat().st_mode

        # --- Plan backend: identical reports, no landing proof --------------
        assert plan_report.decision.status.value == "pending"
        assert plan_report.decision.approved == 0
        assert plan_report.decision.withheld == len(plan_report.items)
        assert all(
            item.verdict is ApprovalStatus.WITHHELD for item in plan_report.items
        )
        assert all(
            item.landing.state is LandingState.UNKNOWN for item in plan_report.items
        )
        disk_init = next(
            item
            for item in disk_report.items
            if item.target.key == ("purelib", "fancy/__init__.py")
        )
        plan_init = next(
            item
            for item in plan_report.items
            if item.target.key == ("purelib", "fancy/__init__.py")
        )
        assert plan_init.reported is not None
        assert plan_init.reported.hash_ == disk_init.reported.hash_
        assert (
            "plan-only" in plan_init.reasons[0] or "not proven" in plan_init.reasons[0]
        )

        # The plan double saved the same ten write calls as a plan...
        assert len(plan_destination.planned_writes) == len(plan_report.items) - 1
        assert {
            write.path
            for write in plan_destination.planned_writes
            if write.kind == "script"
        } == {"fancy", "fancy-gui"}
        assert "fancy/__init__.py" in plan_destination.record_csv
        assert "fancy" in plan_destination.record_csv

        # ...but it never created anything on disk (only the wheel and the
        # disk backend's scheme tree exist inside the test temporary dir).
        assert sorted(path.name for path in tmp_path.iterdir()) == [
            "fancy-1.0.0-py2.py3-none-any.whl",
            "schemes",
        ]
        assert not (tmp_path / "plan-storage").exists()

        # --- The comparison carries item-by-item reviewable evidence --------
        comparison_dict = comparison.to_dict()
        assert comparison_dict["manifest_identical"] is True
        assert set(comparison_dict["decisions"]) == {"disk", "plan"}
        disk_decision = comparison_dict["decisions"]["disk"]
        plan_decision = comparison_dict["decisions"]["plan"]
        assert disk_decision["status"] == "approved"
        assert plan_decision["status"] == "pending"
        matrix = {
            (item["target"]["scheme"], item["target"]["path"]): item
            for item in comparison_dict["items"]
        }
        init_row = matrix[("purelib", "fancy/__init__.py")]
        assert init_row["verdicts"] == {"disk": "approved", "plan": "withheld"}
        assert init_row["landing_states"] == {"disk": "verified", "plan": "unknown"}
        assert (
            init_row["reported"]["disk"]["hash"] == init_row["reported"]["plan"]["hash"]
        )

        # Every artifact is JSON-serializable for later review/audit trails.
        json.loads(disk_report.to_json())
        json.loads(plan_report.to_json())
        json.loads(comparison.to_json())
        rendered = comparison.render_text()
        assert "Manifest identical: True" in rendered
        assert "disk" in rendered and "plan" in rendered

    def test_corrupted_landing_is_rejected_item_by_item(
        self, fancy_wheel, scheme_roots
    ):
        disk_root, scheme_dict = scheme_roots
        auditor = ApprovalAuditor(
            make_disk_destination(scheme_dict),
            inspector=FilesystemLandingInspector(scheme_dict),
            backend_name="disk-corrupt",
        )

        with WheelFile.open(fancy_wheel) as source:
            install(source, auditor.destination, {})

        # Simulate a backend/report disagreement: one landed file is altered
        # after the interface reported its hash.
        init_file = disk_root / "purelib" / "fancy" / "__init__.py"
        init_file.write_bytes(b"this is not the installed package contents")

        report = auditor.build_report()
        corrupted = next(
            item
            for item in report.items
            if item.target.key == ("purelib", "fancy/__init__.py")
        )
        assert corrupted.verdict is ApprovalStatus.REJECTED
        assert corrupted.landing.state is LandingState.MISMATCH
        assert "hash mismatch" in corrupted.landing.detail
        assert corrupted.landing.observed_hash is not None

        assert report.decision.status.value == "denied"
        assert report.decision.rejected == 1
        assert report.decision.approved == len(report.items) - 1

        # The untouched targets keep their proven approval.
        other = next(
            item
            for item in report.items
            if item.target.key == ("purelib", "fancy/__main__.py")
        )
        assert other.verdict is ApprovalStatus.APPROVED
        assert other.landing.state is LandingState.VERIFIED

    def test_compare_detects_different_manifests(
        self, fancy_wheel, another_fancy_wheel
    ):
        plan_fancy = PlanDestination(interpreter=INTERPRETER, script_kind=SCRIPT_KIND)
        plan_another = PlanDestination(interpreter=INTERPRETER, script_kind=SCRIPT_KIND)

        with WheelFile.open(fancy_wheel) as source:
            report_fancy = audit_install(
                source, plan_fancy, {}, backend_name="fancy-plan"
            )
        with WheelFile.open(another_fancy_wheel) as source:
            report_another = audit_install(
                source, plan_another, {}, backend_name="another-plan"
            )

        comparison = compare_reports([report_fancy, report_another])
        assert comparison.manifest_identical is False
        assert report_fancy.manifest_digest != report_another.manifest_digest
        fancy_keys = {item.target.key for item in report_fancy.items}
        another_keys = {item.target.key for item in report_another.items}
        assert ("purelib", "fancy/__init__.py") in fancy_keys
        assert ("purelib", "another_fancy/__init__.py") in another_keys

    def test_compare_requires_reports(self):
        with pytest.raises(ValueError, match="at least one"):
            compare_reports([])


# ---------------------------------------------------------------------------
# Landing inspector unit checks
# ---------------------------------------------------------------------------


class TestFilesystemLandingInspector:
    def test_verified_when_hash_and_size_match(self, tmp_path):
        data = b"hello landing"
        digest, size = sha256_b64(data)
        target = tmp_path / "pkg" / "mod.py"
        target.parent.mkdir(parents=True)
        target.write_bytes(data)

        inspector = FilesystemLandingInspector({"purelib": tmp_path})
        check = inspector.inspect_landing(
            "purelib",
            "pkg/mod.py",
            RecordEntry("pkg/mod.py", Hash("sha256", digest), size),
        )
        assert check.state is LandingState.VERIFIED
        assert check.observed_size == size
        assert check.observed_hash == digest

    def test_missing_target(self, tmp_path):
        inspector = FilesystemLandingInspector({"purelib": tmp_path})
        check = inspector.inspect_landing(
            "purelib",
            "missing.py",
            RecordEntry("missing.py", Hash("sha256", "x"), 1),
        )
        assert check.state is LandingState.MISSING
        assert "no regular file" in check.detail

    def test_mismatched_contents(self, tmp_path):
        target = tmp_path / "mod.py"
        target.write_bytes(b"actual bytes")
        claimed_digest, claimed_size = sha256_b64(b"different bytes")

        inspector = FilesystemLandingInspector({"purelib": tmp_path})
        check = inspector.inspect_landing(
            "purelib",
            "mod.py",
            RecordEntry("mod.py", Hash("sha256", claimed_digest), claimed_size),
        )
        assert check.state is LandingState.MISMATCH
        assert "hash mismatch" in check.detail
        assert check.observed_size == len(b"actual bytes")

    def test_size_mismatch_without_hash(self, tmp_path):
        target = tmp_path / "mod.py"
        target.write_bytes(b"abcdef")
        inspector = FilesystemLandingInspector({"purelib": tmp_path})
        check = inspector.inspect_landing(
            "purelib", "mod.py", RecordEntry("mod.py", None, 3)
        )
        assert check.state is LandingState.MISMATCH
        assert "size mismatch" in check.detail

    def test_path_traversal_is_refused(self, tmp_path):
        inspector = FilesystemLandingInspector({"purelib": tmp_path / "lib"})
        check = inspector.inspect_landing(
            "purelib",
            "../escape.txt",
            RecordEntry("../escape.txt", None, None),
        )
        assert check.state is LandingState.MISMATCH
        assert "outside" in check.detail

    def test_unknown_scheme_root(self, tmp_path):
        inspector = FilesystemLandingInspector({"purelib": tmp_path})
        check = inspector.inspect_landing(
            "scripts", "tool", RecordEntry("tool", None, None)
        )
        assert check.state is LandingState.UNKNOWN
        assert "no scheme root" in check.detail


# ---------------------------------------------------------------------------
# Plan destination protocol behavior
# ---------------------------------------------------------------------------


class TestPlanDestination:
    def test_write_file_reports_matching_record_and_saves_plan(self):
        destination = PlanDestination(interpreter=INTERPRETER)
        data = b"print('plan')\n"
        record = destination.write_file(
            "purelib", "pkg/mod.py", io.BytesIO(data), False
        )

        digest, size = sha256_b64(data)
        assert record.path == "pkg/mod.py"
        assert record.hash_ == Hash("sha256", digest)
        assert record.size == size
        assert len(destination.planned_writes) == 1
        planned = destination.planned_writes[0]
        assert planned.kind == "file"
        assert planned.scheme == "purelib"
        assert planned.record == record

    def test_scripts_scheme_applies_shebang_like_fs_destination(self):
        destination = PlanDestination(interpreter="/custom/python")
        record = destination.write_file(
            "scripts", "tool", io.BytesIO(b"#!python\nprint(1)\n"), True
        )
        expected = b"#!/custom/python\nprint(1)\n"
        digest, size = sha256_b64(expected)
        assert record.hash_ == Hash("sha256", digest)
        assert record.size == size

    def test_write_script_matches_generated_launcher(self):
        destination = PlanDestination(interpreter=INTERPRETER, script_kind=SCRIPT_KIND)
        record = destination.write_script("entry", "pkg.mod", "main", "console")
        script_name, data = Script("entry", "pkg.mod", "main", "console").generate(
            INTERPRETER, SCRIPT_KIND
        )
        digest, size = sha256_b64(data)
        assert record.path == script_name == "entry"
        assert record.hash_ == Hash("sha256", digest)
        assert record.size == size
        assert destination.planned_writes[0].kind == "script"

    def test_finalize_stores_record_csv_and_landing_is_unknown(self):
        destination = PlanDestination()
        record = destination.write_file(
            "purelib", "pkg/__init__.py", io.BytesIO(b""), False
        )
        destination.finalize_installation(
            "purelib",
            "pkg-1.0.dist-info/RECORD",
            [
                ("purelib", record),
                ("purelib", RecordEntry("pkg-1.0.dist-info/RECORD", None, None)),
            ],
        )
        assert destination.record_file == (
            "purelib",
            "pkg-1.0.dist-info/RECORD",
        )
        assert "pkg/__init__.py" in destination.record_csv
        check = destination.inspect_landing("purelib", "pkg/__init__.py", record)
        assert check.state is LandingState.UNKNOWN
        assert "plan" in check.detail.lower()
        assert (
            destination.plan_to_dict()["writes"][0]["record"]["path"]
            == "pkg/__init__.py"
        )


# ---------------------------------------------------------------------------
# The protocol stays implementable by an arbitrary deployer backend
# ---------------------------------------------------------------------------


class InMemoryLandingDestination(WheelDestination):
    """A deployer-defined backend: bytes live in an in-memory store."""

    def __init__(self):
        self.storage: dict[tuple[str, str], bytes] = {}
        self.records: list[tuple[str, RecordEntry]] = []

    def write_file(self, scheme, path, stream, is_executable):
        data = stream.read()
        digest, size = sha256_b64(data)
        record = RecordEntry(os.fspath(path), Hash("sha256", digest), size)
        self.storage[(str(scheme), record.path)] = data
        return record

    def write_script(self, name, module, attr, section):
        script_name, data = Script(name, module, attr, section).generate(
            INTERPRETER, SCRIPT_KIND
        )
        digest, size = sha256_b64(data)
        record = RecordEntry(script_name, Hash("sha256", digest), size)
        self.storage[("scripts", script_name)] = data
        return record

    def finalize_installation(self, scheme, record_file_path, records):
        record_list = list(records)
        self.records = [(str(s), r) for s, r in record_list]
        record_stream = construct_record_file(record_list)
        try:
            # A real backend lands the final RECORD as part of finalization.
            self.storage[(str(scheme), record_file_path)] = record_stream.read()
        finally:
            record_stream.close()

    def inspect_landing(self, scheme, path, record):
        data = self.storage.get((str(scheme), path))
        if data is None:
            return LandingCheck(LandingState.MISSING, "not in backend storage")
        digest, size = sha256_b64(data)
        if record.hash_ is not None and record.hash_.value != digest:
            return LandingCheck(LandingState.MISMATCH, "hash mismatch", size, digest)
        return LandingCheck(
            LandingState.VERIFIED, f"in-memory store matches {path}", size, digest
        )


class TestCustomDeployerProtocol:
    def test_arbitrary_destination_gets_full_approval(self, fancy_wheel):
        destination = InMemoryLandingDestination()
        with WheelFile.open(fancy_wheel) as source:
            report = audit_install(
                source, destination, {}, backend_name="in-memory-deployer"
            )

        assert report.inspector == "InMemoryLandingDestination"
        assert report.decision.status is DecisionStatus.APPROVED
        assert all(item.verdict is ApprovalStatus.APPROVED for item in report.items)
        assert len(destination.storage) >= 10

    def test_destination_without_inspector_is_withheld(self, fancy_wheel):
        class NoInspectorDestination(WheelDestination):
            """Deployer backend that reports writes but exposes no proof."""

            def __init__(self):
                self._plan = PlanDestination(interpreter=INTERPRETER)

            def write_file(self, scheme, path, stream, is_executable):
                return self._plan.write_file(scheme, path, stream, is_executable)

            def write_script(self, name, module, attr, section):
                return self._plan.write_script(name, module, attr, section)

            def finalize_installation(self, scheme, record_file_path, records):
                self._plan.finalize_installation(scheme, record_file_path, records)

        destination = NoInspectorDestination()
        with WheelFile.open(fancy_wheel) as source:
            report = audit_install(source, destination, {}, backend_name="blind")

        assert report.inspector == "none"
        assert report.decision.status.value == "pending"
        assert all(item.verdict is ApprovalStatus.WITHHELD for item in report.items)
        assert all(
            item.landing.state is LandingState.NOT_INSPECTED for item in report.items
        )
