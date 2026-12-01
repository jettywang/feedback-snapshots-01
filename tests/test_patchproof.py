"""Tests for installer.patchproof: patch coverage proof and cleanup reconciliation."""

import base64
import hashlib
import json
import os
import sys
import zipfile
from pathlib import Path

import pytest
from installer import install
from installer.destinations import SchemeDictionaryDestination
from installer.patchproof import (
    CoverageStatus,
    LegacyClassification,
    ObjectKind,
    apply_patch_with_proof,
    archive_records,
    audit_coverage,
    discover_records,
    plan_patch_objects,
)
from installer.patchproof import (
    main as patchproof_main,
)
from installer.scripts import Script
from installer.sources import WheelFile
from installer.utils import SCHEME_NAMES

# ---------------------------------------------------------------------------
# Fixtures / builders
# ---------------------------------------------------------------------------


def b64_sha256(data: bytes) -> str:
    """RECORD-style urlsafe-base64 SHA-256 without padding."""
    digest = hashlib.sha256(data).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def build_wheel(
    path: Path,
    *,
    distribution: str,
    version: str,
    files: dict[str, bytes],
    entry_points: str | None = None,
    root_is_purelib: bool = True,
) -> Path:
    """Build a wheel with a correct RECORD covering every member."""
    dist_info = f"{distribution}-{version}.dist-info"
    members = dict(files)
    members[f"{dist_info}/WHEEL"] = (
        "Wheel-Version: 1.0\n"
        "Generator: patchproof-tests\n"
        f"Root-Is-Purelib: {'true' if root_is_purelib else 'false'}\n"
        "Tag: py3-none-any\n"
    ).encode()
    members[f"{dist_info}/METADATA"] = (
        "Metadata-Version: 2.1\n"
        f"Name: {distribution}\n"
        f"Version: {version}\n"
        "Summary: patch coverage proof fixture\n"
    ).encode()
    members[f"{dist_info}/top_level.txt"] = f"{distribution}\n".encode()
    if entry_points is not None:
        members[f"{dist_info}/entry_points.txt"] = entry_points.encode()

    record_rows = [
        f"{name},sha256={b64_sha256(data)},{len(data)}"
        for name, data in sorted(members.items())
    ]
    record_rows.append(f"{dist_info}/RECORD,,")
    members[f"{dist_info}/RECORD"] = ("\n".join(record_rows) + "\n").encode()

    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    return path


OLD_INIT = b'__version__ = "1.0.0"\n'
OLD_CORE = b'MARKER = "old-approved-core-1.0"\n\n\ndef main():\n    return "old"\n'
OLD_LEGACY = b'def run_old():\n    return "legacy-1.0"\n'

NEW_INIT = b'__version__ = "1.1.0"\n'
NEW_CORE = b'MARKER = "approved-core-1.1-fixed"\n\n\ndef main():\n    return "fixed"\n'
NEW_HOTFIX = b'def verify():\n    return "hotfix-1.1"\n'
SCRIPTS_MEMBER = b"#!python\nprint('scripts-scheme member')\n"

OLD_ENTRY_POINTS = """\
[console_scripts]
hotpatch = hotpatch.core:main
hotpatch-old = hotpatch.legacy:run_old
"""

NEW_ENTRY_POINTS = """\
[console_scripts]
hotpatch = hotpatch.core:main
hotpatch-check = hotpatch.hotfix:verify
"""


@pytest.fixture
def old_wheel(tmp_path: Path) -> Path:
    return build_wheel(
        tmp_path / "wheels" / "hotpatch-1.0.0-py3-none-any.whl",
        distribution="hotpatch",
        version="1.0.0",
        files={
            "hotpatch/__init__.py": OLD_INIT,
            "hotpatch/core.py": OLD_CORE,
            "hotpatch/legacy.py": OLD_LEGACY,
        },
        entry_points=OLD_ENTRY_POINTS,
    )


@pytest.fixture
def new_wheel(tmp_path: Path) -> Path:
    return build_wheel(
        tmp_path / "wheels" / "hotpatch-1.1.0-py3-none-any.whl",
        distribution="hotpatch",
        version="1.1.0",
        files={
            "hotpatch/__init__.py": NEW_INIT,
            "hotpatch/core.py": NEW_CORE,
            "hotpatch/hotfix.py": NEW_HOTFIX,
            "hotpatch-1.1.0.data/scripts/hotpatch_tool.py": SCRIPTS_MEMBER,
        },
        entry_points=NEW_ENTRY_POINTS,
    )


@pytest.fixture
def deployment_layout(tmp_path: Path) -> tuple[Path, dict[str, str]]:
    root = tmp_path / "deploy"
    scheme_dict = {scheme: str(root / scheme) for scheme in SCHEME_NAMES}
    return root, scheme_dict


def install_wheel(
    wheel: Path, scheme_dict: dict[str, str], *, overwrite: bool = False
) -> None:
    with WheelFile.open(wheel) as source:
        destination = SchemeDictionaryDestination(
            scheme_dict,
            interpreter=sys.executable,
            script_kind="posix",
            bytecode_optimization_levels=(),
            overwrite_existing=overwrite,
        )
        install(source=source, destination=destination, additional_metadata={})


def add_stray_files(root: Path, scheme_dict: dict[str, str]) -> None:
    unknown_member = Path(scheme_dict["purelib"]) / "hotpatch" / "unclaimed_legacy.txt"
    unknown_member.parent.mkdir(parents=True, exist_ok=True)
    unknown_member.write_text("unexplained leftover, no record\n", encoding="utf-8")

    unknown_script = Path(scheme_dict["scripts"]) / "hotpatch-manual"
    unknown_script.parent.mkdir(parents=True, exist_ok=True)
    unknown_script.write_text("#!/bin/sh\necho manual legacy\n", encoding="utf-8")
    unknown_script.chmod(0o755)


# ---------------------------------------------------------------------------
# Planning
# ---------------------------------------------------------------------------


class TestPlanPatchObjects:
    def test_plan_covers_members_scripts_record(
        self, new_wheel: Path, deployment_layout
    ):
        _root, scheme_dict = deployment_layout
        interpreter = "/opt/deploy/bin/python3.12"
        with WheelFile.open(new_wheel) as source:
            plan = plan_patch_objects(
                source,
                scheme_dict,
                interpreter=interpreter,
                script_kind="posix",
            )

        by_key = {(obj.kind, obj.scheme, obj.path): obj for obj in plan}

        core = by_key[(ObjectKind.COPIED_MEMBER, "purelib", "hotpatch/core.py")]
        assert core.expected_sha256 == hashlib.sha256(NEW_CORE).hexdigest()
        assert core.expected_size == len(NEW_CORE)
        assert core.is_executable is False
        assert "wheel-member:purelib:hotpatch/core.py" in core.origin

        init = by_key[(ObjectKind.COPIED_MEMBER, "purelib", "hotpatch/__init__.py")]
        assert init.expected_sha256 == hashlib.sha256(NEW_INIT).hexdigest()

        tool = by_key[(ObjectKind.COPIED_MEMBER, "scripts", "hotpatch_tool.py")]
        expected_tool = (
            f"#!{interpreter}\n".encode() + b"print('scripts-scheme member')\n"
        )
        assert tool.expected_sha256 == hashlib.sha256(expected_tool).hexdigest()

        check_script = by_key[
            (ObjectKind.GENERATED_SCRIPT, "scripts", "hotpatch-check")
        ]
        expected_name, expected_data = Script(
            "hotpatch-check", "hotpatch.hotfix", "verify", "console"
        ).generate(interpreter, "posix")
        assert check_script.path == expected_name == "hotpatch-check"
        assert check_script.expected_sha256 == hashlib.sha256(expected_data).hexdigest()
        assert check_script.expected_size == len(expected_data)
        assert check_script.is_executable is True
        assert expected_data.startswith(f"#!{interpreter}\n".encode())
        assert b"from hotpatch.hotfix import verify" in expected_data

        main_script = by_key[(ObjectKind.GENERATED_SCRIPT, "scripts", "hotpatch")]
        assert main_script.kind is ObjectKind.GENERATED_SCRIPT

        records = [obj for obj in plan if obj.kind is ObjectKind.RECORD]
        assert len(records) == 1
        assert records[0].path == "hotpatch-1.1.0.dist-info/RECORD"
        assert records[0].scheme == "purelib"

        assert all(len(obj.expected_sha256) == 64 for obj in plan)
        # Sorted by (scheme, path) for stable reports.
        keys = [(obj.scheme, obj.path) for obj in plan]
        assert keys == sorted(keys)

    def test_plan_without_explicit_interpreter_uses_current(
        self, new_wheel: Path, deployment_layout
    ):
        _root, scheme_dict = deployment_layout
        with WheelFile.open(new_wheel) as source:
            plan = plan_patch_objects(source, scheme_dict, script_kind="posix")
        script = next(
            obj
            for obj in plan
            if obj.kind is ObjectKind.GENERATED_SCRIPT and obj.path == "hotpatch"
        )
        _name, expected = Script(
            "hotpatch", "hotpatch.core", "main", "console"
        ).generate(sys.executable, "posix")
        assert script.expected_sha256 == hashlib.sha256(expected).hexdigest()


# ---------------------------------------------------------------------------
# Read-only audit against a partially stale deployment
# ---------------------------------------------------------------------------


class TestAuditCoverage:
    def test_pre_fix_audit_marks_gaps_and_legacy(
        self, old_wheel: Path, new_wheel: Path, deployment_layout
    ):
        root, scheme_dict = deployment_layout
        install_wheel(old_wheel, scheme_dict)
        add_stray_files(root, scheme_dict)

        report = audit_coverage(
            new_wheel,
            scheme_dict,
            interpreter=sys.executable,
            script_kind="posix",
            deployment_root=root,
        )

        items = {
            (item.planned.scheme, item.planned.path): item for item in report.items
        }

        core = items[("purelib", "hotpatch/core.py")]
        assert core.status is CoverageStatus.STALE
        assert core.actual_sha256 == hashlib.sha256(OLD_CORE).hexdigest()

        init = items[("purelib", "hotpatch/__init__.py")]
        assert init.status is CoverageStatus.STALE
        assert init.actual_sha256 == hashlib.sha256(OLD_INIT).hexdigest()

        assert items[("purelib", "hotpatch/hotfix.py")].status is CoverageStatus.MISSING
        assert items[("scripts", "hotpatch-check")].status is CoverageStatus.MISSING
        assert (
            items[("purelib", "hotpatch-1.1.0.dist-info/RECORD")].status
            is CoverageStatus.MISSING
        )
        assert (
            items[("purelib", "hotpatch-1.1.0.dist-info/METADATA")].status
            is CoverageStatus.MISSING
        )

        # The unchanged entry-point declaration generates identical launcher bytes.
        main_script = items[("scripts", "hotpatch")]
        assert main_script.status is CoverageStatus.COVERED
        _name, expected_wrapper = Script(
            "hotpatch", "hotpatch.core", "main", "console"
        ).generate(sys.executable, "posix")
        assert main_script.actual_sha256 == hashlib.sha256(expected_wrapper).hexdigest()

        legacy = {entry.rel_path: entry for entry in report.legacy}
        assert "scripts/hotpatch-old" in legacy
        by_path = {str(entry.path): entry for entry in report.legacy}
        old_script = by_path[str(Path(scheme_dict["scripts"]) / "hotpatch-old")]
        assert old_script.classification is LegacyClassification.SUPERSEDED_RECORD
        assert old_script.cleanup_recommended is True
        assert old_script.attribution == "record:hotpatch-1.0.0.dist-info/RECORD"
        assert old_script.record_ref == "hotpatch-1.0.0.dist-info/RECORD"

        old_module = by_path[
            str(Path(scheme_dict["purelib"]) / "hotpatch" / "legacy.py")
        ]
        assert old_module.classification is LegacyClassification.SUPERSEDED_RECORD
        assert old_module.attribution.startswith(
            "record:hotpatch-1.0.0.dist-info/RECORD"
        )

        old_record = by_path[
            str(Path(scheme_dict["purelib"]) / "hotpatch-1.0.0.dist-info" / "RECORD")
        ]
        assert old_record.classification is LegacyClassification.SUPERSEDED_RECORD

        unknown_member = by_path[
            str(Path(scheme_dict["purelib"]) / "hotpatch" / "unclaimed_legacy.txt")
        ]
        assert unknown_member.classification is LegacyClassification.UNCLAIMED
        assert unknown_member.attribution == "unknown"
        assert unknown_member.record_ref is None
        assert unknown_member.cleanup_recommended is True

        unknown_script = by_path[str(Path(scheme_dict["scripts"]) / "hotpatch-manual")]
        assert unknown_script.classification is LegacyClassification.UNCLAIMED
        assert unknown_script.attribution == "unknown"

        # The unknown files must never be attributed to the new package.
        for entry in report.legacy:
            if entry.classification is LegacyClassification.UNCLAIMED:
                assert "hotpatch-1.1.0" not in entry.attribution
                assert entry.attribution == "unknown"

        assert report.fix.distribution == "hotpatch"
        assert report.fix.version == "1.1.0"
        assert report.fix.sha256 is not None and len(report.fix.sha256) == 64

        record_refs = {info.ref for info in report.records}
        assert "hotpatch-1.0.0.dist-info/RECORD" in record_refs
        old_info = next(info for info in report.records if info.version == "1.0.0")
        assert old_info.distribution == "hotpatch"
        assert len(old_info.entries) >= 6

        summary = report.summary
        assert summary["planned"] == len(report.items)
        assert summary["stale"] >= 2
        assert summary["missing"] >= 4
        assert summary["cleanup_candidates"] >= 4
        assert summary["unclaimed"] == 2
        assert summary["superseded"] >= 3
        assert 0.0 <= summary["coverage_ratio"] <= 1.0

        text = report.render_text()
        assert "[STALE" in text
        assert "[MISSING" in text
        assert "[COVERED" in text
        assert "Entries pending cleanup" in text
        markdown = report.render_markdown()
        assert "## Approved object coverage" in markdown
        assert "superseded-record" in markdown
        assert "unclaimed" in markdown

        json_document = json.loads(report.to_json())
        assert json_document["schema"] == "installer.patchproof/1"
        assert json_document["fix"]["filename"].endswith(
            "hotpatch-1.1.0-py3-none-any.whl"
        )

    def test_bytecode_cache_is_recognized_not_unclaimed(
        self, new_wheel: Path, deployment_layout
    ):
        root, scheme_dict = deployment_layout
        pycache = Path(scheme_dict["purelib"]) / "hotpatch" / "__pycache__"
        pycache.mkdir(parents=True)
        pyc = pycache / "core.cpython-312.pyc"
        pyc.write_bytes(b"\x00\x00\x00\x00bytecode")

        report = audit_coverage(
            new_wheel,
            scheme_dict,
            interpreter=sys.executable,
            script_kind="posix",
            deployment_root=root,
        )
        entry = next(item for item in report.legacy if item.path == pyc)
        assert entry.classification is LegacyClassification.BYTECODE_CACHE
        assert entry.cleanup_recommended is False
        assert entry.attribution == "installer-bytecode"

    def test_other_distribution_records_are_external(
        self, new_wheel: Path, deployment_layout
    ):
        root, scheme_dict = deployment_layout
        other_pkg = Path(scheme_dict["purelib"]) / "otherpkg"
        other_pkg.mkdir(parents=True)
        other_file = other_pkg / "__init__.py"
        other_file.write_text("# unrelated package\n", encoding="utf-8")
        other_di = Path(scheme_dict["purelib"]) / "other-9.9.dist-info"
        other_di.mkdir()
        (other_di / "RECORD").write_text(
            f"otherpkg/__init__.py,sha256={b64_sha256(other_file.read_bytes())},"
            f"{other_file.stat().st_size}\n"
            "other-9.9.dist-info/RECORD,,\n",
            encoding="utf-8",
        )

        report = audit_coverage(
            new_wheel,
            scheme_dict,
            interpreter=sys.executable,
            script_kind="posix",
            deployment_root=root,
        )
        entry = next(item for item in report.legacy if item.path == other_file)
        assert entry.classification is LegacyClassification.EXTERNAL_RECORD
        assert entry.cleanup_recommended is False
        assert entry.attribution == "record:other-9.9.dist-info/RECORD"

    def test_malformed_record_rows_are_reported_not_fatal(
        self, new_wheel: Path, deployment_layout
    ):
        _root, scheme_dict = deployment_layout
        bad_di = Path(scheme_dict["purelib"]) / "broken-0.1.dist-info"
        bad_di.mkdir(parents=True)
        (bad_di / "RECORD").write_text(
            "only-two,elements\nbroken-0.1.dist-info/RECORD,,\n",
            encoding="utf-8",
        )
        infos = discover_records(scheme_dict)
        broken = next(info for info in infos if info.distribution == "broken")
        assert broken.parse_errors
        assert any("expected 3 elements" in error for error in broken.parse_errors)


# ---------------------------------------------------------------------------
# Apply flow: real replacement + proof artifacts + record preservation
# ---------------------------------------------------------------------------


class TestApplyWithProof:
    def test_complete_replacement_marks_all_covered_and_cleanup(
        self, old_wheel: Path, new_wheel: Path, deployment_layout, tmp_path: Path
    ):
        root, scheme_dict = deployment_layout
        install_wheel(old_wheel, scheme_dict)
        add_stray_files(root, scheme_dict)

        proof_dir = tmp_path / "proof"
        report = apply_patch_with_proof(
            new_wheel,
            scheme_dict,
            proof_dir=proof_dir,
            interpreter=sys.executable,
            script_kind="posix",
            deployment_root=root,
        )

        assert report.is_fully_covered
        assert report.summary["stale"] == 0
        assert report.summary["missing"] == 0
        assert report.summary["covered"] == report.summary["planned"]

        # The approved bytes really landed through the installer entry.
        assert (
            Path(scheme_dict["purelib"]) / "hotpatch" / "core.py"
        ).read_bytes() == NEW_CORE
        assert (
            Path(scheme_dict["purelib"]) / "hotpatch" / "hotfix.py"
        ).read_bytes() == NEW_HOTFIX
        check_script = Path(scheme_dict["scripts"]) / "hotpatch-check"
        _name, expected_check = Script(
            "hotpatch-check", "hotpatch.hotfix", "verify", "console"
        ).generate(sys.executable, "posix")
        assert check_script.read_bytes() == expected_check
        assert os.access(check_script, os.X_OK)

        # The control old script and removed module are still on disk and are
        # flagged as superseded cleanup entries with old-record provenance.
        by_path = {str(entry.path): entry for entry in report.legacy}
        old_script = by_path[str(Path(scheme_dict["scripts"]) / "hotpatch-old")]
        assert old_script.classification is LegacyClassification.SUPERSEDED_RECORD
        assert old_script.cleanup_recommended
        old_module = by_path[
            str(Path(scheme_dict["purelib"]) / "hotpatch" / "legacy.py")
        ]
        assert old_module.classification is LegacyClassification.SUPERSEDED_RECORD

        unknown_member = by_path[
            str(Path(scheme_dict["purelib"]) / "hotpatch" / "unclaimed_legacy.txt")
        ]
        assert unknown_member.classification is LegacyClassification.UNCLAIMED
        unknown_script = by_path[str(Path(scheme_dict["scripts"]) / "hotpatch-manual")]
        assert unknown_script.classification is LegacyClassification.UNCLAIMED

        # Proof artifacts are written.
        json_path = proof_dir / "coverage-report.json"
        md_path = proof_dir / "coverage-report.md"
        csv_path = proof_dir / "cleanup-entries.csv"
        assert json_path.is_file() and md_path.is_file() and csv_path.is_file()
        document = json.loads(json_path.read_text(encoding="utf-8"))
        assert document["summary"]["cleanup_candidates"] >= 4
        assert any(
            row["classification"] == "superseded-record" for row in document["cleanup"]
        )
        assert any(row["classification"] == "unclaimed" for row in document["cleanup"])

        csv_text = csv_path.read_text(encoding="utf-8")
        assert "superseded-record" in csv_text
        assert "unclaimed" in csv_text
        assert "hotpatch-old" in csv_text
        assert "unknown" in csv_text

        # Old RECORD is preserved in the archive AND remains in place for
        # continued investigation (version-bump dist-info was not removed).
        archived = proof_dir / "records" / "hotpatch-1.0.0.RECORD"
        assert archived.is_file()
        old_record_live = (
            Path(scheme_dict["purelib"]) / "hotpatch-1.0.0.dist-info" / "RECORD"
        )
        assert old_record_live.is_file()
        assert archived.read_bytes() == old_record_live.read_bytes()
        assert (proof_dir / "records" / "archive-manifest.json").is_file()
        assert (
            report.preserved[0].sha256
            == hashlib.sha256(old_record_live.read_bytes()).hexdigest()
        )
        assert report.summary["records_preserved"] == 1
        assert report.summary["records_found"] == 2  # 1.0.0 and 1.1.0 RECORDs

        markdown = md_path.read_text(encoding="utf-8")
        assert "covered" in markdown
        assert "hotpatch-old" in markdown

    def test_archive_records_filters_by_distribution(
        self, old_wheel: Path, deployment_layout, tmp_path: Path
    ):
        _root, scheme_dict = deployment_layout
        install_wheel(old_wheel, scheme_dict)
        archive_dir = tmp_path / "archive"

        preserved = archive_records(
            scheme_dict, archive_dir=archive_dir, distribution="hotpatch"
        )
        assert len(preserved) == 1
        assert preserved[0].distribution == "hotpatch"
        assert preserved[0].version == "1.0.0"
        assert (archive_dir / "hotpatch-1.0.0.RECORD").is_file()

        # Idempotent re-archive with unchanged content does not duplicate.
        again = archive_records(
            scheme_dict, archive_dir=archive_dir, distribution="hotpatch"
        )
        assert len(again) == 1
        assert (archive_dir / "hotpatch-1.0.0.RECORD").is_file()


# ---------------------------------------------------------------------------
# Same fix landing in different deployment directories
# ---------------------------------------------------------------------------


def test_same_fix_audited_against_two_deployments(
    old_wheel: Path, new_wheel: Path, tmp_path: Path
):
    reports = []
    for name in ("deploy-a", "deploy-b"):
        root = tmp_path / name
        scheme_dict = {scheme: str(root / scheme) for scheme in SCHEME_NAMES}
        install_wheel(old_wheel, scheme_dict)
        stray = Path(scheme_dict["purelib"]) / "hotpatch" / f"stray-{name}.txt"
        stray.parent.mkdir(parents=True, exist_ok=True)
        stray.write_text(f"legacy in {name}\n", encoding="utf-8")

        report = audit_coverage(
            new_wheel,
            scheme_dict,
            interpreter=sys.executable,
            script_kind="posix",
            deployment_root=root,
        )
        reports.append((name, report, stray))

    for name, report, stray in reports:
        core = next(
            item
            for item in report.items
            if (item.planned.scheme, item.planned.path)
            == ("purelib", "hotpatch/core.py")
        )
        assert core.status is CoverageStatus.STALE
        assert any(entry.path == stray for entry in report.legacy)
        assert report.deployment_root == str(tmp_path / name)

    # The two reports are independent proofs for distinct directories.
    assert reports[0][1].deployment_root != reports[1][1].deployment_root
    assert reports[0][1].fix.sha256 == reports[1][1].fix.sha256


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


class TestCli:
    def test_cli_apply_end_to_end(self, new_wheel: Path, tmp_path: Path, capsys):
        prefix = tmp_path / "cli-deploy"
        proof_dir = tmp_path / "cli-proof"
        rc = patchproof_main(
            [
                "--fix",
                str(new_wheel),
                "--prefix",
                str(prefix),
                "--apply",
                "--proof-dir",
                str(proof_dir),
                "--interpreter",
                sys.executable,
            ]
        )
        assert rc == 0
        assert (proof_dir / "coverage-report.json").is_file()
        document = json.loads((proof_dir / "coverage-report.json").read_text())
        assert document["summary"]["missing"] == 0
        assert document["summary"]["stale"] == 0
        output = capsys.readouterr().out
        assert "Patch coverage proof" in output
        assert "[COVERED" in output

    def test_cli_audit_gap_returns_one_and_writes_json(
        self, new_wheel: Path, tmp_path: Path, capsys
    ):
        prefix = tmp_path / "empty-prefix"
        json_out = tmp_path / "audit.json"
        rc = patchproof_main(
            [
                "--fix",
                str(new_wheel),
                "--prefix",
                str(prefix),
                "--interpreter",
                sys.executable,
                "--json-out",
                str(json_out),
            ]
        )
        assert rc == 1
        document = json.loads(json_out.read_text())
        assert document["summary"]["missing"] > 0
        assert "Patch coverage proof" in capsys.readouterr().out

    def test_cli_no_fail_on_gap(self, new_wheel: Path, tmp_path: Path):
        rc = patchproof_main(
            [
                "--fix",
                str(new_wheel),
                "--prefix",
                str(tmp_path / "empty-prefix-2"),
                "--interpreter",
                sys.executable,
                "--no-fail-on-gap",
                "--markdown-out",
                str(tmp_path / "audit.md"),
            ]
        )
        assert rc == 0
        assert (tmp_path / "audit.md").is_file()

    def test_cli_apply_requires_proof_dir(self, new_wheel: Path, tmp_path: Path):
        with pytest.raises(SystemExit):
            patchproof_main(
                [
                    "--fix",
                    str(new_wheel),
                    "--prefix",
                    str(tmp_path / "prefix"),
                    "--apply",
                ]
            )


class TestReportRendering:
    def test_renderers_cover_informational_entries(
        self, new_wheel: Path, deployment_layout
    ):
        root, scheme_dict = deployment_layout

        pycache = Path(scheme_dict["purelib"]) / "hotpatch" / "__pycache__"
        pycache.mkdir(parents=True)
        pyc = pycache / "core.cpython-312.pyc"
        pyc.write_bytes(b"bytecode")

        other_file = Path(scheme_dict["purelib"]) / "otherpkg" / "__init__.py"
        other_file.parent.mkdir(parents=True)
        other_file.write_text("# other distribution\n", encoding="utf-8")
        other_di = Path(scheme_dict["purelib"]) / "other-9.9.dist-info"
        other_di.mkdir()
        (other_di / "RECORD").write_text(
            f"otherpkg/__init__.py,sha256={b64_sha256(other_file.read_bytes())},"
            f"{other_file.stat().st_size}\nother-9.9.dist-info/RECORD,,\n",
            encoding="utf-8",
        )

        report = audit_coverage(
            new_wheel,
            scheme_dict,
            interpreter=sys.executable,
            script_kind="posix",
            deployment_root=root,
        )

        informational = [
            entry for entry in report.legacy if not entry.cleanup_recommended
        ]
        assert len(informational) == 3
        text = report.render_text()
        assert (
            f"Other inventory entries (not flagged for cleanup): {len(informational)}"
            in text
        )
        assert "[bytecode-cache]" in text
        assert "[external-record]" in text

        markdown = report.render_markdown()
        assert "## Other inventory entries" in markdown
        assert "bytecode-cache" in markdown
        assert "external-record" in markdown

    def test_write_artifacts_round_trip(
        self, new_wheel: Path, deployment_layout, tmp_path: Path
    ):
        _root, scheme_dict = deployment_layout
        report = audit_coverage(
            new_wheel,
            scheme_dict,
            interpreter=sys.executable,
            script_kind="posix",
        )
        json_path = report.write_json(tmp_path / "nested" / "proof.json")
        md_path = report.write_markdown(tmp_path / "proof.md")
        csv_path = report.write_cleanup_csv(tmp_path / "cleanup.csv")
        assert json_path.is_file() and md_path.is_file() and csv_path.is_file()
        document = json.loads(json_path.read_text(encoding="utf-8"))
        assert document["schema"] == "installer.patchproof/1"
        assert "Approved object coverage" in md_path.read_text(encoding="utf-8")
        assert "classification" in csv_path.read_text(encoding="utf-8")
