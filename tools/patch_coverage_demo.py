#!/usr/bin/env python3
"""End-to-end demonstration of installer.patchproof.

Scenario (matches the hotfix coverage review request):

* An *old approved* build of the ``hotpatch`` package (1.0.0) was installed
  through the real ``installer.install`` entry into a temporary deployment
  prefix.  It ships the console scripts ``hotpatch`` and ``hotpatch-old``;
  ``hotpatch-old`` is the deliberately retained *old-script control*.
* A *new approved* hotfix wheel (1.1.0) fixes ``hotpatch/core.py``, adds
  ``hotpatch/hotfix.py`` and the ``hotpatch-check`` script, and no longer
  declares ``hotpatch-old`` or ships ``hotpatch/legacy.py``.
* Two files of unknown origin are dropped into the deployment to prove the
  report classifies them as ``unclaimed`` instead of attributing them to the
  new package.
* The proof is run both BEFORE the replacement (gap report) and through
  ``apply_patch_with_proof`` (real overwrite install + old RECORD archival +
  coverage proof after the complete replacement).

No deployed source or script is ever executed; the proof works from bytes,
hashes and RECORD provenance only.

Run::

    .venv/bin/python tools/patch_coverage_demo.py [--workdir DIR]

The script prints the reports and writes JSON/Markdown/CSV artifacts under
the work directory.  It exits non-zero if any acceptance check fails.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import os
import sys
import tempfile
import zipfile
from pathlib import Path

from installer import install
from installer.__main__ import _get_scheme_dict
from installer.destinations import SchemeDictionaryDestination
from installer.patchproof import (
    CoverageStatus,
    LegacyClassification,
    apply_patch_with_proof,
    audit_coverage,
)
from installer.sources import WheelFile
from installer.utils import get_launcher_kind

OLD_INIT = b'__version__ = "1.0.0"\n'
OLD_CORE = (
    b'MARKER = "old-approved-core-1.0"\n\ndef main():\n    return "old behavior"\n'
)
OLD_LEGACY = b'def run_old():\n    return "legacy-1.0"\n'

NEW_INIT = b'__version__ = "1.1.0"  # approved hotfix\n'
NEW_CORE = (
    b'MARKER = "approved-core-1.1-fixed"\n\n'
    b'def main():\n    return "fixed behavior"\n'
)
NEW_HOTFIX = b'def verify():\n    return "hotfix-1.1 verified"\n'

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

UNKNOWN_PACKAGE_FILE = (
    b"# This file was found in the deployed package directory but no RECORD\n"
    b"# from any known installation mentions it. Origin: unknown.\n"
)
UNKNOWN_STRAY_SCRIPT = b"#!/bin/sh\necho 'stray manual hotpatch helper'\n"


def b64_sha256(data: bytes) -> str:
    digest = hashlib.sha256(data).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def build_wheel(
    path: Path, *, version: str, files: dict[str, bytes], entry_points: str
) -> Path:
    """Build a small valid wheel with a self-consistent RECORD."""
    distribution = "hotpatch"
    dist_info = f"{distribution}-{version}.dist-info"
    members = dict(files)
    members[f"{dist_info}/WHEEL"] = (
        b"Wheel-Version: 1.0\nGenerator: patch_coverage_demo\n"
        b"Root-Is-Purelib: true\nTag: py3-none-any\n"
    )
    members[f"{dist_info}/METADATA"] = (
        "Metadata-Version: 2.1\nName: hotpatch\n"
        f"Version: {version}\nSummary: hotfix coverage demo package\n"
    ).encode()
    members[f"{dist_info}/top_level.txt"] = b"hotpatch\n"
    members[f"{dist_info}/entry_points.txt"] = entry_points.encode()

    rows = [
        f"{name},sha256={b64_sha256(data)},{len(data)}"
        for name, data in sorted(members.items())
    ]
    rows.append(f"{dist_info}/RECORD,,")
    members[f"{dist_info}/RECORD"] = ("\n".join(rows) + "\n").encode()

    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    return path


def install_old_deployment(wheel: Path, scheme_dict: dict[str, str]) -> None:
    """Install the old wheel through the real installer write entry."""
    with WheelFile.open(wheel) as source:
        destination = SchemeDictionaryDestination(
            scheme_dict,
            interpreter=sys.executable,
            script_kind=get_launcher_kind(),
            bytecode_optimization_levels=(),
            overwrite_existing=False,
        )
        install(source=source, destination=destination, additional_metadata={})


def write_stray_legacy(scheme_dict: dict[str, str]) -> tuple[Path, Path]:
    """Add one unexplained package file and one unexplained stray script."""
    package_dir = Path(scheme_dict["purelib"]) / "hotpatch"
    package_dir.mkdir(parents=True, exist_ok=True)
    unknown_member = package_dir / "unclaimed_legacy.txt"
    unknown_member.write_bytes(UNKNOWN_PACKAGE_FILE)

    scripts_dir = Path(scheme_dict["scripts"])
    scripts_dir.mkdir(parents=True, exist_ok=True)
    unknown_script = scripts_dir / "hotpatch-manual"
    unknown_script.write_bytes(UNKNOWN_STRAY_SCRIPT)
    unknown_script.chmod(0o755)
    return unknown_member, unknown_script


def check(condition: bool, label: str, failures: list[str]) -> None:
    marker = "PASS" if condition else "FAIL"
    print(f"  [{marker}] {label}")
    if not condition:
        failures.append(label)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--workdir",
        type=Path,
        default=None,
        help="working directory for wheels, deployment and reports "
        "(default: $TMPDIR/patch-coverage-demo)",
    )
    args = parser.parse_args(argv)

    workdir = args.workdir or Path(
        tempfile.mkdtemp(prefix="patch-coverage-demo-", dir=os.environ.get("TMPDIR"))
    )
    inputs_dir = workdir / "inputs"
    deploy_root = workdir / "deploy"
    reports_dir = workdir / "reports"
    proof_dir = workdir / "patch-proof"
    for directory in (inputs_dir, reports_dir):
        directory.mkdir(parents=True, exist_ok=True)

    old_wheel = build_wheel(
        inputs_dir / "hotpatch-1.0.0-py3-none-any.whl",
        version="1.0.0",
        files={
            "hotpatch/__init__.py": OLD_INIT,
            "hotpatch/core.py": OLD_CORE,
            "hotpatch/legacy.py": OLD_LEGACY,
        },
        entry_points=OLD_ENTRY_POINTS,
    )
    new_wheel = build_wheel(
        inputs_dir / "hotpatch-1.1.0-py3-none-any.whl",
        version="1.1.0",
        files={
            "hotpatch/__init__.py": NEW_INIT,
            "hotpatch/core.py": NEW_CORE,
            "hotpatch/hotfix.py": NEW_HOTFIX,
        },
        entry_points=NEW_ENTRY_POINTS,
    )

    # The deployment is a realistic prefix layout, identical in spirit to
    # ``python -m installer --prefix <dir>``.
    scheme_dict = _get_scheme_dict("hotpatch", prefix=str(deploy_root))

    print("=" * 78)
    print("步骤 1/4:用 installer 真实写入入口部署旧批准版本 hotpatch 1.0.0")
    print(f"  旧包输入: {old_wheel}")
    print(f"  已部署目录: {deploy_root}")
    install_old_deployment(old_wheel, scheme_dict)
    unknown_member, unknown_script = write_stray_legacy(scheme_dict)
    control_script = Path(scheme_dict["scripts"]) / "hotpatch-old"
    print(f"  保留旧脚本对照: {control_script} (存在={control_script.is_file()})")
    print(f"  加入来源不明遗留: {unknown_member}")
    print(f"  加入来源不明脚本: {unknown_script}")

    print("=" * 78)
    print("步骤 2/4:替换前,把『这次修复输入』1.1.0 与『已部署目录』分别核对")
    pre_report = audit_coverage(
        new_wheel,
        scheme_dict,
        interpreter=sys.executable,
        script_kind=get_launcher_kind(),
        deployment_root=deploy_root,
    )
    pre_report.write_json(reports_dir / "pre-fix-coverage.json")
    pre_report.write_markdown(reports_dir / "pre-fix-coverage.md")
    (reports_dir / "pre-fix-coverage.txt").write_text(
        pre_report.render_text(), encoding="utf-8"
    )
    print(pre_report.render_text())

    print("=" * 78)
    print("步骤 3/4:执行完整替换(归档旧 RECORD -> 真实 installer 覆盖安装 -> 出证明)")
    post_report = apply_patch_with_proof(
        new_wheel,
        scheme_dict,
        proof_dir=proof_dir,
        interpreter=sys.executable,
        script_kind=get_launcher_kind(),
        deployment_root=deploy_root,
    )
    print(post_report.render_text())

    print("=" * 78)
    print("步骤 4/4:验收自检(报告如何标出实际覆盖文件与待清理条目)")
    failures: list[str] = []

    post_items = {
        (item.planned.scheme, item.planned.path): item for item in post_report.items
    }
    check(
        post_report.is_fully_covered,
        "替换后修复包的全部计划对象状态均为 covered(成员+生成脚本+RECORD)",
        failures,
    )
    check(
        post_report.summary["stale"] == 0 and post_report.summary["missing"] == 0,
        f"stale=0 missing=0(实际 {post_report.summary['stale']}/{post_report.summary['missing']})",
        failures,
    )
    core_item = post_items[("purelib", "hotpatch/core.py")]
    check(
        core_item.status is CoverageStatus.COVERED
        and core_item.actual_sha256 == hashlib.sha256(NEW_CORE).hexdigest(),
        "hotpatch/core.py 已换成批准的 1.1.0 字节(copied-member)",
        failures,
    )
    check(
        post_items[("scripts", "hotpatch-check")].status is CoverageStatus.COVERED,
        "新生成脚本 hotpatch-check 与批准 launcher 字节一致(generated-script)",
        failures,
    )
    check(
        post_items[("scripts", "hotpatch")].status is CoverageStatus.COVERED,
        "保留的入口 hotpatch 包装脚本覆盖证明为 covered",
        failures,
    )

    post_by_path = {str(entry.path): entry for entry in post_report.legacy}
    control_entry = post_by_path.get(str(control_script))
    check(
        control_entry is not None
        and control_entry.classification is LegacyClassification.SUPERSEDED_RECORD
        and control_entry.cleanup_recommended
        and control_entry.attribution == "record:hotpatch-1.0.0.dist-info/RECORD",
        "对照旧脚本 hotpatch-old 被标为 superseded-record 待清理,且来源指向旧 RECORD",
        failures,
    )
    old_module_entry = post_by_path.get(
        str(Path(scheme_dict["purelib"]) / "hotpatch" / "legacy.py")
    )
    check(
        old_module_entry is not None
        and old_module_entry.classification is LegacyClassification.SUPERSEDED_RECORD,
        "被新包移除的 hotpatch/legacy.py 标为 superseded-record 待清理",
        failures,
    )
    for stray, label in (
        (unknown_member, "来源不明遗留文件 unclaimed_legacy.txt"),
        (unknown_script, "来源不明脚本 hotpatch-manual"),
    ):
        entry = post_by_path.get(str(stray))
        check(
            entry is not None
            and entry.classification is LegacyClassification.UNCLAIMED
            and entry.attribution == "unknown"
            and entry.cleanup_recommended,
            f"{label} 标为 unclaimed/unknown 待核查,未自动归给新包",
            failures,
        )

    archived_record = proof_dir / "records" / "hotpatch-1.0.0.RECORD"
    live_old_record = (
        Path(scheme_dict["purelib"]) / "hotpatch-1.0.0.dist-info" / "RECORD"
    )
    check(
        archived_record.is_file() and live_old_record.is_file(),
        "旧 RECORD 既归档保留又在原 dist-info 原位保留,可继续调查",
        failures,
    )
    check(
        archived_record.read_bytes() == live_old_record.read_bytes(),
        "归档旧 RECORD 与部署内旧 RECORD 字节一致",
        failures,
    )
    for artifact in (
        proof_dir / "coverage-report.json",
        proof_dir / "coverage-report.md",
        proof_dir / "cleanup-entries.csv",
        reports_dir / "pre-fix-coverage.json",
    ):
        check(
            artifact.is_file() and artifact.stat().st_size > 0,
            f"报告产物已生成: {artifact}",
            failures,
        )

    print("-" * 78)
    print("产物位置:")
    print(f"  工作目录      : {workdir}")
    print(f"  修复输入 wheel: {new_wheel}")
    print(f"  已部署目录    : {deploy_root}")
    print(f"  替换前报告    : {reports_dir / 'pre-fix-coverage.md'}")
    print(f"  覆盖证明 JSON : {proof_dir / 'coverage-report.json'}")
    print(f"  覆盖证明 Mark : {proof_dir / 'coverage-report.md'}")
    print(f"  待清理清单 CSV: {proof_dir / 'cleanup-entries.csv'}")
    print(f"  旧记录归档    : {proof_dir / 'records'}")

    if failures:
        print(f"\n自检失败 {len(failures)} 项:")
        for label in failures:
            print(f"  - {label}")
        return 1
    print("\n全部验收自检通过:实际覆盖对象与待清理条目均在报告中正确标出。")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
