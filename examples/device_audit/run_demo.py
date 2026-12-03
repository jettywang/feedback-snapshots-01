"""Offline security-audit demo for device type descriptions.

This script reproduces the acceptance scenario end to end, fully offline:

1. Regenerates two type descriptions (``device_types.pyi``) with the **preserved**
   ``cstruct-stubgen`` generation entry point:
   - ``packages/approved_device`` uses the approved definition tree;
   - ``packages/swapped_device`` keeps the same outermost ``DevicePacket`` name and only
     swaps the indirectly referenced sensor dependency layout.
2. Copies the approved tree to a moved directory (whole-tree relocation).
3. Builds a "re-approved" tree whose sensor dependency is the swapped layout.
4. Runs ``cstruct-audit verify`` for the four checks and writes text + JSON reports:
   - ``reports/00-inspect-approved-reference-graph.*``  local type objects and references
   - ``reports/01-package-a-match-approved.*``           shipped description matches approved
   - ``reports/02-package-a-match-relocated.*``          match survives directory move
   - ``reports/03-package-b-mismatch-indirect-layout.*`` indirect layout drift is attributed
   - ``reports/04-package-b-match-reapproved.*``        swapped dependency re-baselined matches

The audit never imports the deployment generator modules; it parses the ``.pyi`` as data
and the ``.cs`` definitions into local cstruct type objects.

Usage (repository root, project virtualenv recommended)::

    .venv/bin/python examples/device_audit/run_demo.py

The script exits non-zero if any scenario produces an unexpected verdict.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

DEMO_DIR = Path(__file__).resolve().parent
REPO_ROOT = DEMO_DIR.parents[1]
DEFINITIONS = DEMO_DIR / "definitions"
APPROVED = DEFINITIONS / "approved"
SWAPPED_SENSOR = DEFINITIONS / "swapped" / "sensor_layout_v2.cs"
PACKAGES = DEMO_DIR / "packages"
REPORTS = DEMO_DIR / "reports"
WORK = DEMO_DIR / ".work"
MOVED_APPROVED = WORK / "moved-approved"
REAPPROVED = WORK / "reapproved"


@dataclass
class Scenario:
    slug: str
    title: str
    description: Path
    approved: Path
    outer: str
    expected_rc: int


def _venv_bin(name: str) -> Path | None:
    candidate = REPO_ROOT / ".venv" / "bin" / name
    return candidate if candidate.exists() else None


def stubgen_command() -> list[str]:
    console = shutil.which("cstruct-stubgen") or (
        str(_venv_bin("cstruct-stubgen")) if _venv_bin("cstruct-stubgen") else None
    )
    if console:
        return [console]
    return [sys.executable, "-m", "dissect.cstruct.tools.stubgen"]


def audit_command() -> list[str]:
    console = shutil.which("cstruct-audit") or (str(_venv_bin("cstruct-audit")) if _venv_bin("cstruct-audit") else None)
    if console:
        return [console]
    return [sys.executable, "-m", "dissect.cstruct.tools.audit"]


def run_command(argv: list[str], *, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, cwd=cwd or REPO_ROOT, text=True, capture_output=True, check=False)


def regenerate_descriptions() -> None:
    command = stubgen_command()
    for package_dir in sorted(PACKAGES.iterdir()):
        if not package_dir.is_dir():
            continue
        result = run_command([*command, str(package_dir)])
        if result.returncode != 0:
            raise SystemExit(
                f"stubgen 生成失败 ({package_dir}): rc={result.returncode}\n"
                f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
            )
        pyi = package_dir / "device_types.pyi"
        if not pyi.exists():
            raise SystemExit(f"stubgen 未生成 {pyi}")
        print(f"  [generate] {package_dir.name}/device_types.pyi via {command[0]}")


def prepare_trees() -> None:
    if WORK.exists():
        shutil.rmtree(WORK)
    MOVED_APPROVED.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(APPROVED, MOVED_APPROVED)
    print(f"  [relocate] approved tree copied to {MOVED_APPROVED.relative_to(REPO_ROOT)}")

    shutil.copytree(APPROVED, REAPPROVED)
    shutil.copyfile(SWAPPED_SENSOR, REAPPROVED / "sensor" / "sensor.cs")
    print(f"  [rebase]   re-approved tree with swapped sensor dependency at {REAPPROVED.relative_to(REPO_ROOT)}")

    REPORTS.mkdir(parents=True, exist_ok=True)


def run_audit_scenario(scenario: Scenario) -> dict[str, object]:
    base = REPORTS / scenario.slug
    text_path = base.with_suffix(".txt")
    json_path = base.with_suffix(".json")

    text_argv = [
        *audit_command(),
        "verify",
        str(scenario.description),
        "--approved",
        str(scenario.approved),
        "--outer",
        scenario.outer,
        "--format",
        "text",
        "--output",
        str(text_path),
    ]
    json_argv = [
        *audit_command(),
        "verify",
        str(scenario.description),
        "--approved",
        str(scenario.approved),
        "--outer",
        scenario.outer,
        "--format",
        "json",
        "--output",
        str(json_path),
    ]

    text_result = run_command(text_argv)
    json_result = run_command(json_argv)

    if text_result.returncode not in (0, 2) or json_result.returncode not in (0, 2):
        raise SystemExit(
            f"audit 场景 {scenario.slug} 执行异常 "
            f"text_rc={text_result.returncode} json_rc={json_result.returncode}\n"
            f"text stderr:\n{text_result.stderr}\njson stderr:\n{json_result.stderr}\n"
            f"json stdout:\n{json_result.stdout[:2000]}"
        )

    report = json.loads(json_path.read_text(encoding="utf-8"))
    verdict = report["verdict"]
    actual_rc = json_result.returncode
    expected_verdict = "MATCH" if scenario.expected_rc == 0 else "MISMATCH"
    ok = actual_rc == scenario.expected_rc and verdict == expected_verdict

    status = "OK" if ok else "UNEXPECTED"
    print(
        f"  [audit] {scenario.slug:<42} rc={actual_rc} verdict={verdict:<9} findings={len(report['findings'])} {status}"
    )
    if not ok:
        print(text_path.read_text(encoding="utf-8"))
        raise SystemExit(f"场景 {scenario.slug} 预期 rc={scenario.expected_rc},实际 rc={actual_rc} / verdict={verdict}")

    return {
        "slug": scenario.slug,
        "title": scenario.title,
        "expected_rc": scenario.expected_rc,
        "actual_rc": actual_rc,
        "verdict": verdict,
        "findings": [
            {
                "code": f["code"],
                "type_name": f["type_name"],
                "field": f["field"],
                "source": f["source"],
                "impact_path": f["impact_path"],
                "message": f["message"],
            }
            for f in report["findings"]
        ],
        "reports": {"text": str(text_path.relative_to(REPO_ROOT)), "json": str(json_path.relative_to(REPO_ROOT))},
        "approved_fingerprint": report["approved"]["content_fingerprint"],
        "layout_digest": report["graph"]["layout_digest"],
    }


def run_inspect() -> None:
    text_path = REPORTS / "00-inspect-approved-reference-graph.txt"
    json_path = REPORTS / "00-inspect-approved-reference-graph.json"
    for output_path, output_format in ((text_path, "text"), (json_path, "json")):
        argv = [
            *audit_command(),
            "inspect",
            "--approved",
            str(APPROVED),
            "--outer",
            "DevicePacket",
            "--format",
            output_format,
            "--output",
            str(output_path),
        ]
        result = run_command(argv)
        if result.returncode != 0:
            raise SystemExit(f"inspect 失败 rc={result.returncode}\nstderr:\n{result.stderr}")
    print(f"  [inspect] reference graph written to {text_path.relative_to(REPO_ROOT)}")


def main() -> int:
    print("== 1/4 使用保留的 cstruct-stubgen 入口生成两份同名最外层结构的说明 ==")
    regenerate_descriptions()

    print("== 2/4 准备整体移动的批准目录与换依赖后的重批准目录 ==")
    prepare_trees()
    run_inspect()

    print("== 3/4 离线核对四个场景 ==")
    scenarios = [
        Scenario(
            slug="01-package-a-match-approved",
            title="部署包A说明 vs 批准定义(应 MATCH)",
            description=PACKAGES / "approved_device" / "device_types.pyi",
            approved=APPROVED,
            outer="DevicePacket",
            expected_rc=0,
        ),
        Scenario(
            slug="02-package-a-match-relocated",
            title="批准定义整体挪目录后复查(应仍 MATCH)",
            description=PACKAGES / "approved_device" / "device_types.pyi",
            approved=MOVED_APPROVED,
            outer="DevicePacket",
            expected_rc=0,
        ),
        Scenario(
            slug="03-package-b-mismatch-indirect-layout",
            title="同名外层,仅间接依赖布局变更(应 MISMATCH 并定位具体定义)",
            description=PACKAGES / "swapped_device" / "device_types.pyi",
            approved=APPROVED,
            outer="DevicePacket",
            expected_rc=2,
        ),
        Scenario(
            slug="04-package-b-match-reapproved",
            title="换依赖经变更控制重新批准后(应 MATCH)",
            description=PACKAGES / "swapped_device" / "device_types.pyi",
            approved=REAPPROVED,
            outer="DevicePacket",
            expected_rc=0,
        ),
    ]
    summaries = [run_audit_scenario(scenario) for scenario in scenarios]

    summary_path = REPORTS / "run-summary.json"
    summary_path.write_text(
        json.dumps({"format_version": 1, "scenarios": summaries}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    print("== 4/4 完成 ==")
    print(f"  报告目录: {REPORTS.relative_to(REPO_ROOT)}/")
    print(f"  场景摘要: {summary_path.relative_to(REPO_ROOT)}")
    print("  结论: 移动目录不改变匹配;间接布局变更被定位到 definitions/approved/sensor/sensor.cs.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
