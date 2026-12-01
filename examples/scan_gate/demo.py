#!/usr/bin/env python3
"""Minimal process-double demonstration for the Pipenv scan gate integration.

This script does NOT mock Pipenv itself.  It:

1. Materialises small fixture projects with a known Pipfile + Pipfile.lock
   (the "确知的依赖范围", five pinned packages).
2. Places the stdlib-only process double in ``fake_safety/`` on ``PYTHONPATH``
   so the *unmodified* entry chain
       python -m pipenv check --scan --system --output json
   launches the double as ``python -m safety ... scan``.
3. Runs the upper-layer adapter ``scan_gate.py`` for every decision-table
   scenario and checks the two independent axes (findings / coverage) plus
   the preserved tool exit code.
4. Saves every verdict and captured stream under ``runs/<scenario>/`` and
   prints the adopted decision table.

Run:  .venv/bin/python examples/scan_gate/demo.py
(or:  python3 examples/scan_gate/demo.py  with pipenv installed)
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

HERE = Path(__file__).resolve().parent
WORKSPACE = HERE.parents[1]
RECORD_ROOT = HERE / "runs"
FAKE_SAFETY_DIR = HERE / "fake_safety"
VENV_PY = WORKSPACE / ".venv" / "bin" / "python"
RUN_PYTHON = str(VENV_PY if VENV_PY.is_file() else Path(sys.executable).resolve())

WORK_ROOT = Path(
    os.environ.get("SCAN_GATE_WORKDIR", str(Path(tempfile.gettempdir()) / "pipenv-scan-gate-demo"))
)

KNOWN_PACKAGES: list[tuple[str, str]] = [
    ("requests", "2.31.0"),
    ("flask", "3.0.3"),
    ("django", "4.2.16"),
    ("urllib3", "2.2.2"),
    ("certifi", "2024.7.4"),
]

PIPFILE_TEMPLATE = """\
[[source]]
name = "pypi"
url = "https://pypi.org/simple"
verify_ssl = true

[packages]
{packages}

[requires]
python_version = "3.12"
"""


def write_fixture_project(project_dir: Path, *, with_pipfile: bool = True, with_lock: bool = True) -> None:
    project_dir.mkdir(parents=True, exist_ok=True)
    if with_pipfile:
        packages = "\n".join(f'{name} = "=={version}"' for name, version in KNOWN_PACKAGES)
        (project_dir / "Pipfile").write_text(
            PIPFILE_TEMPLATE.format(packages=packages), encoding="utf-8"
        )
    if with_lock:
        lock = {
            "_meta": {
                "hash": {"sha256": "0" * 64},
                "pipfile-spec": 6,
                "requires": {"python_version": "3.12"},
                "sources": [
                    {
                        "name": "pypi",
                        "url": "https://pypi.org/simple",
                        "verify_ssl": True,
                    }
                ],
            },
            "default": {
                name: {
                    "version": f"=={version}",
                    "hashes": [f"sha256:{'a' * 64}"],
                    "index": "pypi",
                }
                for name, version in KNOWN_PACKAGES
            },
            "develop": {},
        }
        (project_dir / "Pipfile.lock").write_text(
            json.dumps(lock, indent=2) + "\n", encoding="utf-8"
        )


@dataclass
class Scenario:
    sid: str
    title: str
    double_scenario: str | None = None
    with_pipfile: bool = True
    with_lock: bool = True
    use_double: bool = True
    entry_input: str | None = None
    expect_decision: str = "block"
    expect_findings: str = "unknown"
    expect_coverage: str = "unprovable"
    expect_entry_rc: int | None = None
    expect_reasons: list[str] = field(default_factory=list)
    expect_missing: list[str] = field(default_factory=list)
    expect_double_invoked: bool = True


SCENARIOS: list[Scenario] = [
    Scenario(
        sid="S1-complete-clean",
        title="清单齐全 + 工具 rc0 + 全量清单 + 无漏洞",
        double_scenario="complete_clean",
        expect_decision="pass",
        expect_findings="absent",
        expect_coverage="complete",
        expect_entry_rc=0,
        expect_reasons=["SCOPE_COMPLETE_CLEAN"],
    ),
    Scenario(
        sid="S2-partial-with-findings",
        title="工具 rc0 但只回部分记录：有受影响条目且覆盖不全（双事实）",
        double_scenario="partial_with_findings",
        expect_findings="present",
        expect_coverage="partial",
        expect_entry_rc=0,
        expect_reasons=["FINDINGS_PRESENT", "COVERAGE_PARTIAL"],
        expect_missing=["django", "urllib3", "certifi"],
    ),
    Scenario(
        sid="S3-partial-no-findings",
        title="工具 rc0 + 部分清单 + 零漏洞（覆盖缺口本身即拦截）",
        double_scenario="partial_no_findings",
        expect_findings="absent",
        expect_coverage="partial",
        expect_entry_rc=0,
        expect_reasons=["COVERAGE_PARTIAL"],
        expect_missing=["django", "urllib3", "certifi"],
    ),
    Scenario(
        sid="S4-legacy-findings-no-inventory",
        title="rc0 旧 check 形态：只回漏洞记录，无已扫清单（覆盖不可证）",
        double_scenario="legacy_findings",
        expect_findings="present",
        expect_coverage="unprovable",
        expect_entry_rc=0,
        expect_reasons=["FINDINGS_PRESENT", "COVERAGE_UNPROVABLE"],
    ),
    Scenario(
        sid="S5-legacy-clean-no-inventory",
        title="rc0 旧形态零漏洞但无清单（裸退出码会放行，判定表标不可证）",
        double_scenario="legacy_clean",
        expect_findings="absent",
        expect_coverage="unprovable",
        expect_entry_rc=0,
        expect_reasons=["COVERAGE_UNPROVABLE"],
    ),
    Scenario(
        sid="S6-meta-count-gap",
        title="rc0 元数据称 3 条但载荷只有 1 条（记录级截断）",
        double_scenario="meta_gap",
        expect_findings="present",
        expect_coverage="complete",
        expect_entry_rc=0,
        expect_reasons=["FINDINGS_PRESENT", "REPORT_RECORDS_PARTIAL"],
    ),
    Scenario(
        sid="S7-truncated-json-rc0",
        title="工具 rc0 但 stdout 是截断 JSON",
        double_scenario="truncated_json",
        expect_findings="unknown",
        expect_coverage="unprovable",
        expect_entry_rc=0,
        expect_reasons=["REPORT_UNPARSEABLE"],
    ),
    Scenario(
        sid="S8-tool-error-rc1",
        title="工具自身失败 rc=1、无报告（工具状态保留）",
        double_scenario="tool_error",
        expect_findings="unknown",
        expect_coverage="unprovable",
        expect_entry_rc=1,
        expect_reasons=["TOOL_NONZERO_EXIT", "REPORT_MISSING"],
    ),
    Scenario(
        sid="S9-findings-nonzero-partial",
        title="工具 rc=64 + 漏洞 + 部分清单（非零状态与双事实同时保留）",
        double_scenario="findings_nonzero",
        expect_findings="present",
        expect_coverage="partial",
        expect_entry_rc=64,
        expect_reasons=["TOOL_NONZERO_EXIT", "FINDINGS_PRESENT", "COVERAGE_PARTIAL"],
        expect_missing=["django", "urllib3", "certifi"],
    ),
    Scenario(
        sid="S10-missing-lockfile",
        title="有 Pipfile 无 Pipfile.lock：当前入口裸 return 0，扫描未启动",
        double_scenario="complete_clean",
        with_lock=False,
        expect_findings="unknown",
        expect_coverage="not_run",
        expect_entry_rc=0,
        expect_reasons=["MANIFEST_LOCKFILE_MISSING", "SCAN_NOT_INVOKED", "REPORT_MISSING"],
        expect_double_invoked=False,
    ),
    Scenario(
        sid="S11-missing-pipfile",
        title="Pipfile/Pipfile.lock 均缺失：入口在 PEP508 阶段 open() 崩溃 rc=1",
        double_scenario="complete_clean",
        with_pipfile=False,
        with_lock=False,
        expect_findings="unknown",
        expect_coverage="not_run",
        expect_entry_rc=1,
        expect_reasons=["MANIFEST_PIPFILE_MISSING", "SCAN_NOT_INVOKED", "ENTRY_CRASHED", "REPORT_MISSING"],
        expect_double_invoked=False,
    ),
    Scenario(
        sid="S12-decline-safety-install",
        title="safety 未安装且交互回答 n：当前入口打印 aborted 后 return 0",
        use_double=False,
        entry_input="n\n",
        expect_findings="unknown",
        expect_coverage="not_run",
        expect_entry_rc=0,
        expect_reasons=["SAFETY_INSTALL_DECLINED", "SCAN_NOT_INVOKED", "REPORT_MISSING"],
        expect_double_invoked=False,
    ),
]

DECISION_TABLE_MD = """\
| 场景 | 当前入口退出码 | 工具自身状态 | 与确知范围 K 核对 | findings 轴 | coverage 轴 | 上层判定 (strict) | CI 动作 | 覆盖能否证明 |
|---|---|---|---|---|---|---|---|---|
| T1 全量干净 | 0（透传） | rc=0 + meta 完整 | 报告清单 == K | absent | complete | PASS `SCOPE_COMPLETE_CLEAN` | 放行 | 能（依赖报告枚举全量） |
| T2 缺 Pipfile.lock | **0（scan.py:384 裸 return）** | 工具未被调用 | K 无法建立 | unknown | not_run | BLOCK `MANIFEST_LOCKFILE_MISSING`+`SCAN_NOT_INVOKED` | 拦截 | 否：未扫描 |
| T3 缺 Pipfile | 1（FileNotFoundError traceback） | 工具未被调用 | K 无法建立 | unknown | not_run | BLOCK `MANIFEST_PIPFILE_MISSING`+`ENTRY_CRASHED` | 拦截 | 否 |
| T4 rc0 部分记录+有漏洞 | 0（纯透传） | rc=0 + report_meta | 漏洞在 K 内；S⊊K | **present** | **partial** | BLOCK `FINDINGS_PRESENT`+`COVERAGE_PARTIAL` | 拦截，双码同报 | 部分：缺包已点名，其余未知 |
| T5 rc0 部分清单零漏洞 | 0 | rc=0 | S⊊K | absent | partial | BLOCK `COVERAGE_PARTIAL` | 拦截（strict） | 部分 |
| T6 rc0 仅漏洞列表 | 0 | rc=0 + meta.count | 漏洞包可核对∈K | present/absent | unprovable | BLOCK `FINDINGS_PRESENT`(若有)+`COVERAGE_UNPROVABLE` | 拦截/人工复核 | **否：报告无全量清单** |
| T7 记录数与 meta 不符 | 0 | rc=0 + meta 计数 | 清单可能完整 | present | complete 但记录截断 | BLOCK `FINDINGS_PRESENT`+`REPORT_RECORDS_PARTIAL` | 拦截并要求重扫 | 记录完整性不可证 |
| T8 工具非零+报告 | 非0（透传） | rc/stderr 原样保留 | 按 schema 核对 | present 多 | 视清单 | BLOCK `TOOL_NONZERO_EXIT`+`FINDINGS_PRESENT`(+coverage) | 拦截 | 视报告 schema |
| T9 工具非零无报告 | 非0 | rc+stderr 保留 | 无法核对 | unknown | unprovable | BLOCK `TOOL_NONZERO_EXIT`+`REPORT_MISSING` | 拦截，保留日志 | 否 |
| T10 rc0 截断/非法 JSON | 0 | rc=0 | 无法核对 | unknown | unprovable | BLOCK `REPORT_UNPARSEABLE` | 拦截 | 否 |
| T11 safety 缺失且拒绝安装 | **0（scan.py:416 return）** | 工具未运行 | K 已知但无报告 | unknown | not_run | BLOCK `SAFETY_INSTALL_DECLINED`+`SCAN_NOT_INVOKED` | 拦截 | 否 |
"""


def run_scenario(scenario: Scenario) -> dict:
    work_dir = WORK_ROOT / scenario.sid / "project"
    record_dir = RECORD_ROOT / scenario.sid
    if work_dir.exists():
        shutil.rmtree(work_dir)
    if record_dir.exists():
        shutil.rmtree(record_dir)
    work_dir.mkdir(parents=True)
    record_dir.mkdir(parents=True)

    write_fixture_project(
        work_dir,
        with_pipfile=scenario.with_pipfile,
        with_lock=scenario.with_lock,
    )

    log_path = record_dir / "double-argv.log"
    verdict_path = record_dir / "verdict.json"

    env = os.environ.copy()
    venv_dir = VENV_PY.parent.parent
    venv_bin = str(VENV_PY.parent)
    env["PATH"] = f"{venv_bin}{os.pathsep}{env.get('PATH', '')}"
    env["PYTHONIOENCODING"] = "UTF-8"
    # The scan routine eagerly resolves a non-system project python while
    # building requirements; point the venv locator at a writable
    # WORKON_HOME and at the interpreter that has pipenv installed.
    env["WORKON_HOME"] = str(WORK_ROOT / "workon-home")
    env["VIRTUAL_ENV"] = str(venv_dir)
    if scenario.use_double:
        env["PYTHONPATH"] = str(FAKE_SAFETY_DIR) + (
            os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else ""
        )
        env["SCAN_DOUBLE_SCENARIO"] = scenario.double_scenario or "complete_clean"
        env["SCAN_DOUBLE_LOG"] = str(log_path)
    else:
        env.pop("SCAN_DOUBLE_SCENARIO", None)
        env.pop("SCAN_DOUBLE_LOG", None)
        env["PYTHONPATH"] = ""

    adapter_cmd = [
        RUN_PYTHON,
        str(HERE / "scan_gate.py"),
        "--project-dir",
        str(work_dir),
        "--verdict-out",
        str(verdict_path),
        "--raw-dir",
        str(record_dir),
    ]
    if scenario.entry_input is not None:
        adapter_cmd += ["--entry-input", scenario.entry_input]

    proc = subprocess.run(
        adapter_cmd,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    (record_dir / "adapter.stdout.txt").write_text(proc.stdout, encoding="utf-8")
    (record_dir / "adapter.stderr.txt").write_text(proc.stderr, encoding="utf-8")

    verdict = json.loads(verdict_path.read_text(encoding="utf-8")) if verdict_path.exists() else None

    double_argv = []
    if log_path.exists():
        for line in log_path.read_text(encoding="utf-8").splitlines():
            try:
                double_argv.append(json.loads(line))
            except json.JSONDecodeError:
                pass

    return {
        "scenario": scenario.sid,
        "title": scenario.title,
        "adapter_rc": proc.returncode,
        "adapter_stdout": proc.stdout,
        "adapter_stderr": proc.stderr,
        "verdict": verdict,
        "double_invocations": double_argv,
        "double_log_exists": log_path.exists(),
        "work_dir": str(work_dir),
        "record_dir": str(record_dir),
    }


def check_scenario(scenario: Scenario, result: dict, failures: list[str]) -> None:
    verdict = result["verdict"]
    if verdict is None:
        failures.append(f"{scenario.sid}: no verdict.json produced; adapter stderr={result['adapter_stderr'][-500:]}")
        return

    gate = verdict["gate"]
    if gate["decision"] != scenario.expect_decision:
        failures.append(
            f"{scenario.sid}: decision={gate['decision']} expected={scenario.expect_decision} "
            f"reasons={gate['reason_codes']}"
        )
    findings_status = verdict["findings"]["status"]
    if findings_status != scenario.expect_findings:
        failures.append(
            f"{scenario.sid}: findings={findings_status} expected={scenario.expect_findings}"
        )
    coverage_status = verdict["coverage"]["status"]
    if coverage_status != scenario.expect_coverage:
        failures.append(
            f"{scenario.sid}: coverage={coverage_status} expected={scenario.expect_coverage} "
            f"reasons={verdict['coverage'].get('reasons')}"
        )
    entry_rc = verdict["tool"]["entry_exit_code"]
    if scenario.expect_entry_rc is not None and entry_rc != scenario.expect_entry_rc:
        failures.append(f"{scenario.sid}: entry_rc={entry_rc} expected={scenario.expect_entry_rc}")
    for code in scenario.expect_reasons:
        if code not in gate["reason_codes"]:
            failures.append(
                f"{scenario.sid}: expected reason {code} in {gate['reason_codes']}"
            )
    for name in scenario.expect_missing:
        if name not in verdict["coverage"].get("missing_names", []):
            failures.append(
                f"{scenario.sid}: expected missing package {name} in "
                f"{verdict['coverage'].get('missing_names')}"
            )

    invoked = result["double_log_exists"] and bool(result["double_invocations"])
    if scenario.expect_double_invoked and not invoked:
        failures.append(f"{scenario.sid}: fake safety double was never invoked")
    if not scenario.expect_double_invoked and invoked:
        failures.append(
            f"{scenario.sid}: fake safety double was invoked but should not have been: "
            f"{[item['argv'] for item in result['double_invocations']]}"
        )

    # The headline invariants: S2/S9 must carry BOTH facts at once.
    if scenario.sid in {"S2-partial-with-findings", "S9-findings-nonzero-partial"}:
        if not (verdict["findings"]["has_findings"] and verdict["coverage"]["status"] == "partial"):
            failures.append(f"{scenario.sid}: dual-axis facts not simultaneously present")
        reasons = set(gate["reason_codes"])
        if not ({"FINDINGS_PRESENT", "COVERAGE_PARTIAL"} <= reasons):
            failures.append(f"{scenario.sid}: dual reason codes not both emitted")

    # Every double scan argv must show the entry's real scan wiring: target=.
    # and NO --file (the lock-derived temp requirements are a dead seam in scan mode).
    for invocation in result["double_invocations"]:
        argv = invocation["argv"]
        if "scan" in argv:
            if "--target=." not in argv:
                failures.append(f"{scenario.sid}: scan argv lacks --target=. : {argv}")
            if any(arg == "--file" or arg.startswith("--file=") for arg in argv):
                failures.append(f"{scenario.sid}: scan argv unexpectedly passes --file: {argv}")


def print_result_row(result: dict) -> None:
    verdict = result["verdict"]
    if verdict is None:
        print(f"{result['scenario']:<32} ADAPTER-ERROR rc={result['adapter_rc']}")
        return
    gate = verdict["gate"]
    print(
        f"{result['scenario']:<32} "
        f"entry_rc={verdict['tool']['entry_exit_code']!s:<4} "
        f"findings={verdict['findings']['status']:<8} "
        f"coverage={verdict['coverage']['status']:<10} "
        f"gate={gate['decision']:<5} "
        f"codes={','.join(c for c in gate['reason_codes'] if c != 'SCOPE_COMPLETE_CLEAN') or '-'}"
    )


def main() -> int:
    RECORD_ROOT.mkdir(parents=True, exist_ok=True)
    WORK_ROOT.mkdir(parents=True, exist_ok=True)
    print("=" * 104)
    print("Pipenv scan gate — minimal process-double demonstration")
    print(f"python (adapter/entry): {RUN_PYTHON}")
    print(f"fixture work root:     {WORK_ROOT}")
    print(f"record artifacts:      {RECORD_ROOT}")
    print("=" * 104)

    results: list[dict] = []
    failures: list[str] = []
    for scenario in SCENARIOS:
        print(f"\n▶ {scenario.sid}  {scenario.title}")
        result = run_scenario(scenario)
        results.append(result)
        print_result_row(result)
        if result["adapter_stdout"].strip():
            for line in result["adapter_stdout"].strip().splitlines():
                print(f"    | {line}")
        check_scenario(scenario, result, failures)

    summary = {
        "schema": "pipenv-scan-gate-demo/1",
        "python": sys.version.split()[0],
        "entry_python": RUN_PYTHON,
        "work_root": str(WORK_ROOT),
        "scenarios": [
            {
                "id": r["scenario"],
                "title": r["title"],
                "adapter_rc": r["adapter_rc"],
                "verdict": r["verdict"],
                "double_invocations": r["double_invocations"],
            }
            for r in results
        ],
        "failures": failures,
    }
    (RECORD_ROOT / "DEMO_SUMMARY.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )

    print("\n" + "=" * 104)
    print("Decision table adopted by examples/scan_gate/scan_gate.py (strict policy)")
    print("=" * 104)
    print(DECISION_TABLE_MD)

    print("=" * 104)
    if failures:
        print(f"DEMO CHECKS FAILED: {len(failures)} issue(s)")
        for failure in failures:
            print(f"  ✗ {failure}")
        return 1
    print(f"ALL {len(SCENARIOS)} SCENARIOS PASSED — dual-axis verdict verified.")
    print(f"Artifacts per scenario: {RECORD_ROOT}/<scenario>/verdict.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
