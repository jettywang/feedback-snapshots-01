"""
Build and verify lock-ownership baseline evidence on this host.

This driver exercises the read-only entry point ``python -m filelock.diagnose`` against four local materials and
records the field state before and after every read:

1. Two material groups that record the *same* PID number but different attribution: a marker written by a live
   holder process on this node (host and process-generation token agree, so the lock is genuinely held here), and
   a hand-built marker with the same PID but a foreign host name (attribution is another node).
2. A controlled probe that cannot confirm identity (the probe is injected to return an inconclusive result), plus
   a real marker that omits the process start token so PID reuse cannot be ruled out.
3. A marker left by a process that exited, used to contrast the read-only verdict with the existing acquire path:
   acquiring a copy of that material performs the library's stale takeover and rewrites the marker, while the
   diagnostic never changes a byte.

Run with the project virtualenv::

    .venv/bin/python tasks/lock_ownership_baseline.py

Evidence (materials, JSON reports, before/after manifests and a Chinese Markdown summary) is written under
``baseline-evidence/`` in the repository root. The script exits non-zero if an expected verdict or the read-only
manifest comparison fails.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import stat
import subprocess  # ruff:ignore[suspicious-subprocess-import]  # spawning the controlled probes is this script's job
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

from filelock import MarkerSoftFileLock, Timeout
from filelock._identity import host_name  # ruff:ignore[import-private-name]  # the drill pins the node identity
from filelock._soft import OwnerRecord, encode_marker  # ruff:ignore[import-private-name]  # write the wire format
from filelock.diagnose import (
    BaselineReport,
    OwnershipFinding,
    ProcessProbe,
    build_report,
    inspect_path,
    render_text,
)

REPO_ROOT: Final[Path] = Path(__file__).resolve().parents[1]
REPO_SRC: Final[Path] = REPO_ROOT / "src"

#: The fabricated peer attribution for the same-PID contrast group.
FOREIGN_HOST: Final[str] = "baseline-peer-node-07"
FOREIGN_START: Final[int] = 1_700_000_000_000_000
HOLDER_TTL_SECONDS: Final[int] = 180
#: Long JSON check details are truncated inside the Markdown self-check table.
_DETAIL_CELL_LIMIT: Final[int] = 120

HOLDER_CHILD: Final[str] = """
import os, sys, time
from filelock import MarkerSoftFileLock
marker_path = sys.argv[1]
lock = MarkerSoftFileLock(marker_path)
lock.acquire(timeout=15)
print(f"READY holder pid={os.getpid()} marker={marker_path}", flush=True)
deadline = time.monotonic() + {ttl}
while time.monotonic() < deadline:
    time.sleep(0.2)
lock.release()
""".replace("{ttl}", str(HOLDER_TTL_SECONDS))

SLEEPER_CHILD: Final[str] = """
import os, sys, time
from filelock._identity import process_start_token
print(f"READY sleeper pid={os.getpid()} start={process_start_token(os.getpid())}", flush=True)
time.sleep({ttl})
""".replace("{ttl}", str(HOLDER_TTL_SECONDS))

DEAD_CHILD: Final[str] = """
import os
from filelock._identity import process_start_token
print(f"DEADCHILD pid={os.getpid()} start={process_start_token(os.getpid())}", flush=True)
"""


class ControlledUnavailableProbe:
    """A probe double that simulates a controlled identity-probe failure."""

    def __init__(self, reason: str) -> None:
        self.reason = reason

    def __call__(self, pid: int) -> ProcessProbe:
        return ProcessProbe(
            alive=None,
            alive_error=f"controlled probe unavailable for pid {pid}: {self.reason}",
            start=None,
            start_error=None,
        )


def main(argv: list[str] | None = None) -> int:  # ruff:ignore[too-many-statements, too-many-locals]  # linear evidence drill with one phase per material
    """Run the full baseline evidence drill and return 0 when every check passes."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=REPO_ROOT / "baseline-evidence", help="evidence output root")
    parser.add_argument("--keep-children", action="store_true", help="leave helper processes running after the run")
    args = parser.parse_args(argv)

    run_dir = args.out / f"run-{datetime.now(UTC).strftime('%Y%m%d-%H%M%S')}-{os.getpid()}"
    share = run_dir / "share"
    group_paths: dict[str, Path] = {
        "A_same_pid_current_holder": share / "01-same-pid-current-node" / "lock.mark",
        "B_same_pid_foreign_owner": share / "02-same-pid-foreign-node" / "lock.mark",
        "C_local_missing_generation": share / "03-local-missing-generation" / "lock.mark",
        "D_local_dead_owner": share / "04-local-dead-owner" / "lock.mark",
    }
    for marker_path in group_paths.values():
        marker_path.parent.mkdir(parents=True, exist_ok=True)
    diagnostics_dir = run_dir / "diagnostics"
    manifests_dir = run_dir / "manifests"
    contrast_dir = run_dir / "acquire-contrast"
    for directory in (diagnostics_dir, manifests_dir, contrast_dir):
        directory.mkdir(parents=True, exist_ok=True)

    child_env = {
        **os.environ,
        "PYTHONPATH": str(REPO_SRC) + os.pathsep + os.environ.get("PYTHONPATH", ""),
    }
    children: list[subprocess.Popen[str]] = []
    checks: list[tuple[str, bool, str]] = []
    evidence: dict[str, Any] = {
        "run_dir": str(run_dir),
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "node": host_name(),
        "python": sys.version.split()[0],
        "group_paths": {key: str(path) for key, path in group_paths.items()},
    }

    try:
        holder = _start_child(HOLDER_CHILD, group_paths["A_same_pid_current_holder"], env=child_env)
        children.append(holder)
        holder_info = _parse_key_values(holder.stdout.readline())
        holder_pid = int(holder_info["pid"])
        evidence["group_a_holder"] = {"pid": holder_pid, "ready": holder_info}
        _write_marker(
            group_paths["B_same_pid_foreign_owner"],
            OwnerRecord(pid=holder_pid, hostname=FOREIGN_HOST, mode="exclusive", start=FOREIGN_START),
        )

        sleeper = _start_child(SLEEPER_CHILD, env=child_env)
        children.append(sleeper)
        sleeper_info = _parse_key_values(sleeper.stdout.readline())
        sleeper_pid = int(sleeper_info["pid"])
        evidence["group_c_target"] = {"pid": sleeper_pid, "start": int(sleeper_info["start"])}
        _write_marker(
            group_paths["C_local_missing_generation"],
            OwnerRecord(pid=sleeper_pid, hostname=host_name(), mode="exclusive"),
        )

        dead_result = subprocess.run(
            [sys.executable, "-c", DEAD_CHILD],
            check=True,
            capture_output=True,
            text=True,
            env=child_env,
            timeout=30,
        )
        dead_info = _parse_key_values(dead_result.stdout.strip().splitlines()[-1])
        dead_pid = int(dead_info["pid"])
        dead_start = int(dead_info["start"])
        evidence["group_d_dead_child"] = {"pid": dead_pid, "start": dead_start}
        _write_marker(
            group_paths["D_local_dead_owner"],
            OwnerRecord(pid=dead_pid, hostname=host_name(), mode="exclusive", start=dead_start),
        )
        time.sleep(0.1)

        before_manifest = manifest(share)
        write_json(manifests_dir / "before.json", before_manifest)

        report = build_report(list(group_paths.values()))
        write_json(diagnostics_dir / "report.json", report.to_dict())
        (diagnostics_dir / "report.txt").write_text(render_text(report), encoding="utf-8")
        findings_by_path = {str(Path(finding.path).resolve()): finding for finding in report.findings}
        verdict_by_group = {group: findings_by_path[str(path.resolve())].verdict for group, path in group_paths.items()}
        evidence["system_probe_verdicts"] = verdict_by_group

        controlled = inspect_path(
            group_paths["A_same_pid_current_holder"],
            probe=ControlledUnavailableProbe("process identity query suppressed by baseline drill"),
        )
        write_json(diagnostics_dir / "controlled-probe-inconclusive.json", controlled.to_dict())
        evidence["controlled_probe_verdict"] = controlled.verdict

        cli_json_path = diagnostics_dir / "cli-report.json"
        cli_json = _run_cli_json(share, cli_json_path, env=child_env)
        cli_by_path = {str(Path(item["path"]).resolve()): item["verdict"] for item in cli_json["findings"]}
        cli_text = subprocess.run(
            [sys.executable, "-m", "filelock.diagnose", "--recursive", str(share)],
            check=True,
            capture_output=True,
            text=True,
            env=child_env,
            cwd=REPO_ROOT,
            timeout=30,
        )
        (diagnostics_dir / "cli-report.txt").write_text(cli_text.stdout, encoding="utf-8")
        expected_cli = {
            str(path.resolve()): verdict
            for path, verdict in zip(group_paths.values(), verdict_by_group.values(), strict=True)
        }
        cli_matches = cli_by_path == expected_cli
        evidence["cli_verdicts"] = cli_by_path

        after_manifest = manifest(share)
        write_json(manifests_dir / "after.json", after_manifest)
        manifest_diff = compare_manifests(before_manifest, after_manifest)
        write_json(manifests_dir / "manifest-diff.json", manifest_diff)
        evidence["read_only_manifest_unchanged"] = manifest_diff["unchanged"]

        contention = demonstrate_live_contention(group_paths["A_same_pid_current_holder"])
        write_json(contrast_dir / "live-contention.json", contention)
        takeover = demonstrate_dead_takeover(
            group_paths["D_local_dead_owner"], contrast_dir / "dead-copy" / "lock.mark", contrast_dir
        )
        write_json(contrast_dir / "dead-takeover.json", takeover)
        evidence["acquire_contrast"] = {"live_contention": contention, "dead_takeover": takeover}

        checks = [
            (
                "A 真实持有归当前节点",
                verdict_by_group["A_same_pid_current_holder"] == "confirmed_local_holder",
                verdict_by_group["A_same_pid_current_holder"],
            ),
            (
                "B 同号不同归属判为外节点",
                verdict_by_group["B_same_pid_foreign_owner"] == "foreign_node_owner",
                verdict_by_group["B_same_pid_foreign_owner"],
            ),
            (
                "C 缺代次证据保留复核",
                verdict_by_group["C_local_missing_generation"] == "local_generation_unconfirmed",
                verdict_by_group["C_local_missing_generation"],
            ),
            (
                "D 已退出持有者标记为 stale 候选",
                verdict_by_group["D_local_dead_owner"] == "local_owner_not_running",
                verdict_by_group["D_local_dead_owner"],
            ),
            ("受控探测无法确认保留未知", controlled.verdict == "identity_probe_inconclusive", controlled.verdict),
            ("CLI 与 API 结论一致", cli_matches, json.dumps(cli_by_path, ensure_ascii=False)),
            (
                "读报前后现场标记完全相同",
                manifest_diff["unchanged"],
                json.dumps(manifest_diff["changed"], ensure_ascii=False),
            ),
            (
                "旧取锁对活持有者超时且不改标记",
                contention["timed_out"] and contention["marker_unchanged"],
                json.dumps({k: contention[k] for k in ("timed_out", "error", "marker_unchanged")}, ensure_ascii=False),
            ),
            (
                "旧取锁对死标记发生接管改写",
                takeover["acquired"] and takeover["marker_replaced"],
                json.dumps({k: takeover[k] for k in ("acquired", "marker_replaced", "marker_removed_on_release")}),
            ),
        ]
        evidence["checks"] = [{"name": name, "passed": passed, "detail": detail} for name, passed, detail in checks]
        write_json(run_dir / "evidence.json", evidence)

        report_md = render_markdown(
            evidence, report, controlled, before_manifest, after_manifest, manifest_diff, checks
        )
        (run_dir / "REPORT.md").write_text(report_md, encoding="utf-8")
        args.out.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(run_dir / "REPORT.md", args.out / "REPORT.md")
        shutil.copyfile(diagnostics_dir / "report.json", args.out / "report.json")
        shutil.copyfile(run_dir / "evidence.json", args.out / "evidence.json")

        print(f"baseline evidence written to {run_dir}")
        for name, passed, detail in checks:
            print(f"[{'PASS' if passed else 'FAIL'}] {name} -> {detail}")
        return 0 if all(passed for _, passed, _ in checks) else 1
    finally:
        if not args.keep_children:
            for child in children:
                _stop_child(child)


def _start_child(code: str, *args: Path, env: dict[str, str]) -> subprocess.Popen[str]:
    return subprocess.Popen(
        [sys.executable, "-c", code, *map(str, args)],
        stdout=subprocess.PIPE,
        text=True,
        env=env,
        cwd=REPO_ROOT,
    )


def _stop_child(child: subprocess.Popen[str]) -> None:
    if child.poll() is not None:
        return
    child.terminate()
    try:
        child.wait(timeout=10)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait(timeout=10)


def _parse_key_values(line: str) -> dict[str, str]:
    return dict(token.split("=", 1) for token in line.strip().split() if "=" in token)


def _write_marker(path: Path, record: OwnerRecord) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(encode_marker(record))


def _file_entry(path: Path, root: Path) -> dict[str, Any]:
    st = os.lstat(path)
    digest = hashlib.sha256(path.read_bytes()).hexdigest() if stat.S_ISREG(st.st_mode) else None
    return {
        "relative_path": path.relative_to(root).as_posix(),
        "dev": st.st_dev,
        "ino": st.st_ino,
        "mode": st.st_mode,
        "size": st.st_size,
        "mtime_ns": st.st_mtime_ns,
        "ctime_ns": st.st_ctime_ns,
        "sha256": digest,
    }


def manifest(root: Path) -> dict[str, Any]:
    entries = [_file_entry(path, root) for path in sorted(root.rglob("*")) if path.is_symlink() or path.is_file()]
    return {"root": str(root), "entries": entries}


def compare_manifests(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    before_by_path = {entry["relative_path"]: entry for entry in before["entries"]}
    after_by_path = {entry["relative_path"]: entry for entry in after["entries"]}
    changed = [
        {"path": relative_path, "before": before_by_path.get(relative_path), "after": after_by_path.get(relative_path)}
        for relative_path in sorted(before_by_path.keys() | after_by_path.keys())
        if before_by_path.get(relative_path) != after_by_path.get(relative_path)
    ]
    return {"unchanged": not changed, "changed": changed}


def write_json(path: Path, payload: object) -> None:
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _run_cli_json(share: Path, output_path: Path, env: dict[str, str]) -> dict[str, Any]:
    result = subprocess.run(
        [sys.executable, "-m", "filelock.diagnose", "--json", "--recursive", str(share)],
        check=True,
        capture_output=True,
        text=True,
        env=env,
        cwd=REPO_ROOT,
        timeout=30,
    )
    output_path.write_text(result.stdout, encoding="utf-8")
    return json.loads(result.stdout)


def demonstrate_live_contention(marker_path: Path) -> dict[str, Any]:
    root = marker_path.parent.parent
    before = _file_entry(marker_path, root)
    contender = MarkerSoftFileLock(str(marker_path))
    timed_out = False
    error: str | None = None
    started = time.monotonic()
    try:
        contender.acquire(timeout=0.8)
    except Timeout as exc:
        timed_out = True
        error = f"{type(exc).__name__}: {exc}"
    elapsed = time.monotonic() - started
    after = _file_entry(marker_path, root)
    return {
        "approach": "MarkerSoftFileLock(path).acquire(timeout=0.8)",
        "timed_out": timed_out,
        "error": error,
        "elapsed_seconds": round(elapsed, 3),
        "marker_unchanged": before == after,
        "before": before,
        "after": after,
    }


def demonstrate_dead_takeover(source_marker: Path, copy_path: Path, contrast_dir: Path) -> dict[str, Any]:
    copy_path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source_marker, copy_path)
    before = _file_entry(copy_path, copy_path.parent)
    lock = MarkerSoftFileLock(str(copy_path))
    lock.acquire(timeout=5)
    held_stat = os.lstat(copy_path)
    held_content = copy_path.read_text(encoding="utf-8")
    (contrast_dir / "while-held-marker.txt").write_text(held_content, encoding="utf-8")
    while_held = {
        "ino": held_stat.st_ino,
        "mtime_ns": held_stat.st_mtime_ns,
        "content": held_content,
        "driver_pid": os.getpid(),
        "held_by_us": lock.is_lock_held_by_us,
    }
    lock.release()
    after_exists = copy_path.exists()
    after = _file_entry(copy_path, copy_path.parent) if after_exists else None
    held_hash = hashlib.sha256(held_content.encode()).hexdigest()
    return {
        "approach": "MarkerSoftFileLock(dead_copy).acquire(timeout=5) then release()",
        "acquired": True,
        "held_by_us": while_held["held_by_us"],
        "before": before,
        "while_held": while_held,
        "after_release_exists": after_exists,
        "after": after,
        "marker_replaced": before["ino"] != held_stat.st_ino or before["sha256"] != held_hash,
        "marker_removed_on_release": not after_exists,
    }


def render_markdown(  # ruff:ignore[too-many-arguments, too-many-positional-arguments]  # report sections share one evidence bundle
    evidence: dict[str, Any],
    report: BaselineReport,
    controlled: OwnershipFinding,
    before_manifest: dict[str, Any],
    after_manifest: dict[str, Any],
    manifest_diff: dict[str, Any],
    checks: list[tuple[str, bool, str]],
) -> str:
    finding_by_group = {
        group: next(item for item in report.findings if item.path == evidence["group_paths"][group])
        for group in evidence["group_paths"]
    }
    group_labels = [
        ("A_same_pid_current_holder", "A 同号·当前节点真实持有", evidence["group_a_holder"]["pid"]),
        ("B_same_pid_foreign_owner", "B 同号·外节点归属（同一 PID）", evidence["group_a_holder"]["pid"]),
        ("C_local_missing_generation", "C 当前节点·缺进程代次", evidence["group_c_target"]["pid"]),
        ("D_local_dead_owner", "D 当前节点·持有者已退出", evidence["group_d_dead_child"]["pid"]),
    ]
    state_phrase = (
        "完全一致——读报过程未创建或改动任何标记"
        if manifest_diff["unchanged"]
        else "存在差异，见 manifests/manifest-diff.json"
    )
    lines = [
        "# 锁标记归属基线证据报告",
        "",
        f"- 运行时间（UTC）：{evidence['generated_at']}",
        f"- 当前节点身份 `host_name()`：`{evidence['node']}`",
        f"- 解释器：Python {evidence['python']}（{sys.platform}）",
        f"- 证据目录：`{evidence['run_dir']}`",
        "",
        "## 结论一览",
        "",
        "| 材料组 | 记录 PID | 记录归属 host | 系统探测（alive / current_start） | 诊断判定 | 待复核 |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for group, label, _pid in group_labels:
        finding = finding_by_group[group]
        lines.append(
            f"| {label} | {finding.pid} | `{finding.recorded_host}` | "
            f"{finding.probe_alive} / `{finding.current_start}` | "
            f"`{finding.verdict}` | {'是' if finding.review_required else '否'} |"
        )

    before_by_path = {entry["relative_path"]: entry for entry in before_manifest["entries"]}
    after_by_path = {entry["relative_path"]: entry for entry in after_manifest["entries"]}
    contention = evidence["acquire_contrast"]["live_contention"]
    takeover = evidence["acquire_contrast"]["dead_takeover"]
    lines.extend([
        "",
        "## 同号而归属不同的两组本地材料",
        "",
        (
            f"材料 A（`01-same-pid-current-node/lock.mark`）由本节点上的真实持锁子进程 PID "
            f"{evidence['group_a_holder']['pid']} 经 `MarkerSoftFileLock` 写入：host 等于当前节点身份，"
            "进程存活且 start 代次令牌与系统读取一致，诊断判定 `confirmed_local_holder`——真实持有归当前节点有 "
            "host、liveness、generation 三重证据。"
        ),
        "",
        (
            f"材料 B（`02-same-pid-foreign-node/lock.mark`）记录同一个 PID "
            f"{evidence['group_a_holder']['pid']}，但 host 为 `{FOREIGN_HOST}`、start 为另一代次值。"
            "归属以标记记录的主机/命名空间为准；即使本机探测到同号 PID 存活，诊断仍判定 "
            "`foreign_node_owner`，并把本机同号 PID 的探测结果写进证据原因。"
        ),
        "",
        "## 受控探测无法确认",
        "",
        (
            f"对材料 A 注入受控探测（`{controlled.probe_alive_error}`）后，同一标记的判定变为 "
            f"`{controlled.verdict}` 且 `review_required=true`：探测拿不到进程身份时报告保留未知并解释原因，"
            "不猜测归属。材料 C 是真实的证据缺口：标记缺少 `start` 代次字段，尽管目标 PID "
            f"{evidence['group_c_target']['pid']} 存活，仍无法排除重启后 PID 被重新分配，"
            "判定 `local_generation_unconfirmed`，列入待复核。"
        ),
        "",
        "## 读报前后现场状态对照",
        "",
        (f"诊断 API 与 CLI 读取前后对 `share/` 全量清单（dev/inode/mtime/ctime/sha256）比对：**{state_phrase}**。"),
        "",
        "| 文件 | 前 sha256 | 后 sha256 | inode 一致 |",
        "| --- | --- | --- | --- |",
    ])
    for relative_path in sorted(before_by_path):
        old = before_by_path[relative_path]
        new = after_by_path.get(relative_path, {})
        lines.append(
            f"| `{relative_path}` | `{old['sha256'][:20]}` | `{str(new.get('sha256'))[:20]}` | "
            f"{'是' if old['ino'] == new.get('ino') else '否'} |"
        )
    lines.extend([
        "",
        "## 现有取锁方式的现场对照",
        "",
        (
            f"- 对真实持有材料 A 执行 `MarkerSoftFileLock(...).acquire(timeout=0.8)`："
            f"`timed_out={contention['timed_out']}`（{contention['error']}，耗时 "
            f"{contention['elapsed_seconds']}s），尝试前后标记清单一致（`marker_unchanged={contention['marker_unchanged']}`）"
            "——用取锁方式排查会真实进入锁争用。"
        ),
        (
            f"- 对材料 D 的副本执行同样的取锁：库判定原持有者 PID {evidence['group_d_dead_child']['pid']} 已退出并执行 "
            "stale 接管，标记 inode 由 "
            f"{takeover['before']['ino']} 变为 {takeover['while_held']['ino']}、内容改写为驱动进程 PID "
            f"{takeover['while_held']['driver_pid']} 的记录（`marker_replaced={takeover['marker_replaced']}`，"
            f"`held_by_us={takeover['held_by_us']}`），释放后标记被删除"
            f"（`marker_removed_on_release={takeover['marker_removed_on_release']}`）。"
            "这证明取锁式排查会接管/建立文件标记；只读入口不做任何这类动作。"
        ),
        "",
        "## 自检结果",
        "",
        "| 检查项 | 结果 | 观测 |",
        "| --- | --- | --- |",
    ])
    for name, passed, detail in checks:
        display = detail if len(detail) <= _DETAIL_CELL_LIMIT else detail[: _DETAIL_CELL_LIMIT - 3] + "…"
        lines.append(f"| {name} | {'PASS' if passed else 'FAIL'} | `{display}` |")
    lines.extend([
        "",
        (
            "> 注：上表的存活探测取自脚本运行期间的辅助进程；驱动结束时回收这些进程，"
            "`diagnostics/report.json` 与本报告冻结了当时的判定。重新运行脚本会生成全新 PID 的材料与新的 run 目录。"
        ),
        "",
        "## 复现方式",
        "",
        "```bash",
        ".venv/bin/python tasks/lock_ownership_baseline.py",
        ".venv/bin/python -m filelock.diagnose --json --recursive baseline-evidence/<run>/share",
        "```",
        "",
        (
            "诊断入口只使用 `lstat` 与 `O_RDONLY|O_NOFOLLOW|O_NONBLOCK` 读取，不导入取锁/恢复路径，"
            "因此不会创建、接管或删除标记。"
        ),
        "",
    ])
    return "\n".join(lines)


if __name__ == "__main__":
    raise SystemExit(main())
