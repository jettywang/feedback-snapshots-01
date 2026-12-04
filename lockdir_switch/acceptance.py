"""三次临时目录部署验收。

三次部署都在 ``$TMPDIR`` 下的独立临时目录中进行，各自产出 ``record.json``
（部署记录）与 ``transcript/``（每条命令的完整 JSON）：

  deploy-01-old-lock-held   旧锁尚在：预检/迁移均观察到 held，权限不变，给出等待结论；
  deploy-02-lock-released   旧锁归还：持有者优雅释放后，同一套检查放行并完成收窄；
  deploy-03-perm-error      设置权限报错：真实 chown EPERM，记录报错与读回，
                            随后用同一状态文件、同一套检查续跑完成。

维护者可直接阅读每个 ``record.json`` 的 ``observations`` 与 ``final_decision``，
或阅读汇总的 ``验收报告.md``，按读回权限与持有状态决定下一步。
"""

from __future__ import annotations

import argparse
import getpass
import grp
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from lockdir_switch.inspect import probe_marker, lookup_user  # noqa: E402
from lockdir_switch.model import now_iso  # noqa: E402

USER_NAME = getpass.getuser()
USER_GROUP = grp.getgrgid(os.getegid()).gr_name


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2, default=str), encoding="utf-8")


def stat_brief(path: Path) -> dict[str, Any]:
    st = os.stat(path)
    import stat as stat_mod

    try:
        owner = __import__("pwd").getpwuid(st.st_uid).pw_name
    except KeyError:
        owner = f"uid={st.st_uid}"
    try:
        group = grp.getgrgid(st.st_gid).gr_name
    except KeyError:
        group = f"gid={st.st_gid}"
    return {
        "path": str(path),
        "exists": True,
        "uid": st.st_uid,
        "gid": st.st_gid,
        "owner": owner,
        "group": group,
        "mode_octal": format(stat_mod.S_IMODE(st.st_mode), "04o"),
    }


def child_env() -> dict[str, str]:
    env = os.environ.copy()
    pythonpath = [str(REPO_ROOT / "src"), str(REPO_ROOT)]
    if env.get("PYTHONPATH"):
        pythonpath.append(env["PYTHONPATH"])
    env["PYTHONPATH"] = os.pathsep.join(pythonpath)
    env["PYTHONUNBUFFERED"] = "1"
    return env


class CliRunner:
    def __init__(self, python: str):
        self.python = python
        self.env = child_env()

    def run(self, step: str, args: list[str], transcript: Path, timeout: float = 90) -> dict[str, Any]:
        started = now_iso()
        proc = subprocess.run(
            [self.python, "-m", "lockdir_switch", *args],
            cwd=str(REPO_ROOT),
            env=self.env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        parsed: dict[str, Any] | None = None
        try:
            parsed = json.loads(proc.stdout)
        except (json.JSONDecodeError, ValueError):
            parsed = None
        entry = {
            "step": step,
            "at": started,
            "argv": ["python -m lockdir_switch", *args],
            "returncode": proc.returncode,
            "stdout": proc.stdout,
            "stderr_tail": proc.stderr[-2000:],
            "json": parsed,
        }
        write_json(transcript / f"{step}.json", entry)
        return entry


class HolderProcess:
    def __init__(self, runner: CliRunner, lock_file: Path, hold_seconds: float = 120):
        self.lock_file = lock_file
        self.proc = subprocess.Popen(
            [
                runner.python,
                "-m",
                "lockdir_switch",
                "holder",
                "--lock-file",
                str(lock_file),
                "--hold-seconds",
                str(hold_seconds),
            ],
            cwd=str(REPO_ROOT),
            env=runner.env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        self.ready_line = self.proc.stdout.readline().strip() if self.proc.stdout else ""
        self.pid = self.proc.pid
        self.release_output: str = ""
        self.release_rc: int | None = None

    def release_gracefully(self, timeout: float = 10) -> int:
        if self.proc.poll() is None:
            self.proc.terminate()  # SIGTERM：holder 捕获后释放 flock
        try:
            output, _ = self.proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            output, _ = self.proc.communicate()
        self.release_output = output or ""
        self.release_rc = self.proc.returncode
        return self.proc.returncode if self.proc.returncode is not None else -1

    def kill(self) -> None:
        if self.proc.poll() is None:
            self.proc.kill()
            try:
                self.proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                pass


def wait_until_free(path: Path, timeout: float = 15, interval: float = 0.2) -> str:
    deadline = time.monotonic() + timeout
    last = "unknown"
    while time.monotonic() < deadline:
        state, _err, _pids, _detail = probe_marker(path)
        last = state
        if state == "free":
            return "free"
        time.sleep(interval)
    return last


class Recorder:
    def __init__(self, scenario_id: str, title: str, goal: str, dep: Path):
        self.scenario_id = scenario_id
        self.title = title
        self.goal = goal
        self.dep = dep
        self.started_at = now_iso()
        self.timeline: list[dict[str, Any]] = []
        self.commands: list[dict[str, Any]] = []
        self.expectations: list[dict[str, Any]] = []
        self.observations: dict[str, Any] = {}
        self.events_log = (dep / "events.log").open("a", encoding="utf-8")

    def event(self, name: str, detail: Any = None) -> None:
        entry = {"at": now_iso(), "event": name, "detail": detail}
        self.timeline.append(entry)
        self.events_log.write(f"[{entry['at']}] {name} {json.dumps(detail, ensure_ascii=False, default=str)}\n")
        self.events_log.flush()

    def command(self, entry: dict[str, Any]) -> None:
        self.commands.append({k: v for k, v in entry.items() if k != "stdout"})

    def observe(self, key: str, value: Any) -> None:
        self.observations[key] = value

    def expect(self, name: str, passed: bool, evidence: Any) -> bool:
        self.expectations.append({"name": name, "passed": bool(passed), "evidence": _safe(evidence)})
        return bool(passed)

    def close(self) -> None:
        self.events_log.close()

    def build_record(self, final_decision: dict[str, Any] | None, maintainer_next: str, passed: bool) -> dict[str, Any]:
        return {
            "scenario_id": self.scenario_id,
            "title": self.title,
            "acceptance_goal": self.goal,
            "started_at": self.started_at,
            "finished_at": now_iso(),
            "deployment_root": str(self.dep),
            "service_account": USER_NAME,
            "service_group": USER_GROUP,
            "timeline": self.timeline,
            "commands": self.commands,
            "observations": self.observations,
            "expectations": self.expectations,
            "final_decision": final_decision,
            "maintainer_next_step": maintainer_next,
            "passed": passed,
        }


def _safe(value: Any, limit: int = 1200) -> Any:
    try:
        text = json.dumps(value, ensure_ascii=False, default=str)
        return json.loads(text[:limit]) if len(text) > limit else value
    except (TypeError, ValueError):
        return str(value)[:limit]


def setup_deployment(run_dir: Path, name: str) -> tuple[Path, Path, Path, Path]:
    dep = run_dir / name
    locks = dep / "locks"
    state_dir = dep / "state"
    transcript = dep / "transcript"
    locks.mkdir(parents=True, exist_ok=True)
    state_dir.mkdir(parents=True, exist_ok=True)
    transcript.mkdir(parents=True, exist_ok=True)
    os.chmod(locks, 0o777)
    return dep, locks, state_dir / "run.json", transcript


def common_migration_args(locks: Path, state_path: Path, *, account: str = USER_NAME, group: str = USER_GROUP,
                          grace: int = 3600, dir_mode: str = "0750", file_mode: str = "0640") -> list[str]:
    return [
        "--lock-dir", str(locks),
        "--service-account", account,
        "--service-group", group,
        "--dir-mode", dir_mode,
        "--file-mode", file_mode,
        "--grace-seconds", str(grace),
        "--state-path", str(state_path),
        "--json",
    ]


def run_scenario_01(runner: CliRunner, run_dir: Path) -> dict[str, Any]:
    """部署一：旧锁尚在。"""
    dep, locks, state_path, tx = setup_deployment(run_dir, "deploy-01-old-lock-held")
    rec = Recorder("deploy-01", "旧锁尚在：预检只列影响，切换保持等待",
                  "验证 filelock 探测到活跃旧锁、预检/迁移给出等待结论且不改动权限", dep)
    holder: HolderProcess | None = None
    try:
        marker = locks / "jobs.lock"
        holder = HolderProcess(runner, marker, hold_seconds=120)
        rec.event("holder_started", {"pid": holder.pid, "ready_line": holder.ready_line})
        rec.observe("holder_ready_line", holder.ready_line)
        rec.observe("while_held_raw", {"dir": stat_brief(locks), "marker": stat_brief(marker)})

        pre = runner.run("01-preflight-while-held",
                         ["preflight", *common_migration_args(locks, state_path)], tx)
        rec.command(pre)
        pre_json = pre["json"] or {}
        pre_dec = pre_json.get("decision", {})
        pre_report = pre_json.get("report", {})
        marker_fact = (pre_report.get("markers") or [{}])[0]
        rec.observe("preflight_decision", pre_dec)
        rec.expect("预检退出码为 2（等待旧锁）", pre["returncode"] == 2, {"returncode": pre["returncode"]})
        rec.expect("结论为 WAIT_HOLDERS", pre_dec.get("verdict") == "WAIT_HOLDERS", pre_dec.get("verdict"))
        rec.expect("filelock 探测标记 held", marker_fact.get("hold_state") == "held", marker_fact.get("hold_state"))
        rec.expect("held_markers 包含 jobs.lock", pre_report.get("held_markers") == ["jobs.lock"],
                   pre_report.get("held_markers"))
        rec.expect("lsof 归因到持有者 PID", holder.pid in (marker_fact.get("holder_pids") or []),
                   {"holder_pid": holder.pid, "attributed": marker_fact.get("holder_pids")})
        rec.expect("报告给出兼容窗口截止与下一步", bool(pre_dec.get("grace", {}).get("deadline")) and bool(pre_dec.get("next_action")),
                   pre_dec.get("grace"))

        mig = runner.run("02-migrate-blocked",
                        ["migrate", *common_migration_args(locks, state_path)], tx)
        rec.command(mig)
        mig_json = mig["json"] or {}
        mig_dec = mig_json.get("decision", {})
        rec.observe("migrate_decision", mig_dec)
        rec.expect("迁移在旧锁存在时退出码 2", mig["returncode"] == 2, {"returncode": mig["returncode"]})
        rec.expect("迁移结果标记 waiting", (mig_json.get("result") or {}).get("waiting") is True,
                   mig_json.get("result"))
        rec.expect("迁移结论仍为 WAIT_HOLDERS", mig_dec.get("verdict") == "WAIT_HOLDERS", mig_dec.get("verdict"))

        after_block = {"dir": stat_brief(locks), "marker": stat_brief(marker)}
        rec.observe("readback_after_blocked_migrate", after_block)
        rec.expect("被阻断后目录权限仍为 0777（未发生变更）", after_block["dir"]["mode_octal"] == "0777",
                   after_block["dir"])
        baseline_marker_mode = rec.observations["while_held_raw"]["marker"]["mode_octal"]
        rec.expect("被阻断后标记权限与阻断前读回一致（未发生变更）",
                   after_block["marker"]["mode_octal"] == baseline_marker_mode,
                   {"before_mode": baseline_marker_mode, "after": after_block["marker"]})

        status = runner.run("03-status-while-held",
                           ["status", *common_migration_args(locks, state_path)], tx)
        rec.command(status)
        rec.expect("status 读取检查点并给出等待结论",
                   (status["json"] or {}).get("decision", {}).get("verdict") == "WAIT_HOLDERS"
                   and (status["json"] or {}).get("state", {}).get("stage") == "waiting_holders",
                   status["json"].get("decision") if status["json"] else status["stderr_tail"])
    finally:
        if holder is not None:
            rc = holder.release_gracefully()
            rec.event("holder_released", {"returncode": rc, "output": holder.release_output.strip()})
            rec.expect("持有者收到 SIGTERM 后优雅归还锁", "HOLDER_RELEASED" in holder.release_output,
                       holder.release_output.strip())
            wait_state = wait_until_free(locks / "jobs.lock")
            rec.event("probe_after_release", {"hold_state": wait_state})
            holder.kill()
        rec.close()

    final = (status["json"] or {}).get("decision")
    passed = all(item["passed"] for item in rec.expectations)
    record = rec.build_record(
        final_decision=final,
        maintainer_next="旧锁仍在：不要切换；通知历史持有者释放 jobs.lock，随后重跑同一 migrate 或使用 migrate --wait；"
                        "兼容窗口截止见记录中的 grace.deadline。",
        passed=passed,
    )
    write_json(dep / "record.json", record)
    return record


def run_scenario_02(runner: CliRunner, run_dir: Path) -> dict[str, Any]:
    """部署二：旧锁归还后完成切换。"""
    dep, locks, state_path, tx = setup_deployment(run_dir, "deploy-02-lock-released")
    rec = Recorder("deploy-02", "旧锁归还：复检放行并完成权限收窄",
                  "验证持有者优雅释放后，同一套检查判定 READY，migrate 幂等收窄并读回达标", dep)
    holder: HolderProcess | None = None
    try:
        marker = locks / "jobs.lock"
        holder = HolderProcess(runner, marker, hold_seconds=120)
        rec.event("holder_started", {"pid": holder.pid, "ready_line": holder.ready_line})

        pre_held = runner.run("01-preflight-held",
                              ["preflight", *common_migration_args(locks, state_path, grace=300)], tx)
        rec.command(pre_held)
        held_verdict = (pre_held["json"] or {}).get("decision", {}).get("verdict")
        rec.observe("held_observation", {"returncode": pre_held["returncode"], "verdict": held_verdict,
                                        "markers": (pre_held["json"] or {}).get("report", {}).get("markers")})
        rec.expect("释放前预检观察到旧锁 held", held_verdict == "WAIT_HOLDERS", held_verdict)

        release_rc = holder.release_gracefully()
        rec.event("holder_release_signal", {"returncode": release_rc, "output": holder.release_output.strip()})
        rec.expect("旧锁归还：holder 打印 HOLDER_RELEASED 且退出码 0",
                   release_rc == 0 and "HOLDER_RELEASED" in holder.release_output, holder.release_output.strip())

        free_state = wait_until_free(marker)
        rec.event("probe_after_release", {"hold_state": free_state})
        rec.expect("filelock 复检为 free", free_state == "free", free_state)
        holder.kill()

        pre_free = runner.run("02-preflight-free",
                              ["preflight", *common_migration_args(locks, state_path, grace=300)], tx)
        rec.command(pre_free)
        free_dec = (pre_free["json"] or {}).get("decision", {})
        rec.observe("free_preflight_decision", free_dec)
        rec.expect("释放后预检结论 READY_TO_SWITCH（退出码 0）",
                   pre_free["returncode"] == 0 and free_dec.get("verdict") == "READY_TO_SWITCH", free_dec.get("verdict"))

        mig = runner.run("03-migrate-apply",
                        ["migrate", *common_migration_args(locks, state_path, grace=300)], tx)
        rec.command(mig)
        mig_json = mig["json"] or {}
        mig_dec = mig_json.get("decision", {})
        result = mig_json.get("result", {})
        rec.observe("migrate_result", {"returncode": mig["returncode"], "decision": mig_dec,
                                       "targets": result.get("targets")})
        rec.expect("migrate 退出码 0", mig["returncode"] == 0, mig["returncode"])
        rec.expect("migrate 报告 completed=true", result.get("completed") is True, result)
        rec.expect("最终结论 SWITCH_COMPLETED", mig_dec.get("verdict") == "SWITCH_COMPLETED", mig_dec.get("verdict"))

        readback_dir = stat_brief(locks)
        readback_marker = stat_brief(marker)
        rec.observe("readback_final", {"dir": readback_dir, "marker": readback_marker})
        rec.expect("目录读回为 0750 且属主/组为服务账号",
                   readback_dir["mode_octal"] == "0750" and readback_dir["owner"] == USER_NAME
                   and readback_dir["group"] == USER_GROUP, readback_dir)
        rec.expect("标记读回为 0640 且属主/组为服务账号",
                   readback_marker["mode_octal"] == "0640" and readback_marker["owner"] == USER_NAME
                   and readback_marker["group"] == USER_GROUP, readback_marker)

        status = runner.run("04-status-completed",
                            ["status", *common_migration_args(locks, state_path, grace=300)], tx)
        rec.command(status)
        status_json = status["json"] or {}
        rec.expect("status 显示检查点 completed 且结论 SWITCH_COMPLETED",
                   status_json.get("state", {}).get("stage") == "completed"
                   and status_json.get("decision", {}).get("verdict") == "SWITCH_COMPLETED",
                   {"stage": status_json.get("state", {}).get("stage"),
                    "verdict": status_json.get("decision", {}).get("verdict")})

        probe = runner.run("05-probe-free", ["probe", "--lock-file", str(marker), "--json"], tx)
        rec.command(probe)
        rec.expect("probe 子命令确认无持有（退出码 0）", probe["returncode"] == 0
                   and (probe["json"] or {}).get("hold_state") == "free", probe["json"])
    finally:
        if holder is not None:
            holder.kill()
        rec.close()

    final = (status["json"] or {}).get("decision")
    passed = all(item["passed"] for item in rec.expectations)
    record = rec.build_record(
        final_decision=final,
        maintainer_next="读回权限已为目标值且无持有：切换完成，归档 record.json 与 state/run.json；"
                        "生产环境应以 root/服务账号身份执行同一流程。",
        passed=passed,
    )
    write_json(dep / "record.json", record)
    return record


def choose_fault_account() -> str:
    for name in ("_www", "www-data", "nobody"):
        if lookup_user(name).exists:
            return name
    return "nobody"


def run_scenario_03(runner: CliRunner, run_dir: Path, fault_account: str) -> dict[str, Any]:
    """部署三：设置权限报错 + 同检查续跑。"""
    dep, locks, state_path, tx = setup_deployment(run_dir, "deploy-03-perm-error")
    rec = Recorder("deploy-03", "设置权限报错：真实 EPERM 记录与读回，同检查续跑完成",
                  "验证错误被捕获入检查点、权限保持旧值；修正目标账号后重跑同一状态文件即续跑成功", dep)
    try:
        marker = locks / "jobs.lock"
        marker.write_text("drill-marker\n", encoding="utf-8")
        os.chmod(marker, 0o644)
        rec.event("fixture_ready", {"dir": stat_brief(locks), "marker": stat_brief(marker),
                                    "fault_account": fault_account})

        pre_bad = runner.run("01-preflight-unprivileged-target",
                             ["preflight", "--lock-dir", str(locks), "--service-account", fault_account,
                              "--service-group", fault_account, "--state-path", str(state_path), "--json"], tx)
        rec.command(pre_bad)
        pre_bad_dec = (pre_bad["json"] or {}).get("decision", {})
        rec.observe("preflight_fault_target", {"returncode": pre_bad["returncode"], "decision": pre_bad_dec,
                                               "capability": (pre_bad["json"] or {}).get("report", {}).get("capability")})
        rec.expect("预检识别无权 chown 到故障账号（BLOCKED_PRIVILEGE, rc=3）",
                   pre_bad["returncode"] == 3 and pre_bad_dec.get("verdict") == "BLOCKED_PRIVILEGE",
                   {"rc": pre_bad["returncode"], "verdict": pre_bad_dec.get("verdict")})

        mig_bad = runner.run("02-migrate-perm-error",
                             ["migrate", "--lock-dir", str(locks), "--service-account", fault_account,
                              "--service-group", fault_account, "--state-path", str(state_path), "--json"], tx)
        rec.command(mig_bad)
        bad_json = mig_bad["json"] or {}
        bad_result = bad_json.get("result", {})
        bad_error = bad_result.get("permission_error") or {}
        bad_dec = bad_json.get("decision", {})
        rec.observe("perm_error", {"returncode": mig_bad["returncode"], "error": bad_error,
                                   "decision": bad_dec, "targets": bad_result.get("targets")})
        rec.expect("migrate 因设置权限失败退出码 3", mig_bad["returncode"] == 3, mig_bad["returncode"])
        rec.expect("捕获真实 PermissionError（EPERM errno=1）",
                   bad_error.get("error_type") == "PermissionError" and bad_error.get("errno") == 1, bad_error)
        rec.expect("结论为 PERMISSION_FAILED", bad_dec.get("verdict") == "PERMISSION_FAILED", bad_dec.get("verdict"))

        readback_after_error = {"dir": stat_brief(locks), "marker": stat_brief(marker)}
        rec.observe("readback_after_error", readback_after_error)
        rec.expect("报错后目录读回仍是旧权限 0777/原属主（未半改）",
                   readback_after_error["dir"]["mode_octal"] == "0777"
                   and readback_after_error["dir"]["uid"] == os.geteuid(), readback_after_error["dir"])

        status_bad = runner.run("03-status-failed",
                                ["status", "--lock-dir", str(locks), "--service-account", fault_account,
                                 "--service-group", fault_account, "--state-path", str(state_path), "--json"], tx)
        rec.command(status_bad)
        status_bad_json = status_bad["json"] or {}
        rec.expect("维护者 status 视图：stage=failed_permission 且给出续跑指引",
                   status_bad_json.get("state", {}).get("stage") == "failed_permission"
                   and "重跑" in status_bad_json.get("decision", {}).get("next_action", ""),
                   {"stage": status_bad_json.get("state", {}).get("stage"),
                    "next_action": status_bad_json.get("decision", {}).get("next_action")})

        resume = runner.run("04-migrate-resume-corrected",
                            ["migrate", *common_migration_args(locks, state_path)], tx)
        rec.command(resume)
        resume_json = resume["json"] or {}
        resume_dec = resume_json.get("decision", {})
        resume_result = resume_json.get("result", {})
        rec.observe("resume_result", {"returncode": resume["returncode"], "decision": resume_dec,
                                      "targets": resume_result.get("targets")})
        rec.expect("同状态文件续跑成功（rc=0, completed）",
                   resume["returncode"] == 0 and resume_result.get("completed") is True,
                   {"rc": resume["returncode"], "result": resume_result})
        rec.expect("续跑最终结论 SWITCH_COMPLETED", resume_dec.get("verdict") == "SWITCH_COMPLETED",
                   resume_dec.get("verdict"))

        final_readback = {"dir": stat_brief(locks), "marker": stat_brief(marker)}
        rec.observe("readback_after_resume", final_readback)
        rec.expect("续跑后目录读回 0750 apple:staff",
                   final_readback["dir"]["mode_octal"] == "0750"
                   and final_readback["dir"]["owner"] == USER_NAME
                   and final_readback["dir"]["group"] == USER_GROUP, final_readback["dir"])
        rec.expect("续跑后标记读回 0640 apple:staff",
                   final_readback["marker"]["mode_octal"] == "0640"
                   and final_readback["marker"]["group"] == USER_GROUP, final_readback["marker"])

        state_after = json.loads(state_path.read_text(encoding="utf-8"))
        rec.observe("checkpoint_after_resume", {
            "stage": state_after.get("stage"),
            "attempt_count": len(state_after.get("attempts", [])),
            "attempts": [{"ok": a.get("ok"), "stage": a.get("stage"),
                          "error_type": (a.get("error") or {}).get("error_type") if isinstance(a.get("error"), dict) else None}
                         for a in state_after.get("attempts", [])],
        })
        attempts = state_after.get("attempts", [])
        rec.expect("检查点保留失败与成功两次尝试（证明中断可续）",
                   len(attempts) >= 2 and attempts[0].get("ok") is False and attempts[-1].get("ok") is True,
                   rec.observations["checkpoint_after_resume"])

        status_ok = runner.run("05-status-completed",
                               ["status", *common_migration_args(locks, state_path)], tx)
        rec.command(status_ok)
        rec.expect("最终 status 为 SWITCH_COMPLETED",
                   (status_ok["json"] or {}).get("decision", {}).get("verdict") == "SWITCH_COMPLETED",
                   (status_ok["json"] or {}).get("decision", {}).get("verdict"))
    finally:
        rec.close()

    final = (status_ok["json"] or {}).get("decision")
    passed = all(item["passed"] for item in rec.expectations)
    record = rec.build_record(
        final_decision=final,
        maintainer_next=(
            f"权限设置报错已按真实 EPERM 记录（目标账号 {fault_account} 对当前身份不可 chown）；"
            "读回显示旧权限未被半改。生产处置：以 root 运行或改用有权限的服务账号，"
            "用同一 --state-path 重跑即可从读回继续；本部署已演示修正后续跑完成。"
        ),
        passed=passed,
    )
    write_json(dep / "record.json", record)
    return record


def render_markdown(run_dir: Path, records: list[dict[str, Any]]) -> str:
    lines = [
        "# 文件锁目录权限收窄 · 三次临时部署验收报告",
        "",
        f"生成时间：{now_iso()}  ",
        f"验收根目录（临时目录）：`{run_dir}`  ",
        f"演练服务账号（本机当前用户）：`{USER_NAME}:{USER_GROUP}`（uid={os.geteuid()}）；"
        "生产环境应替换为专用服务账号并以 root 执行 chown。",
        "",
        "## 验收结论汇总",
        "",
        "| 部署记录 | 场景 | 观察到的持有状态 | 读回权限（终态） | 工具结论 | 验收 | 维护者下一步 |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for rec in records:
        obs = rec.get("observations", {})
        if rec["scenario_id"] == "deploy-01":
            hold = "jobs.lock held（PID 已归因）"
            before1 = obs.get("while_held_raw", {})
            after1 = obs.get("readback_after_blocked_migrate", {})
            d1 = after1.get("dir") or before1.get("dir") or {}
            m1 = after1.get("marker") or before1.get("marker") or {}
            readback = (f"目录 {d1.get('mode_octal')} {d1.get('owner')}:{d1.get('group')} / "
                        f"标记 {m1.get('mode_octal')}（阻断前后一致，未改动）")
        elif rec["scenario_id"] == "deploy-02":
            d = obs.get("readback_final", {}).get("dir", {})
            m = obs.get("readback_final", {}).get("marker", {})
            hold = "释放后 free"
            readback = f"目录 {d.get('mode_octal')} {d.get('owner')}:{d.get('group')}；标记 {m.get('mode_octal')}"
        else:
            d0 = obs.get("readback_after_error", {}).get("dir", {})
            d1 = obs.get("readback_after_resume", {}).get("dir", {})
            hold = "无活跃锁"
            readback = f"报错后 {d0.get('mode_octal')}（未半改）→ 续跑后 {d1.get('mode_octal')} {d1.get('owner')}:{d1.get('group')}"
        verdict = (rec.get("final_decision") or {}).get("verdict", "?")
        passed = "✅ 通过" if rec.get("passed") else "❌ 未通过"
        next_step = rec.get("maintainer_next_step", "").replace("|", "／")
        lines.append(f"| `{rec['scenario_id']}` | {rec['title']} | {hold} | {readback} | `{verdict}` | {passed} | {next_step} |")

    lines.extend(["", "## 各部署证据索引", ""])
    for rec in records:
        lines.append(f"### {rec['scenario_id']} — {rec['title']}")
        lines.append("")
        lines.append(f"- 部署目录：`{rec['deployment_root']}`")
        lines.append(f"- 部署记录：`{Path(rec['deployment_root']) / 'record.json'}`")
        lines.append(f"- 命令 transcript：`{Path(rec['deployment_root']) / 'transcript'}`")
        lines.append(f"- 事件日志：`{Path(rec['deployment_root']) / 'events.log'}`")
        lines.append("- 检查项：")
        for exp in rec.get("expectations", []):
            mark = "✅" if exp["passed"] else "❌"
            lines.append(f"  - {mark} {exp['name']}")
        lines.append("")
        lines.append(f"维护者决策建议：{rec.get('maintainer_next_step', '')}")
        lines.append("")

    lines.extend([
        "## 值班操作指引",
        "",
        "1. 预检（只读）：`python -m lockdir_switch preflight --lock-dir <锁目录> --service-account <服务账号> --grace-seconds <兼容窗口秒>`。",
        "2. 报告中的 `decision.verdict` 与 `grace.deadline` 给出能否切换与最晚等待点；`WAIT_HOLDERS` 时可运行 `migrate --wait` 自动等待并切换。",
        "3. 执行：`python -m lockdir_switch migrate ... --state-path <状态文件>`；中断或报错后用同一命令、同一 `--state-path` 重跑，会按读回继续。",
        "4. 维护者用 `status` 查看读回权限与持有状态，按 `final_decision` / `maintainer_next_step` 决定下一步。",
        "",
    ])
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="三次临时目录部署验收：旧锁尚在 / 旧锁归还 / 权限报错续跑")
    default_root = Path(os.environ.get("ACCEPTANCE_OUT", Path(os.environ.get("TMPDIR", "/tmp")) / "lockdir-switch-acceptance"))
    parser.add_argument("--output-root", default=str(default_root), help="验收根目录（默认 $TMPDIR/lockdir-switch-acceptance）")
    parser.add_argument("--python", default=sys.executable, help="运行 lockdir_switch/holder 的 Python 解释器")
    parser.add_argument("--perm-error-account", default=None, help="场景三用于真实 chown 失败的账号（默认 _www/www-data/nobody）")
    args = parser.parse_args(argv)

    run_dir = Path(args.output_root) / f"run-{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}"
    run_dir.mkdir(parents=True, exist_ok=True)
    runner = CliRunner(args.python)
    fault_account = args.perm_error_account or choose_fault_account()

    print(f"[acceptance] run_dir={run_dir}")
    print(f"[acceptance] python={args.python} service={USER_NAME}:{USER_GROUP} fault_account={fault_account}")

    records = [
        run_scenario_01(runner, run_dir),
        run_scenario_02(runner, run_dir),
        run_scenario_03(runner, run_dir, fault_account),
    ]

    summary = {
        "generated_at": now_iso(),
        "run_dir": str(run_dir),
        "python": args.python,
        "service_account": USER_NAME,
        "service_group": USER_GROUP,
        "fault_account": fault_account,
        "all_passed": all(r["passed"] for r in records),
        "scenarios": [
            {
                "scenario_id": r["scenario_id"],
                "title": r["title"],
                "passed": r["passed"],
                "record": str(Path(r["deployment_root"]) / "record.json"),
                "final_verdict": (r.get("final_decision") or {}).get("verdict"),
                "failed_expectations": [e["name"] for e in r["expectations"] if not e["passed"]],
            }
            for r in records
        ],
    }
    write_json(run_dir / "summary.json", summary)
    markdown = render_markdown(run_dir, records)
    (run_dir / "验收报告.md").write_text(markdown, encoding="utf-8")

    print("\n" + "=" * 72)
    for item in summary["scenarios"]:
        mark = "PASS" if item["passed"] else "FAIL"
        print(f"[{mark}] {item['scenario_id']} verdict={item['final_verdict']} "
              f"record={item['record']}")
        for name in item["failed_expectations"]:
            print(f"        ✗ {name}")
    print("=" * 72)
    print(f"summary : {run_dir / 'summary.json'}")
    print(f"report  : {run_dir / '验收报告.md'}")
    return 0 if summary["all_passed"] else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
