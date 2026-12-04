"""只读核对：实际目录与标记文件的所有权/权限、filelock 持有状态。

本模块所有函数都不修改被核对的目录与标记文件（探测用的 filelock 只会
短暂获取并立即释放一个排他 flock；标记文件必须已存在才会被探测，
预检不会创建任何标记）。
"""

from __future__ import annotations

import grp
import os
import pwd
import stat
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

import filelock

from .config import MigrationConfig
from .model import MarkerFact, PathFact, PrincipalInfo, now_iso

LSOF = "/usr/sbin/lsof"
LS = "/bin/ls"


def lookup_user(name: str) -> PrincipalInfo:
    try:
        entry = pwd.getpwnam(name)
    except KeyError:
        return PrincipalInfo(name=name, exists=False, reason=f"系统中不存在用户 {name!r}")
    return PrincipalInfo(name=entry.pw_name, exists=True, uid=entry.pw_uid, gid=entry.pw_gid)


def lookup_group(name: str) -> PrincipalInfo:
    try:
        entry = grp.getgrnam(name)
    except KeyError:
        return PrincipalInfo(name=name, exists=False, reason=f"系统中不存在组 {name!r}")
    return PrincipalInfo(name=entry.gr_name, exists=True, uid=None, gid=entry.gr_gid)


def current_principal() -> PrincipalInfo:
    uid = os.geteuid()
    gid = os.getegid()
    try:
        name = pwd.getpwuid(uid).pw_name
    except KeyError:
        name = f"uid={uid}"
    try:
        group = grp.getgrgid(gid).gr_name
    except KeyError:
        group = f"gid={gid}"
    return PrincipalInfo(name=name, exists=True, uid=uid, gid=gid, reason=group)


def mode_to_octal(mode: int) -> str:
    return format(stat.S_IMODE(mode), "04o")


def _lookup_owner(uid: int | None) -> str | None:
    if uid is None:
        return None
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return f"uid={uid}"


def _lookup_group(gid: int | None) -> str | None:
    if gid is None:
        return None
    try:
        return grp.getgrgid(gid).gr_name
    except KeyError:
        return f"gid={gid}"


def _ls_evidence(path: Path) -> tuple[str | None, str | None]:
    """尽力获取 ``ls -led`` 证据行与 ACL 文本；任何失败都不影响主流程。"""
    try:
        proc = subprocess.run(
            [LS, "-led", str(path)],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None, None
    output = proc.stdout.strip()
    if not output:
        return None, proc.stderr.strip() or None
    lines = output.splitlines()
    listing = lines[0] if lines else None
    acl = "\n".join(lines[1:]).strip() or None
    return listing, acl


def stat_path(path: Path) -> PathFact:
    """读取路径的实际所有权与权限（跟随符号链接）。"""
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return PathFact(path=str(path), exists=False, kind="missing", error="路径不存在")
    except OSError as exc:
        return PathFact(path=str(path), exists=False, kind="unknown", error=f"{type(exc).__name__}: {exc}")

    if stat.S_ISDIR(st.st_mode):
        kind = "dir"
    elif stat.S_ISLNK(os.lstat(path).st_mode):
        kind = "symlink"
    elif stat.S_ISREG(st.st_mode):
        kind = "file"
    else:
        kind = "special"

    listing, acl = _ls_evidence(path)
    return PathFact(
        path=str(path),
        exists=True,
        kind=kind,
        owner=_lookup_owner(st.st_uid),
        uid=st.st_uid,
        group=_lookup_group(st.st_gid),
        gid=st.st_gid,
        mode_octal=mode_to_octal(st.st_mode),
        mode_string=stat.filemode(st.st_mode),
        size=st.st_size,
        listing=listing,
        acl_text=acl,
    )


def find_holder_pids(path: Path) -> tuple[list[int], str | None]:
    """用 lsof 尽力归因持有该锁文件的进程 PID（best-effort）。"""
    if not Path(LSOF).exists():
        return [], "lsof 不可用，PID 归因跳过"
    try:
        terse = subprocess.run(
            [LSOF, "-t", str(path)],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        pids = sorted({int(line) for line in terse.stdout.split() if line.isdigit()})
        detail_proc = subprocess.run(
            [LSOF, "-nP", str(path)],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        detail = detail_proc.stdout.strip() or None
        return pids, detail
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        return [], f"lsof 探测失败: {type(exc).__name__}: {exc}"


def probe_marker(path: Path) -> tuple[str, str | None, list[int], str | None]:
    """用 filelock 做一次零等待非阻塞探测。

    返回 ``(hold_state, probe_error, holder_pids, holder_detail)``；
    ``hold_state`` 为 ``held`` / ``free`` / ``unknown``。
    """
    lock = filelock.FileLock(str(path), timeout=0)
    try:
        lock.acquire(timeout=0)
    except filelock.Timeout:
        pids, detail = find_holder_pids(path)
        return "held", None, pids, detail
    except OSError as exc:
        return "unknown", f"{type(exc).__name__}: {exc}", [], None
    else:
        try:
            lock.release()
        except OSError:
            pass
        pids, detail = find_holder_pids(path)
        return "free", None, pids, detail
    finally:
        try:
            lock.release()
        except Exception:  # noqa: BLE001 - 释放失败不应掩盖探测结果
            pass


@dataclass
class InspectionReport:
    generated_at: str
    lock_dir: str
    lock_dir_fact: PathFact
    markers: list[MarkerFact] = field(default_factory=list)
    service_account: PrincipalInfo | None = None
    service_group: PrincipalInfo | None = None
    current_principal: PrincipalInfo | None = None
    target_dir_mode_octal: str = "0750"
    target_file_mode_octal: str = "0640"
    marker_globs: list[str] = field(default_factory=list)
    held_markers: list[str] = field(default_factory=list)
    holder_pids: list[int] = field(default_factory=list)
    capability: dict[str, bool] = field(default_factory=dict)
    impact: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def readback_summary(self) -> list[dict]:
        rows = [
            {
                "target": "lock_dir",
                "path": self.lock_dir,
                "owner": self.lock_dir_fact.owner,
                "uid": self.lock_dir_fact.uid,
                "group": self.lock_dir_fact.group,
                "gid": self.lock_dir_fact.gid,
                "mode": self.lock_dir_fact.mode_octal,
                "kind": self.lock_dir_fact.kind,
                "matches_target": _matches(
                    self.lock_dir_fact,
                    self.service_account.uid if self.service_account else None,
                    self.service_group.gid if self.service_group else (
                        self.service_account.gid if self.service_account else None
                    ),
                    int(self.target_dir_mode_octal, 8),
                ),
            }
        ]
        target_gid = self.service_group.gid if self.service_group else (
            self.service_account.gid if self.service_account else None
        )
        for marker in self.markers:
            rows.append(
                {
                    "target": f"marker:{marker.name}",
                    "path": marker.path,
                    "owner": marker.fact.owner,
                    "uid": marker.fact.uid,
                    "group": marker.fact.group,
                    "gid": marker.fact.gid,
                    "mode": marker.fact.mode_octal,
                    "hold_state": marker.hold_state,
                    "holder_pids": marker.holder_pids,
                    "matches_target": _matches(
                        marker.fact,
                        self.service_account.uid if self.service_account else None,
                        target_gid,
                        int(self.target_file_mode_octal, 8),
                    ),
                }
            )
        return rows


def _matches(fact: PathFact, target_uid: int | None, target_gid: int | None, target_mode: int) -> bool:
    if not fact.exists or fact.uid is None or fact.gid is None or fact.mode_octal is None:
        return False
    return (
        target_uid is not None
        and fact.uid == target_uid
        and target_gid is not None
        and fact.gid == target_gid
        and int(fact.mode_octal, 8) == target_mode
    )


def discover_marker_paths(config: MigrationConfig) -> list[Path]:
    lock_dir = config.lock_dir
    found: dict[str, Path] = {}
    if lock_dir.is_dir():
        for pattern in config.marker_globs:
            for child in lock_dir.glob(pattern):
                try:
                    key = str(child.resolve())
                except OSError:
                    key = str(child)
                found.setdefault(key, child)
    for raw in config.extra_markers:
        candidate = Path(raw)
        if not candidate.is_absolute():
            candidate = lock_dir / candidate
        try:
            key = str(candidate.resolve())
        except OSError:
            key = str(candidate)
        found.setdefault(key, candidate)
    return [found[key] for key in sorted(found)]


def inspect_directory(config: MigrationConfig) -> InspectionReport:
    """执行一次完整只读核对（预检与续跑共用这同一套检查）。"""
    started = now_iso()
    dir_fact = stat_path(config.lock_dir)
    account = lookup_user(config.service_account)
    group = lookup_group(config.service_group) if config.service_group else None
    if group is None and account.exists and account.gid is not None:
        # 未显式指定组时，目标组取服务账号的主组。
        group = PrincipalInfo(name=_lookup_group(account.gid) or f"gid={account.gid}", exists=True, gid=account.gid)
    current = current_principal()

    report = InspectionReport(
        generated_at=started,
        lock_dir=str(config.lock_dir),
        lock_dir_fact=dir_fact,
        service_account=account,
        service_group=group,
        current_principal=current,
        target_dir_mode_octal=format(config.dir_mode, "04o"),
        target_file_mode_octal=format(config.file_mode, "04o"),
        marker_globs=list(config.marker_globs),
    )

    markers: list[MarkerFact] = []
    for path in discover_marker_paths(config):
        fact = stat_path(path)
        if fact.kind == "missing":
            continue
        hold_state, probe_error, pids, detail = probe_marker(path)
        markers.append(
            MarkerFact(
                name=path.name,
                path=str(path),
                fact=fact,
                hold_state=hold_state,
                holder_pids=pids,
                holder_detail=detail,
                probe_error=probe_error,
            )
        )
    report.markers = markers
    report.held_markers = [m.name for m in markers if m.hold_state == "held"]
    pids: set[int] = set()
    for marker in markers:
        pids.update(marker.holder_pids)
    report.holder_pids = sorted(pids)

    report.capability = _capability(report, config)
    report.impact = _build_impact(report, config)
    report.notes = _build_notes(report)
    return report


def _capability(report: InspectionReport, config: MigrationConfig) -> dict[str, bool]:
    euid = os.geteuid()
    egid = os.getegid()
    groups = set(os.getgroups())
    target_uid = report.service_account.uid if report.service_account and report.service_account.exists else None
    target_gid = report.service_group.gid if report.service_group else None

    dir_owned_by_me = report.lock_dir_fact.uid == euid
    markers_owned_by_me = all(
        marker.fact.uid == euid for marker in report.markers if marker.fact.exists and marker.fact.uid is not None
    )

    return {
        "is_root": euid == 0,
        "chown_owner_possible": euid == 0 or (target_uid is not None and target_uid == euid),
        "chown_group_possible": (
            euid == 0
            or (target_gid is not None and (target_gid == egid or target_gid in groups))
        ),
        "chmod_dir_possible": euid == 0 or dir_owned_by_me,
        "chmod_markers_possible": euid == 0 or markers_owned_by_me,
        "apply_attempt_will_reach_syscall": True,
    }


def _build_impact(report: InspectionReport, config: MigrationConfig) -> list[str]:
    impact: list[str] = []
    dir_fact = report.lock_dir_fact
    target_label = report.service_account.name if report.service_account else config.service_account
    group_label = report.service_group.name if report.service_group else "?"

    if not dir_fact.exists:
        impact.append(f"锁目录 {report.lock_dir} 不存在，迁移无法开始；请先创建或核对 --lock-dir。")
        return impact

    current_mode = int(dir_fact.mode_octal, 8) if dir_fact.mode_octal else 0
    if current_mode & stat.S_IWOTH:
        impact.append(
            f"目录 {dir_fact.path} 当前权限 {dir_fact.mode_octal}（{dir_fact.mode_string}）"
            f"属主 {dir_fact.owner}:{dir_fact.group}，其他用户可写；"
            f"收窄为 {target_label}:{group_label} {report.target_dir_mode_octal} 后，"
            "非服务账号将不能在目录内创建/改名/删除标记文件。"
        )
    elif current_mode & (stat.S_IROTH | stat.S_IXOTH):
        impact.append(
            f"目录 {dir_fact.path} 当前 {dir_fact.mode_octal} 对其他用户开放读/进入；"
            f"将收窄为 {target_label}:{group_label} {report.target_dir_mode_octal}。"
        )
    else:
        impact.append(
            f"目录 {dir_fact.path} 当前 {dir_fact.mode_octal}（{dir_fact.owner}:{dir_fact.group}），"
            f"目标 {target_label}:{group_label} {report.target_dir_mode_octal}。"
        )
    if dir_fact.owner != target_label or dir_fact.group != group_label:
        impact.append(
            f"目录所有权需从 {dir_fact.owner}:{dir_fact.group} 调整为 {target_label}:{group_label}。"
        )
    if dir_fact.acl_text:
        impact.append(f"目录存在 ACL/扩展权限条目，收窄后请人工确认 ACL 是否需要一并清理：\n{dir_fact.acl_text}")

    if not report.markers:
        impact.append("未发现匹配标记（锁）文件；仅会调整目录本身权限。")
    for marker in report.markers:
        fact = marker.fact
        changes = []
        if fact.owner != target_label or fact.group != group_label:
            changes.append(f"属主 {fact.owner}:{fact.group} → {target_label}:{group_label}")
        if fact.mode_octal != report.target_file_mode_octal:
            changes.append(f"模式 {fact.mode_octal} → {report.target_file_mode_octal}")
        change_text = "，".join(changes) if changes else "所有权/模式已符合目标"
        hold_text = {
            "held": f"；当前仍被持有（PID {', '.join(map(str, marker.holder_pids)) or '未归因'}），切换前必须等待释放",
            "unknown": f"；持有状态探测异常：{marker.probe_error}",
            "free": "；当前无持有",
        }[marker.hold_state]
        impact.append(f"标记 {marker.name}（{fact.mode_octal} {fact.owner}:{fact.group}）：{change_text}{hold_text}。")

    if report.held_markers:
        impact.append(
            "存在活跃旧锁：filelock 的 flock 与已打开的文件描述符在 chown/chmod 后仍有效，"
            "但旧身份进程此后将无法新获取锁；请在兼容窗口内等待历史持有者归还。"
        )

    cap = report.capability
    if report.service_account and not report.service_account.exists:
        impact.append(f"目标服务账号 {config.service_account!r} 无法解析：{report.service_account.reason}")
    elif not cap["chown_owner_possible"]:
        impact.append(
            f"当前进程 euid={report.current_principal.uid}（{report.current_principal.name}），"
            f"无权把属主改为 uid={report.service_account.uid}（{target_label}）；"
            "执行 migrate 会在设置权限步骤收到 EPERM，需以 root 运行或把服务账号设为当前账号做演练。"
        )
    elif not cap["chown_group_possible"]:
        impact.append(
            f"当前进程无权把属组改为 gid={report.service_group.gid}（{group_label}）"
            "（既非 root 也不是该组成员）。"
        )
    return impact


def _build_notes(report: InspectionReport) -> list[str]:
    notes: list[str] = []
    if report.holder_pids:
        notes.append("lsof 归因 PID 来自 /usr/sbin/lsof，仅作参考；持有判定以 filelock 非阻塞探测为准。")
    for marker in report.markers:
        if marker.hold_state == "unknown":
            notes.append(f"标记 {marker.name} 持有状态未知：{marker.probe_error}")
    return notes
