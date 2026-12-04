#!/usr/bin/env python3
"""filelock 子进程继承试验台（时间可控、只碰本地临时文件）。

拓扑（每个场景都是真实进程/派生关系，不是模拟）：

  编排进程 (run)
    ├─ 父进程角色：持有 filelock / 裸 flock / SoftFileLock（“预加载服务”）
    ├─ fork 子进程：直接继承同一把锁对象与底层 fd（os.fork 路径）
    ├─ exec 工作进程：subprocess 重新解释器（spawn 路径）
    └─ observer 进程：其他合法进程，轮询/阻塞尝试拿锁，记录竞争时机

每个进程把带 CLOCK_MONOTONIC 时间戳的事件写入
<run_dir>/events/<role>-<pid>.jsonl；编排结束合并为 merged.jsonl，
生成 timeline.txt（父子调用轨迹）与 verdict.json（三类判定证据）。

用法见同目录 README.md；快速开始：
    .venv/bin/python tasks/fork_lock_lab/lock_lab.py run --scenario all
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import platform
import subprocess
import sys
import time
import traceback
from pathlib import Path
from typing import Any, Callable

LAB_VERSION = "1.0"

# --- 模块导入时先注册的 at-fork 引导探针 -------------------------------------
# 必须早于 `import filelock`：filelock 在导入 _fork 时注册它自己的
# after_in_child 钩子（会在子进程里关闭继承到的锁 fd 并重置锁对象）。
# 回调按注册顺序执行，所以这里能在 filelock 重置“之前”看到原始句柄层状态。
_RAW_OS_OPEN = os.open
_RAW_OS_WRITE = os.write
_RAW_OS_CLOSE = os.close

BOOTSTRAP: dict[str, Any] = {
    "run_dir": None,
    "watch_fd": None,
    "watch_path": None,
    "note": "registered before filelock import",
}


def raw_append_jsonl(path: str | os.PathLike[str], record: dict[str, Any]) -> None:
    """用无缓冲的原始 syscall 追加一行 JSON；fork 子进程钩子中也可安全调用。"""
    line = (json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
    fd = _RAW_OS_OPEN(os.fspath(path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
    try:
        view = memoryview(line)
        while view:
            written = _RAW_OS_WRITE(fd, view)
            view = view[written:]
    finally:
        _RAW_OS_CLOSE(fd)


def _bootstrap_after_child() -> None:
    run_dir = BOOTSTRAP.get("run_dir")
    record: dict[str, Any] = {
        "event": "atfork.bootstrap_child",
        "mono": time.monotonic(),
        "wall": time.time(),
        "pid": os.getpid(),
        "ppid": os.getppid(),
        "role": "atfork-bootstrap",
        "registered_before_filelock": True,
    }
    if run_dir is not None:
        with contextlib.suppress(OSError):
            raw_append_jsonl(
                Path(run_dir) / "events" / f"atfork-bootstrap-{os.getpid()}.jsonl", record
            )
    watch_fd = BOOTSTRAP.get("watch_fd")
    if watch_fd is not None:
        probe = dict(record)
        probe["watch_fd"] = watch_fd
        try:
            import fcntl

            flags = fcntl.fcntl(watch_fd, fcntl.F_GETFD)
            probe["getfd_flags"] = flags
            probe["fd_cloexec"] = bool(flags & fcntl.FD_CLOEXEC)
        except OSError as error:
            probe["getfd_error"] = f"{type(error).__name__}:errno={error.errno}"
        try:
            stat_result = os.fstat(watch_fd)
            probe["fstat_dev"] = stat_result.st_dev
            probe["fstat_ino"] = stat_result.st_ino
            probe["fstat_nlink"] = stat_result.st_nlink
            probe["raw_fd_alive_before_filelock_hook"] = True
        except OSError as error:
            probe["fstat_error"] = f"{type(error).__name__}:errno={error.errno}"
            probe["raw_fd_alive_before_filelock_hook"] = False
        if run_dir is not None:
            with contextlib.suppress(OSError):
                raw_append_jsonl(
                    Path(run_dir) / "events" / f"atfork-bootstrap-{os.getpid()}.jsonl", probe
                )


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_bootstrap_after_child)


# --- 轨迹器与协调标记 ---------------------------------------------------------
class Tracer:
    """每个进程一个 JSONL 轨迹文件；每条事件立即 flush，崩溃也保留轨迹。"""

    def __init__(self, run_dir: str | os.PathLike[str], role: str) -> None:
        self.run_dir = Path(run_dir)
        self.events_dir = self.run_dir / "events"
        self.events_dir.mkdir(parents=True, exist_ok=True)
        self.markers_dir = self.run_dir / "markers"
        self.markers_dir.mkdir(parents=True, exist_ok=True)
        self.role = role
        self.path = self.events_dir / f"{role}-{os.getpid()}.jsonl"
        self._fh = self.path.open("a", encoding="utf-8", buffering=1)
        self._seq = 0

    def event(self, event: str, **details: Any) -> dict[str, Any]:
        record: dict[str, Any] = {
            "seq": self._seq,
            "mono": time.monotonic(),
            "wall": time.time(),
            "pid": os.getpid(),
            "ppid": os.getppid(),
            "role": self.role,
            "event": event,
        }
        self._seq += 1
        record.update(details)
        self._fh.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
        self._fh.flush()
        return record

    def close(self) -> None:
        with contextlib.suppress(Exception):
            self._fh.close()


def marker_path(run_dir: str | os.PathLike[str], name: str) -> Path:
    return Path(run_dir) / "markers" / f"{name}.json"


def write_marker(run_dir: str | os.PathLike[str], name: str, payload: dict[str, Any] | None = None) -> Path:
    path = marker_path(run_dir, name)
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {"mono": time.monotonic(), "wall": time.time(), "pid": os.getpid()}
    if payload:
        data.update(payload)
    path.write_text(json.dumps(data, ensure_ascii=False, sort_keys=True, indent=2), encoding="utf-8")
    return path


def wait_for_marker(
    run_dir: str | os.PathLike[str], name: str, timeout: float, *, poll: float = 0.02
) -> tuple[bool, float]:
    start = time.monotonic()
    deadline = start + max(0.0, timeout)
    path = marker_path(run_dir, name)
    while time.monotonic() < deadline:
        if path.exists():
            return True, time.monotonic() - start
        time.sleep(poll)
    return path.exists(), time.monotonic() - start


def make_run_root(out_root: str | os.PathLike[str]) -> Path:
    root = Path(out_root) if out_root else Path(os.environ.get("FORK_LAB_OUT_ROOT") or "")
    if not str(root):
        import tempfile

        root = Path(tempfile.gettempdir()) / "fork-lock-lab"
    stamp = time.strftime("%Y%m%d-%H%M%S")
    root = root / f"{stamp}-{os.getpid()}"
    root.mkdir(parents=True, exist_ok=True)
    return root


def lsof_snapshot(
    run_dir: str | os.PathLike[str], tag: str, *, pid: int | None = None, lock_basename: str = "lockfile"
) -> dict[str, Any]:
    """best-effort 用 lsof 留一份进程句柄快照；沙箱拒绝时如实记录不可用。"""
    target_pid = os.getpid() if pid is None else pid
    out_path = Path(run_dir) / "events" / f"lsof-{tag}-{target_pid}.txt"
    try:
        completed = subprocess.run(
            ["/usr/sbin/lsof", "-p", str(target_pid)],
            capture_output=True,
            text=True,
            timeout=4,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as error:
        return {"lsof_available": False, "lsof_error": f"{type(error).__name__}: {error}"}
    text = completed.stdout or ""
    with contextlib.suppress(OSError):
        out_path.write_text(text + (f"\nSTDERR:\n{completed.stderr}" if completed.stderr else ""), encoding="utf-8")
    lock_lines = [line for line in text.splitlines() if lock_basename in line]
    return {
        "lsof_available": True,
        "lsof_rc": completed.returncode,
        "lsof_lines": len(text.splitlines()),
        "lsof_lock_lines": lock_lines[:20],
        "lsof_artifact": out_path.name,
    }


def probe_fd_state(tr: Tracer, event: str, fd: int, *, tag: str = "") -> None:
    """从 Python 层面对一个数字 fd 做 F_GETFD/fstat，区分“句柄已关”与“仍可访问”。"""
    detail: dict[str, Any] = {"fd": fd}
    if tag:
        detail["tag"] = tag
    try:
        import fcntl

        flags = fcntl.fcntl(fd, fcntl.F_GETFD)
        detail["getfd_flags"] = flags
        detail["fd_cloexec"] = bool(flags & fcntl.FD_CLOEXEC)
    except OSError as error:
        detail["closed"] = True
        detail["errno"] = error.errno
        detail["error"] = f"{type(error).__name__}: {error.strerror}"
        tr.event(event, **detail)
        return
    try:
        stat_result = os.fstat(fd)
        detail["fstat_ino"] = stat_result.st_ino
        detail["fstat_dev"] = stat_result.st_dev
    except OSError as error:
        detail["fstat_error"] = f"{type(error).__name__}:errno={error.errno}"
    detail["closed"] = False
    tr.event(event, **detail)


def raw_nb_flock_probe(tr: Tracer, event: str, lock_path: Path, *, tag: str = "") -> None:
    """用独立 open + 非阻塞 flock 探测内核锁当前是否可竞争。"""
    import fcntl

    fd = _RAW_OS_OPEN(str(lock_path), os.O_RDWR | os.O_NONBLOCK)
    detail: dict[str, Any] = {"tag": tag, "probe_fd": fd}
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            detail["result"] = "contended"
            detail["errno"] = error.errno
            detail["error"] = f"{type(error).__name__}: {error.strerror}"
        else:
            detail["result"] = "acquired"
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        _RAW_OS_CLOSE(fd)
    tr.event(event, **detail)


# --- 内核调用埋点（flock / close / unlink），原始 JSONL 追加，fork 后安全 ---
_KERNEL_TRACE_INSTALLED = False
KERNEL_EVENTS_PATH: Path | None = None
KERNEL_RUN_DIR: Path | None = None
TRACKED_FDS: set[int] = set()


def _flock_op_names(op: int) -> list[str]:
    import fcntl

    names = []
    for name in ("LOCK_SH", "LOCK_EX", "LOCK_NB", "LOCK_UN"):
        value = getattr(fcntl, name, None)
        if value is not None and (op & value):
            names.append(name)
    if not names:
        names.append(f"op={op}")
    return names


def install_kernel_trace(run_dir: Path) -> None:
    """包装 fcntl.flock / os.close / os.unlink / Path.unlink，记录边界时间戳。

    日志路径放在模块全局，`run --scenario all` 同进程顺序跑多个场景时，
    每个场景把 KERNEL_EVENTS_PATH 指向自己的 run_dir；fork 子进程复制当时的全局值。
    用捕获的原始 syscall 函数写日志，避免与被包装的 os.close 形成递归。
    """
    global _KERNEL_TRACE_INSTALLED, KERNEL_EVENTS_PATH, KERNEL_RUN_DIR
    KERNEL_RUN_DIR = Path(run_dir)
    KERNEL_EVENTS_PATH = KERNEL_RUN_DIR / "events" / "kernel.jsonl"
    if _KERNEL_TRACE_INSTALLED:
        return
    import fcntl
    import pathlib

    orig_flock = fcntl.flock
    orig_close = os.close
    orig_unlink = os.unlink
    orig_path_unlink = pathlib.Path.unlink

    def append_kernel(record: dict[str, Any]) -> None:
        if KERNEL_EVENTS_PATH is not None:
            with contextlib.suppress(OSError):
                raw_append_jsonl(KERNEL_EVENTS_PATH, record)

    def traced_flock(fd: int, operation: int) -> None:
        started = time.monotonic()
        record: dict[str, Any] = {
            "event": "kernel.flock",
            "mono": started,
            "pid": os.getpid(),
            "fd": fd,
            "op": operation,
            "op_names": _flock_op_names(operation),
        }
        try:
            orig_flock(fd, operation)
        except OSError as error:
            record.update(
                ok=False,
                duration=time.monotonic() - started,
                errno=error.errno,
                error_type=type(error).__name__,
                strerror=error.strerror,
            )
            append_kernel(record)
            raise
        record.update(ok=True, duration=time.monotonic() - started)
        append_kernel(record)

    def traced_close(fd: int) -> None:
        try:
            return orig_close(fd)
        finally:
            if fd in TRACKED_FDS:
                append_kernel(
                    {"event": "kernel.close", "mono": time.monotonic(), "pid": os.getpid(), "fd": fd}
                )
                TRACKED_FDS.discard(fd)

    def traced_unlink(path: str, *args: Any, **kwargs: Any) -> None:
        try:
            return orig_unlink(path, *args, **kwargs)
        finally:
            # 试验进程是专用进程；路径可能经 /tmp -> /private/tmp 符号链接或 realpath
            # 规范化，按目录前缀过滤会漏事件，因此这里无条件留痕。
            append_kernel(
                {"event": "kernel.unlink", "mono": time.monotonic(), "pid": os.getpid(),
                 "path": os.fspath(path), "via": "os.unlink"}
            )

    def traced_path_unlink(self: Path, *args: Any, **kwargs: Any) -> None:
        try:
            return orig_path_unlink(self, *args, **kwargs)
        finally:
            append_kernel(
                {"event": "kernel.unlink", "mono": time.monotonic(), "pid": os.getpid(),
                 "path": str(self), "via": "pathlib.Path.unlink"}
            )

    fcntl.flock = traced_flock  # type: ignore[assignment]
    os.close = traced_close  # type: ignore[assignment]
    os.unlink = traced_unlink  # type: ignore[assignment]
    pathlib.Path.unlink = traced_path_unlink  # type: ignore[assignment]
    _KERNEL_TRACE_INSTALLED = True


# --- 本机能力矩阵（只探测、不猜测平台名） -----------------------------------
def probe_capabilities(run_dir: Path, tr: Tracer) -> dict[str, Any]:
    import importlib.util

    lock_dir = run_dir
    caps: dict[str, Any] = {
        "lab_version": LAB_VERSION,
        "python_version": sys.version.split()[0],
        "python_implementation": sys.implementation.name,
        "sys_platform": sys.platform,
        "platform_machine": platform.machine(),
        "platform_release": platform.release(),
        "macos_version": platform.mac_ver()[0] if sys.platform == "darwin" else None,
        "os_fork": hasattr(os, "fork"),
        "os_register_at_fork": hasattr(os, "register_at_fork"),
        "fcntl_module": importlib.util.find_spec("fcntl") is not None,
        "lsof": os.path.exists("/usr/sbin/lsof"),
        "tmpdir": os.environ.get("TMPDIR"),
    }
    try:
        import filelock

        caps["filelock_version"] = filelock.__version__
        caps["filelock_path"] = filelock.__file__
        from filelock._native import has_fcntl as filelock_has_fcntl

        caps["filelock_reports_fcntl"] = bool(filelock_has_fcntl)
    except Exception as error:  # noqa: BLE001 - 能力探测必须把导入失败变成证据
        caps["filelock_import_error"] = f"{type(error).__name__}: {error}"

    probe_path = lock_dir / ".cap-probe.lock"
    try:
        import fcntl

        fd = _RAW_OS_OPEN(str(probe_path), os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            flags = fcntl.fcntl(fd, fcntl.F_GETFD)
            caps["os_open_default_cloexec"] = bool(flags & fcntl.FD_CLOEXEC)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            _RAW_OS_CLOSE(fd)
        with contextlib.suppress(FileNotFoundError):
            probe_path.unlink()
        caps["flock_on_run_dir"] = "supported"
    except OSError as error:
        caps["flock_on_run_dir"] = f"unsupported:{type(error).__name__}:errno={error.errno}"

    try:
        df = subprocess.run(["/bin/df", str(lock_dir)], capture_output=True, text=True, timeout=4, check=False)
        caps["df_last_line"] = (df.stdout.strip().splitlines() or [df.stderr.strip()])[-1]
    except (OSError, subprocess.SubprocessError) as error:
        caps["df_error"] = f"{type(error).__name__}: {error}"

    (run_dir / "capability.json").write_text(
        json.dumps(caps, ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8"
    )
    tr.event("capability.report", **caps)
    return caps

# --- 子进程角色（observer / exec-worker / raw-parent / noop） ----------------
ROLE_SCRIPT = str(Path(__file__).resolve())


def filelock_version_or_error() -> str:
    try:
        import filelock

        return str(filelock.__version__)
    except Exception as error:  # noqa: BLE001
        return f"import-error:{type(error).__name__}"


def spawn_role_proc(
    run_dir: Path, kind: str, tag: str, extra_args: list[str]
) -> tuple[str, subprocess.Popen[Any], Any]:
    log_path = run_dir / "events" / f"stdout-{tag}.log"
    log_fh = log_path.open("ab")
    command = [
        sys.executable,
        ROLE_SCRIPT,
        "role",
        kind,
        "--run-dir",
        str(run_dir),
        "--tag",
        tag,
        *extra_args,
    ]
    proc = subprocess.Popen(command, stdout=log_fh, stderr=subprocess.STDOUT)
    return tag, proc, log_fh


def reap_role_procs(
    procs: list[tuple[str, subprocess.Popen[Any], Any]], tr: Tracer, timeout: float
) -> None:
    for tag, proc, log_fh in procs:
        try:
            rc = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            rc = proc.wait()
            tr.event("supervisor.role_killed", tag=tag, pid=proc.pid)
        else:
            tr.event("supervisor.role_reaped", tag=tag, pid=proc.pid, rc=rc)
        with contextlib.suppress(Exception):
            log_fh.close()


def spawn_standard_observers(
    run_dir: Path, lock_path: Path, args: argparse.Namespace, kinds: tuple[str, ...]
) -> list[tuple[str, subprocess.Popen[Any], Any]]:
    procs: list[tuple[str, subprocess.Popen[Any], Any]] = []
    if "raw-poll" in kinds:
        procs.append(
            spawn_role_proc(
                run_dir,
                "observer",
                "raw-poll",
                [
                    "--kind",
                    "raw",
                    "--lock-path",
                    str(lock_path),
                    "--interval",
                    str(args.interval),
                    "--hold-seconds",
                    "0.25",
                    "--wait-timeout",
                    str(args.wait_timeout),
                ],
            )
        )
    if "filelock-block" in kinds:
        procs.append(
            spawn_role_proc(
                run_dir,
                "observer",
                "filelock-block",
                [
                    "--kind",
                    "block-native",
                    "--lock-path",
                    str(lock_path),
                    "--hold-seconds",
                    "0.25",
                    "--wait-timeout",
                    str(args.wait_timeout),
                ],
            )
        )
    if "soft-poll" in kinds:
        procs.append(
            spawn_role_proc(
                run_dir,
                "observer",
                "soft-poll",
                [
                    "--kind",
                    "soft",
                    "--lock-path",
                    str(lock_path),
                    "--interval",
                    str(args.interval),
                    "--hold-seconds",
                    "0.25",
                    "--wait-timeout",
                    str(args.wait_timeout),
                ],
            )
        )
    return procs


def _observe_raw(tr: Tracer, args: argparse.Namespace) -> int:
    import fcntl

    deadline = time.monotonic() + args.wait_timeout
    attempt = 0
    held_fd: int | None = None
    while time.monotonic() < deadline:
        attempt += 1
        try:
            probe_fd = _RAW_OS_OPEN(args.lock_path, os.O_RDWR | os.O_NONBLOCK)
        except OSError as error:
            tr.event(
                "observer.attempt",
                attempt=attempt,
                result="path-missing",
                errno=error.errno,
                error=f"{type(error).__name__}:{error.strerror}",
            )
            time.sleep(args.interval)
            continue
        try:
            try:
                fcntl.flock(probe_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as error:
                tr.event(
                    "observer.attempt",
                    attempt=attempt,
                    result="contended",
                    errno=error.errno,
                    error=f"{type(error).__name__}:{error.strerror}",
                )
                _RAW_OS_CLOSE(probe_fd)
            else:
                held_fd = probe_fd
                tr.event("observer.acquired", attempt=attempt, method="raw-flock-nb", fd=held_fd)
                break
        except BaseException:
            with contextlib.suppress(OSError):
                _RAW_OS_CLOSE(probe_fd)
            raise
        time.sleep(args.interval)
    if held_fd is None:
        tr.event("observer.give_up", attempts=attempt, reason="wait_timeout")
        return 2
    time.sleep(args.hold_seconds)
    fcntl.flock(held_fd, fcntl.LOCK_UN)
    _RAW_OS_CLOSE(held_fd)
    tr.event("observer.released", method="raw-flock-un")
    return 0


def _observe_poll_filelock(tr: Tracer, args: argparse.Namespace, *, soft: bool) -> int:
    from filelock import SoftFileLock, Timeout, FileLock

    lock_cls = SoftFileLock if soft else FileLock
    lock = lock_cls(args.lock_path, poll_interval=max(args.interval, 0.005))
    deadline = time.monotonic() + args.wait_timeout
    attempt = 0
    while time.monotonic() < deadline:
        attempt += 1
        try:
            lock.acquire(blocking=False)
        except Timeout:
            tr.event("observer.attempt", attempt=attempt, result="contended", backend=lock_cls.__name__)
        except Exception as error:  # noqa: BLE001 - 角色轨迹要保留任何异常
            tr.event("observer.attempt_error", attempt=attempt, error=f"{type(error).__name__}: {error}")
        else:
            tr.event(
                "observer.acquired",
                attempt=attempt,
                method=f"{lock_cls.__name__}-nonblocking",
                lock_counter=lock.lock_counter,
                creator_pid=lock._creator_pid,
            )
            break
        time.sleep(args.interval)
    else:
        tr.event("observer.give_up", attempts=attempt, reason="wait_timeout")
        return 2
    time.sleep(args.hold_seconds)
    lock.release()
    tr.event("observer.released", backend=lock_cls.__name__)
    return 0


def _observe_block_filelock(tr: Tracer, args: argparse.Namespace) -> int:
    from filelock import FileLock, Timeout

    lock = FileLock(args.lock_path, poll_interval=0.02)
    started = time.monotonic()
    try:
        lock.acquire(timeout=args.wait_timeout, poll_interval=0.02)
    except Timeout:
        tr.event("observer.give_up", reason="block-timeout", waited_seconds=time.monotonic() - started)
        return 2
    tr.event(
        "observer.acquired",
        method="FileLock-blocking",
        wait_seconds=round(time.monotonic() - started, 4),
        lock_counter=lock.lock_counter,
    )
    time.sleep(args.hold_seconds)
    lock.release()
    tr.event("observer.released", method="FileLock-release")
    return 0


def role_observer(args: argparse.Namespace) -> int:
    tag = getattr(args, "tag", "observer") or "observer"
    tr = Tracer(args.run_dir, f"observer-{tag}")
    tr.event(
        "role.start",
        role_kind="observer",
        kind=args.kind,
        lock_path=args.lock_path,
        interval=args.interval,
        hold_seconds=args.hold_seconds,
        wait_timeout=args.wait_timeout,
        python=sys.executable,
        filelock=filelock_version_or_error(),
    )
    try:
        if args.kind == "raw":
            rc = _observe_raw(tr, args)
        elif args.kind == "block-native":
            rc = _observe_block_filelock(tr, args)
        elif args.kind == "soft":
            rc = _observe_poll_filelock(tr, args, soft=True)
        else:
            rc = _observe_poll_filelock(tr, args, soft=False)
    except BaseException:  # noqa: BLE001
        tr.event("role.fatal", traceback=traceback.format_exc())
        rc = 70
    tr.event("role.end", rc=rc)
    tr.close()
    return rc


def role_exec_worker(args: argparse.Namespace) -> int:
    tr = Tracer(args.run_dir, "exec-worker")
    tr.event(
        "exec_worker.start",
        pid=os.getpid(),
        ppid=os.getppid(),
        parent_fd=args.parent_fd,
        lock_path=args.lock_path,
        python=sys.executable,
        filelock=filelock_version_or_error(),
    )
    probe_fd_state(tr, "exec_worker.parent_fd_probe", args.parent_fd, tag="fd-number-inherited-across-exec")
    tr.event("exec_worker.lsof_start", **lsof_snapshot(args.run_dir, "exec-worker-start", lock_basename="lockfile"))

    from filelock import FileLock, Timeout

    fresh = FileLock(args.lock_path, poll_interval=0.02)
    started = time.monotonic()
    try:
        fresh.acquire(blocking=False)
        tr.event("exec_worker.fresh_nb", result="acquired_unexpectedly")
        fresh.release()
    except Timeout:
        tr.event("exec_worker.fresh_nb_contended", elapsed_seconds=round(time.monotonic() - started, 4))
    except Exception as error:  # noqa: BLE001
        tr.event("exec_worker.fresh_nb_error", error=f"{type(error).__name__}: {error}")

    found, elapsed = wait_for_marker(args.run_dir, "parent-released", args.wait_timeout)
    tr.event("exec_worker.await_release_marker", found=found, elapsed_seconds=round(elapsed, 4))
    if not found:
        tr.event("exec_worker.give_up", reason="no-release-marker")
        tr.close()
        return 3

    started = time.monotonic()
    try:
        fresh.acquire(timeout=args.wait_timeout, poll_interval=0.02)
    except Timeout:
        tr.event("exec_worker.rebuilt_acquire", result="timeout")
        tr.close()
        return 4
    tr.event(
        "exec_worker.rebuilt_acquired",
        wait_after_marker_seconds=round(time.monotonic() - started, 4),
        lock_counter=fresh.lock_counter,
        creator_pid=fresh._creator_pid,
    )
    tr.event("exec_worker.lsof_held", **lsof_snapshot(args.run_dir, "exec-worker-held", lock_basename="lockfile"))
    time.sleep(args.child_hold)
    fresh.release()
    tr.event("exec_worker.released")
    tr.close()
    return 0


def raw_exit_child(args: argparse.Namespace, parent_fd: int) -> None:
    tr = Tracer(args.run_dir, "raw-child")
    try:
        tr.event(
            "raw_child.start",
            pid=os.getpid(),
            ppid=os.getppid(),
            inherited_fd=parent_fd,
            mode=args.mode,
        )
        probe_fd_state(tr, "raw_child.inherited_fd_probe", parent_fd, tag="immediately-after-fork")
        tr.event(
            "raw_child.lsof_inherited",
            **lsof_snapshot(args.run_dir, "raw-child-inherited", lock_basename=Path(args.lock_path).name),
        )
        import fcntl

        if args.mode == "unlock":
            found, elapsed = wait_for_marker(args.run_dir, "parent-released", args.wait_timeout)
            tr.event("raw_child.await_parent_release", found=found, elapsed_seconds=round(elapsed, 4))
            probe_fd_state(
                tr, "raw_child.duplicate_fd_after_parent_close", parent_fd, tag="dup-reference-still-open"
            )
            with contextlib.suppress(OSError):
                fcntl.flock(parent_fd, fcntl.LOCK_UN)
            os.close(parent_fd)
            tr.event("raw_child.closed_duplicate")
        else:
            found, elapsed = wait_for_marker(args.run_dir, "parent-exiting", args.wait_timeout)
            tr.event("raw_child.saw_parent_exit_marker", found=found, elapsed_seconds=round(elapsed, 4))
            time.sleep(max(0.0, args.child_release_delay))
            probe_fd_state(
                tr, "raw_child.still_holding_after_parent_exit", parent_fd, tag="lock-survives-parent-exit"
            )
            tr.event(
                "raw_child.lsof_holding_after_exit",
                **lsof_snapshot(
                    args.run_dir, "raw-child-holding", lock_basename=Path(args.lock_path).name
                ),
            )
            tr.event("raw_child.releasing_inherited_description", delay_seconds=args.child_release_delay)
            fcntl.flock(parent_fd, fcntl.LOCK_UN)
            os.close(parent_fd)
            tr.event("raw_child.released_and_closed")
            write_marker(args.run_dir, "raw-child-finished")
    except BaseException:  # noqa: BLE001
        tr.event("raw_child.fatal", traceback=traceback.format_exc())
    finally:
        tr.close()
        os._exit(0)


def role_raw_parent(args: argparse.Namespace) -> int:
    tr = Tracer(args.run_dir, "raw-exit-parent")
    tr.event(
        "role.start",
        role_kind="raw-parent",
        mode=args.mode,
        lock_path=args.lock_path,
        hold_seconds=args.hold,
        child_release_delay=args.child_release_delay,
        wait_timeout=args.wait_timeout,
    )
    install_kernel_trace(Path(args.run_dir))
    import fcntl

    fd = _RAW_OS_OPEN(args.lock_path, os.O_RDWR | os.O_CREAT, 0o644)
    TRACKED_FDS.add(fd)
    fcntl.flock(fd, fcntl.LOCK_EX)
    tr.event("raw_parent.lock_acquired", fd=fd, inode=os.fstat(fd).st_ino, mode=args.mode)
    write_marker(args.run_dir, "raw-parent-ready", {"fd": fd, "mode": args.mode})
    BOOTSTRAP["run_dir"] = args.run_dir
    BOOTSTRAP["watch_fd"] = fd
    BOOTSTRAP["watch_path"] = args.lock_path

    child_pid = os.fork()
    if child_pid == 0:
        raw_exit_child(args, fd)
    tr.event("raw_parent.forked_child", child_pid=child_pid)

    start = time.monotonic()
    time.sleep(max(0.05, args.hold))
    if args.mode == "unlock":
        tr.event("raw_parent.release_begin", action="flock-LOCK_UN+close")
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)
        TRACKED_FDS.discard(fd)
        tr.event("raw_parent.released", elapsed_seconds=round(time.monotonic() - start, 4))
        write_marker(args.run_dir, "parent-released", {"mode": "unlock"})
        _, status = os.waitpid(child_pid, 0)
        tr.event("raw_parent.child_reaped", child_pid=child_pid, wait_status=status)
        write_marker(args.run_dir, "raw-parent-done")
        tr.event("role.end", rc=0)
        tr.close()
        return 0

    tr.event(
        "raw_parent.os_exit_imminent",
        action="os._exit-without-unlock-or-close",
        child_pid=child_pid,
        elapsed_seconds=round(time.monotonic() - start, 4),
        note="父进程退出只关闭父侧 fd 引用；子进程继承的同一 open file description 仍持有 flock",
    )
    write_marker(args.run_dir, "parent-exiting", {"mode": "exit", "child_pid": child_pid})
    tr.close()
    os._exit(0)
    return 0  # pragma: no cover


def role_noop(args: argparse.Namespace) -> int:
    tr = Tracer(args.run_dir, "noop")
    tr.event("role.start", role_kind="noop", pid=os.getpid())
    time.sleep(0.05)
    tr.event("role.end", rc=0)
    tr.close()
    return 0


def cmd_role(args: argparse.Namespace) -> int:
    BOOTSTRAP["run_dir"] = args.run_dir
    if args.role_kind == "observer":
        return role_observer(args)
    if args.role_kind == "exec-worker":
        return role_exec_worker(args)
    if args.role_kind == "raw-parent":
        return role_raw_parent(args)
    if args.role_kind == "noop":
        return role_noop(args)
    return 2

# --- 场景 1：能力矩阵 ---------------------------------------------------------
def scenario_capability(run_dir: Path, args: argparse.Namespace, tr: Tracer) -> dict[str, Any]:
    caps = probe_capabilities(run_dir, tr)

    BOOTSTRAP.update(run_dir=str(run_dir), watch_fd=None, watch_path=None)
    child_pid = os.fork()
    if child_pid == 0:
        time.sleep(0.1)
        os._exit(0)
    _, status = os.waitpid(child_pid, 0)
    tr.event("capability.fork_control", child_pid=child_pid, wait_status=status)

    fired_path = run_dir / "events" / "atfork-subprocess-fired.jsonl"

    def _subprocess_atfork_child() -> None:
        raw_append_jsonl(
            fired_path,
            {"event": "atfork.subprocess_child_fired", "mono": time.monotonic(), "pid": os.getpid()},
        )

    if hasattr(os, "register_at_fork"):
        os.register_at_fork(after_in_child=_subprocess_atfork_child)
    noop_log = (run_dir / "events" / "stdout-atfork-noop.log").open("ab")
    try:
        completed = subprocess.run(
            [sys.executable, ROLE_SCRIPT, "role", "noop", "--run-dir", str(run_dir)],
            stdout=noop_log,
            stderr=subprocess.STDOUT,
            timeout=15,
            check=False,
        )
    finally:
        noop_log.close()
    caps["subprocess_atfork_hooks_fired"] = fired_path.exists()
    caps["fork_control_wait_status"] = status
    (run_dir / "capability.json").write_text(
        json.dumps(caps, ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8"
    )
    tr.event(
        "capability.subprocess_atfork_probe",
        rc=completed.returncode,
        atfork_hooks_fired_under_subprocess=fired_path.exists(),
    )
    return caps


# --- 场景 2：filelock + os.fork（预加载服务派生工作进程的主场景） ---------------
def early_raw_fd_probe(run_dir: Path, fd: int, parent_inode: int) -> dict[str, Any]:
    """子进程入口第一时间探测继承 fd（先于任何新文件打开，避免 fd 号码复用误判）。

    结果用原始 syscall 追加到独立 JSONL；此时 filelock 的 after-fork 钩子已经运行，
    被它关闭的锁 fd 应返回 EBADF。
    """
    import fcntl

    record: dict[str, Any] = {
        "event": "child.old_fd_probe",
        "mono": time.monotonic(),
        "wall": time.time(),
        "pid": os.getpid(),
        "ppid": os.getppid(),
        "role": "fork-child-fl",
        "seq": 0,
        "fd": fd,
        "phase": "before-child-opens-anything",
        "parent_lock_inode": parent_inode,
    }
    try:
        flags = fcntl.fcntl(fd, fcntl.F_GETFD)
        record["getfd_flags"] = flags
        record["fd_cloexec"] = bool(flags & fcntl.FD_CLOEXEC)
    except OSError as error:
        record["closed"] = True
        record["errno"] = error.errno
        record["error"] = f"{type(error).__name__}: {error.strerror}"
    else:
        try:
            stat_result = os.fstat(fd)
            record["fstat_ino"] = stat_result.st_ino
            record["fstat_dev"] = stat_result.st_dev
            record["closed"] = False
            record["identity_matches_parent_lock"] = stat_result.st_ino == parent_inode
        except OSError as error:
            record["fstat_error"] = f"{type(error).__name__}:errno={error.errno}"
            record["closed"] = True
    with contextlib.suppress(OSError):
        raw_append_jsonl(run_dir / "events" / f"child-old-fd-probe-{os.getpid()}.jsonl", record)
    return record


def fork_filelock_child(
    run_dir: Path,
    lock_path: Path,
    inherited_lock: Any,
    parent_fd: int,
    parent_inode: int,
    args: argparse.Namespace,
) -> None:
    early_probe = early_raw_fd_probe(run_dir, parent_fd, parent_inode)
    tr = Tracer(run_dir, "fork-child-fl")
    try:
        tr.event(
            "child.start",
            pid=os.getpid(),
            ppid=os.getppid(),
            inherited_object_id=id(inherited_lock),
            parent_fd_number=parent_fd,
            early_fd_probe_closed=early_probe.get("closed"),
            early_fd_probe_errno=early_probe.get("errno"),
        )
        probe_fd_state(
            tr,
            "child.old_fd_number_after_local_open",
            parent_fd,
            tag="fd-number-may-have-been-reused-by-this-tracer",
        )
        tr.event(
            "child.inherited_object_after_hooks",
            creator_pid=inherited_lock._creator_pid,
            is_locked=inherited_lock.is_locked,
            lock_counter=inherited_lock.lock_counter,
            ctx_fd=inherited_lock._context.lock_file_fd,
            thread_local=inherited_lock._settings.thread_local,
            singleton=inherited_lock._settings.is_singleton,
        )
        tr.event(
            "child.lsof_post_reset",
            **lsof_snapshot(run_dir, "child-post-reset", lock_basename=lock_path.name),
        )

        try:
            inherited_lock.acquire(blocking=False)
            tr.event("child.reuse_inherited_raised", result="acquired_unexpectedly")
        except Exception as error:  # noqa: BLE001 - 这正是要保留的守卫轨迹
            tr.event(
                "child.reuse_inherited_raised",
                error_type=type(error).__name__,
                message=str(error),
                expected=True,
            )

        import filelock

        fresh = filelock.FileLock(str(lock_path), poll_interval=0.02)
        started = time.monotonic()
        try:
            fresh.acquire(blocking=False)
            tr.event("child.fresh_nb", result="acquired_unexpectedly")
            fresh.release()
        except filelock.Timeout:
            tr.event("child.fresh_nb_contended", elapsed_seconds=round(time.monotonic() - started, 4))
        except Exception as error:  # noqa: BLE001
            tr.event("child.fresh_nb_error", error_type=type(error).__name__, message=str(error))
        raw_nb_flock_probe(tr, "child.raw_nb_probe", lock_path, tag="independent-open-in-child")

        found, elapsed = wait_for_marker(run_dir, "parent-released", args.wait_timeout)
        tr.event("child.await_release_marker", found=found, elapsed_seconds=round(elapsed, 4))
        if not found:
            tr.event("child.give_up", reason="no-parent-released-marker")
        else:
            started = time.monotonic()
            try:
                fresh.acquire(timeout=args.wait_timeout, poll_interval=0.02)
            except Exception as error:  # noqa: BLE001
                tr.event("child.rebuilt_acquire_error", error_type=type(error).__name__, message=str(error))
            else:
                tr.event(
                    "child.rebuilt_acquired",
                    wait_after_marker_seconds=round(time.monotonic() - started, 4),
                    creator_pid=fresh._creator_pid,
                    lock_counter=fresh.lock_counter,
                    new_object_id=id(fresh),
                )
                tr.event(
                    "child.lsof_rebuilt_held",
                    **lsof_snapshot(run_dir, "child-rebuilt-held", lock_basename=lock_path.name),
                )
                time.sleep(args.child_hold)
                fresh.release()
                tr.event("child.rebuilt_released")
    except BaseException:  # noqa: BLE001
        tr.event("child.fatal", traceback=traceback.format_exc())
    finally:
        tr.close()
        os._exit(0)


def scenario_fork_filelock(run_dir: Path, args: argparse.Namespace, tr: Tracer) -> None:
    import filelock

    lock_path = run_dir / "lockfile"
    install_kernel_trace(run_dir)
    BOOTSTRAP.update(run_dir=str(run_dir), watch_fd=None, watch_path=str(lock_path))

    def on_acquired(fd: int) -> None:
        TRACKED_FDS.add(fd)
        tr.event("parent.on_acquired_fd", fd=fd)

    lock = filelock.FileLock(str(lock_path), poll_interval=0.02, on_acquired=on_acquired)
    lock.acquire(blocking=False)
    fd = lock._context.lock_file_fd
    TRACKED_FDS.add(fd)
    acquired = tr.event(
        "parent.lock_acquired",
        fd=fd,
        creator_pid=lock._creator_pid,
        lock_counter=lock.lock_counter,
        inode=os.fstat(fd).st_ino,
        filelock_version=filelock.__version__,
    )
    t_acquired = acquired["mono"]
    tr.event("parent.lsof_held", **lsof_snapshot(run_dir, "parent-held", lock_basename=lock_path.name))
    BOOTSTRAP["watch_fd"] = fd

    procs = spawn_standard_observers(run_dir, lock_path, args, ("raw-poll", "filelock-block"))
    time.sleep(0.35)

    child_pid = os.fork()
    if child_pid == 0:
        fork_filelock_child(run_dir, lock_path, lock, fd, int(acquired["inode"]), args)
    tr.event("parent.fork_dispatched", child_pid=child_pid)

    if args.release_trigger == "file":
        found, elapsed = wait_for_marker(run_dir, "release-now", args.manual_timeout)
        tr.event("parent.manual_release_trigger", found=found, waited_seconds=round(elapsed, 4))
    else:
        delay = t_acquired + args.hold - time.monotonic()
        if delay > 0:
            time.sleep(delay)

    tr.event("parent.release_begin", trigger=args.release_trigger, hold_seconds=args.hold)
    lock.release()
    tr.event(
        "parent.lock_released",
        lock_counter=lock.lock_counter,
        is_locked=lock.is_locked,
        ctx_fd=lock._context.lock_file_fd,
    )
    write_marker(run_dir, "parent-released", {"lock_path": str(lock_path)})

    reap_role_procs(procs, tr, args.wait_timeout + 4)
    _, status = os.waitpid(child_pid, 0)
    tr.event("parent.fork_child_reaped", child_pid=child_pid, wait_status=status)
    time.sleep(max(0.0, args.tail))


# --- 场景 3：subprocess spawn（fork+exec 的全新工作进程） ---------------------
def scenario_spawn_exec(run_dir: Path, args: argparse.Namespace, tr: Tracer) -> None:
    import filelock

    lock_path = run_dir / "lockfile"
    install_kernel_trace(run_dir)
    BOOTSTRAP.update(run_dir=str(run_dir), watch_fd=None, watch_path=str(lock_path))

    lock = filelock.FileLock(str(lock_path), poll_interval=0.02)
    lock.acquire(blocking=False)
    fd = lock._context.lock_file_fd
    TRACKED_FDS.add(fd)
    acquired = tr.event(
        "parent.lock_acquired",
        fd=fd,
        creator_pid=lock._creator_pid,
        lock_counter=lock.lock_counter,
        inode=os.fstat(fd).st_ino,
        spawn_mode="subprocess-fork-exec",
    )
    t_acquired = acquired["mono"]
    tr.event("parent.lsof_held", **lsof_snapshot(run_dir, "parent-held", lock_basename=lock_path.name))

    procs = spawn_standard_observers(run_dir, lock_path, args, ("raw-poll", "filelock-block"))
    worker_log = (run_dir / "events" / "stdout-exec-worker.log").open("ab")
    worker = subprocess.Popen(
        [
            sys.executable,
            ROLE_SCRIPT,
            "role",
            "exec-worker",
            "--run-dir",
            str(run_dir),
            "--tag",
            "exec-worker",
            "--lock-path",
            str(lock_path),
            "--parent-fd",
            str(fd),
            "--wait-timeout",
            str(args.wait_timeout),
            "--child-hold",
            str(args.child_hold),
        ],
        stdout=worker_log,
        stderr=subprocess.STDOUT,
    )
    procs.append(("exec-worker", worker, worker_log))
    time.sleep(0.4)

    if args.release_trigger == "file":
        found, elapsed = wait_for_marker(run_dir, "release-now", args.manual_timeout)
        tr.event("parent.manual_release_trigger", found=found, waited_seconds=round(elapsed, 4))
    else:
        delay = t_acquired + args.hold - time.monotonic()
        if delay > 0:
            time.sleep(delay)

    tr.event("parent.release_begin", trigger=args.release_trigger, hold_seconds=args.hold)
    lock.release()
    tr.event("parent.lock_released", is_locked=lock.is_locked, ctx_fd=lock._context.lock_file_fd)
    write_marker(run_dir, "parent-released", {"lock_path": str(lock_path)})

    reap_role_procs(procs, tr, args.wait_timeout + 5)
    time.sleep(max(0.0, args.tail))


# --- 场景 4：裸 flock + fork，验证 open file description 继承语义 -------------
def scenario_raw_fork(run_dir: Path, args: argparse.Namespace, tr: Tracer, *, mode: str) -> None:
    lock_path = run_dir / "raw-lockfile"
    procs = spawn_standard_observers(run_dir, lock_path, args, ("raw-poll", "filelock-block"))
    parent_log = (run_dir / "events" / "stdout-raw-parent.log").open("ab")
    raw_parent = subprocess.Popen(
        [
            sys.executable,
            ROLE_SCRIPT,
            "role",
            "raw-parent",
            "--run-dir",
            str(run_dir),
            "--tag",
            "raw-parent",
            "--lock-path",
            str(lock_path),
            "--mode",
            mode,
            "--hold",
            str(args.hold),
            "--child-release-delay",
            str(args.child_release_delay),
            "--wait-timeout",
            str(args.wait_timeout),
        ],
        stdout=parent_log,
        stderr=subprocess.STDOUT,
    )
    procs.append(("raw-parent", raw_parent, parent_log))

    ready = marker_path(run_dir, "raw-parent-ready")
    found, elapsed = wait_for_marker(run_dir, "raw-parent-ready", 8.0)
    tr.event("supervisor.raw_parent_ready", found=found, elapsed_seconds=round(elapsed, 4), mode=mode)
    if not found:
        tr.event("supervisor.raw_parent_never_ready", log="events/stdout-raw-parent.log")

    reap_role_procs(procs, tr, args.wait_timeout + args.child_release_delay + 8)

    if mode == "exit":
        finished, elapsed = wait_for_marker(run_dir, "raw-child-finished", 10.0)
        tr.event("supervisor.raw_child_finished_marker", found=finished, elapsed_seconds=round(elapsed, 4))
    else:
        done, _ = wait_for_marker(run_dir, "raw-parent-done", 5.0)
        tr.event("supervisor.raw_parent_done_marker", found=done)
    time.sleep(max(0.0, args.tail))


# --- 场景 5：SoftFileLock 标记锁（flock 不可用时的降级原语） -------------------
def scenario_soft_marker(run_dir: Path, args: argparse.Namespace, tr: Tracer) -> None:
    from filelock import SoftFileLock

    lock_path = run_dir / "soft-lockfile"
    install_kernel_trace(run_dir)
    lock = SoftFileLock(str(lock_path), poll_interval=0.02)
    lock.acquire(blocking=False)
    tr.event(
        "parent.soft_acquired",
        lock_path=str(lock_path),
        marker_exists=lock_path.exists(),
        recorded_pid=lock.pid,
    )
    procs = spawn_standard_observers(run_dir, lock_path, args, ("soft-poll",))
    time.sleep(0.35)

    t0 = time.monotonic()
    if args.release_trigger == "file":
        found, elapsed = wait_for_marker(run_dir, "release-now", args.manual_timeout)
        tr.event("parent.manual_release_trigger", found=found, waited_seconds=round(elapsed, 4))
    else:
        delay = t0 + args.hold - time.monotonic()
        if delay > 0:
            time.sleep(delay)

    tr.event("parent.soft_release_begin", action="SoftFileLock.release->unlink marker")
    lock.release()
    tr.event("parent.soft_released", marker_exists_after_release=lock_path.exists())
    write_marker(run_dir, "parent-released", {"lock_path": str(lock_path)})

    reap_role_procs(procs, tr, args.wait_timeout + 4)
    time.sleep(max(0.0, args.tail))

# --- 轨迹合并、时间线与判定 ---------------------------------------------------
_ENVELOPE_KEYS = {
    "seq", "mono", "wall", "pid", "ppid", "role", "event", "_source", "order",
}


def load_records(run_dir: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    events_dir = run_dir / "events"
    if not events_dir.exists():
        return records
    for path in sorted(events_dir.glob("*.jsonl")):
        if path.name == "merged.jsonl":
            continue
        with contextlib.suppress(OSError):
            for line in path.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line:
                    continue
                with contextlib.suppress(json.JSONDecodeError):
                    record = json.loads(line)
                    record["_source"] = path.name
                    records.append(record)
    records.sort(
        key=lambda r: (
            r.get("mono") or 0.0,
            r.get("pid") or 0,
            r.get("seq") if r.get("seq") is not None else 0,
        )
    )
    for index, record in enumerate(records, start=1):
        record["order"] = index
    return records


def _detail_text(record: dict[str, Any]) -> str:
    parts: list[str] = []
    for key, value in record.items():
        if key in _ENVELOPE_KEYS:
            continue
        if isinstance(value, (dict, list)):
            text = json.dumps(value, ensure_ascii=False, sort_keys=True)
        else:
            text = str(value)
        if len(text) > 90:
            text = text[:87] + "..."
        parts.append(f"{key}={text}")
    detail = " ".join(parts)
    return detail[:240]


def render_timeline(run_dir: Path, records: list[dict[str, Any]], scenario: str) -> Path:
    t0 = min((r.get("mono") or 0.0 for r in records), default=0.0)
    lines = [
        f"# filelock fork-inheritance lab — scenario: {scenario}",
        f"# run_dir: {run_dir}",
        "# columns: order  T+seconds(monotonic)  pid/ppid  role  event  details",
    ]
    for record in records:
        dt = (record.get("mono") or 0.0) - t0
        lines.append(
            f"{record['order']:03d} T+{dt:7.3f} {record.get('pid', 0):>6}/{record.get('ppid', 0):<6} "
            f"{str(record.get('role', '')):<24} {str(record.get('event', '')):<38} {_detail_text(record)}"
        )
    path = run_dir / "timeline.txt"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _named(records: list[dict[str, Any]], event: str) -> list[dict[str, Any]]:
    return [r for r in records if r.get("event") == event]


def _first(records: list[dict[str, Any]], event: str) -> dict[str, Any] | None:
    items = _named(records, event)
    return items[0] if items else None


def _kernel_unlocks(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        r
        for r in _named(records, "kernel.flock")
        if r.get("ok") and "LOCK_UN" in r.get("op_names", [])
    ]


def _reaped_ok(records: list[dict[str, Any]], tag: str | None = None) -> bool:
    reaped = _named(records, "supervisor.role_reaped")
    if tag is not None:
        reaped = [r for r in reaped if r.get("tag") == tag]
    return bool(reaped) and all(r.get("rc") == 0 for r in reaped)


def _check(
    checks: list[dict[str, Any]],
    check_id: str,
    title: str,
    passed: bool,
    expected: str,
    observed: Any,
) -> bool:
    checks.append(
        {
            "id": check_id,
            "title": title,
            "pass": bool(passed),
            "expected": expected,
            "observed": observed,
        }
    )
    return bool(passed)


def build_verdict(scenario: str, records: list[dict[str, Any]], run_dir: Path) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    metrics: dict[str, Any] = {}
    labels: list[str] = []
    classification: dict[str, Any] = {}
    caps_path = run_dir / "capability.json"
    caps = json.loads(caps_path.read_text(encoding="utf-8")) if caps_path.exists() else {}

    observer_acq = _named(records, "observer.acquired")
    fatal_roles = _named(records, "role.fatal")

    if scenario == "capability":
        report = _first(records, "capability.report") or {}
        _check(checks, "cap.python", "解释器可运行且 filelock 可导入", bool(report.get("filelock_version")),
               "filelock version", report.get("filelock_version") or report.get("filelock_import_error"))
        _check(checks, "cap.fork", "本机提供 os.fork 与 register_at_fork",
               report.get("os_fork") is True and report.get("os_register_at_fork") is True,
               "both true", {"os_fork": report.get("os_fork"), "register_at_fork": report.get("os_register_at_fork")})
        flock_ok = report.get("flock_on_run_dir") == "supported"
        _check(checks, "cap.flock", "运行目录上 fcntl.flock 可用", flock_ok, "supported",
               report.get("flock_on_run_dir"))
        _check(checks, "cap.cloexec", "os.open 默认带 FD_CLOEXEC（exec 隔离基础）",
               report.get("os_open_default_cloexec") is True, "true on CPython 3.12",
               report.get("os_open_default_cloexec"))
        fork_ctrl = _first(records, "capability.fork_control") or {}
        _check(checks, "cap.fork-control", "os.fork 父子控制轨迹完成", fork_ctrl.get("wait_status") == 0,
               "wait status 0", fork_ctrl.get("wait_status"))
        atfork_sub = _first(records, "capability.subprocess_atfork_probe") or {}
        _check(checks, "cap.subprocess-atfork-probe", "subprocess fork-exec 的 at-fork 回调已实测记录",
               "atfork_hooks_fired_under_subprocess" in atfork_sub, "probe recorded",
               atfork_sub.get("atfork_hooks_fired_under_subprocess"))
        metrics["subprocess_atfork_hooks_fired"] = atfork_sub.get("atfork_hooks_fired_under_subprocess")
        labels.append("PLATFORM_CAPABILITY_MATRIX")
        classification["platform_unsupported"] = {
            "category": "本机行为不支持",
            "supported_here": flock_ok and report.get("os_fork") is True,
            "evidence": {"flock": report.get("flock_on_run_dir"), "fork": report.get("os_fork"),
                         "fcntl": report.get("fcntl_module")},
            "oncall_rule": "若 flock 探测为 unsupported(ENOSYS) 或无 os.fork，轨迹里的锁失败属于平台/文件系统能力问题，"
                           "不能按‘锁被同行持有’处理；filelock 会降级 SoftFileLock（见 soft-marker 场景）。",
        }

    elif scenario == "fork-filelock":
        boot = [r for r in _named(records, "atfork.bootstrap_child")
                if r.get("raw_fd_alive_before_filelock_hook") is True]
        _check(checks, "ff.bootstrap-raw-fd", "filelock 钩子运行前，引导钩子看到继承 fd 仍存活",
               bool(boot), "bootstrap raw_fd_alive=true", len(boot))
        old_probe = _first(records, "child.old_fd_probe") or {}
        _check(checks, "ff.hook-closed-fd", "filelock after-fork 钩子关闭子进程继承的锁 fd（EBADF）",
               old_probe.get("closed") is True and old_probe.get("errno") == 9,
               "closed=true errno=9(EBADF)", {k: old_probe.get(k) for k in ("fd", "closed", "errno", "error")})
        reset = _first(records, "child.inherited_object_after_hooks") or {}
        reset_ok = reset.get("creator_pid") == -1 and reset.get("is_locked") is False and (
            reset.get("lock_counter") == 0 and reset.get("ctx_fd") is None)
        _check(checks, "ff.object-reset", "继承的 FileLock 对象被重置为无状态外壳（必须新建实例）",
               reset_ok, "creator_pid=-1,is_locked=false,counter=0,ctx_fd=null",
               {k: reset.get(k) for k in ("creator_pid", "is_locked", "lock_counter", "ctx_fd")})
        reuse = _first(records, "child.reuse_inherited_raised") or {}
        reuse_ok = reuse.get("error_type") == "RuntimeError" and "inherited across fork" in str(reuse.get("message"))
        _check(checks, "ff.reuse-guard", "子进程复用旧实例被明确拒绝并提示 construct a new instance",
               reuse_ok, "RuntimeError: ... inherited across fork; construct a new instance",
               {"error_type": reuse.get("error_type"), "message": reuse.get("message")})
        nb = _first(records, "child.fresh_nb_contended")
        raw_nb = _first(records, "child.raw_nb_probe") or {}
        _check(checks, "ff.fresh-contended", "子进程新建实例在父持锁期间 NB 获取失败（锁仍在父手中）",
               nb is not None and raw_nb.get("result") == "contended",
               "child.fresh_nb_contended + raw NB contended",
               {"fresh_nb": bool(nb), "raw_result": raw_nb.get("result"), "raw_errno": raw_nb.get("errno")})
        unlocks = _kernel_unlocks(records)
        parent_pid = (_first(records, "parent.lock_acquired") or {}).get("pid")
        parent_unlock = next((r for r in unlocks if r.get("pid") == parent_pid), None) or (unlocks[-1] if unlocks else None)
        _check(checks, "ff.parent-kernel-unlock", "父进程 release 的内核边界=flock(LOCK_UN) 成功返回",
               parent_unlock is not None, "kernel.flock LOCK_UN ok",
               None if parent_unlock is None else {"mono": round(parent_unlock["mono"], 4), "pid": parent_unlock["pid"]})
        child_rebuilt = _first(records, "child.rebuilt_acquired")
        release_mono = parent_unlock["mono"] if parent_unlock else None
        after = [r for r in observer_acq if release_mono is not None and r["mono"] >= release_mono - 0.05]
        first_ext = min(after, key=lambda r: r["mono"]) if after else None
        delta = round((first_ext["mono"] - release_mono) * 1000, 1) if first_ext and release_mono else None
        any_contenders = observer_acq + _named(records, "child.rebuilt_acquired")
        after_any = [r for r in any_contenders if release_mono is not None and r["mono"] >= release_mono - 0.05]
        first_any = min(after_any, key=lambda r: r["mono"]) if after_any else None
        delta_any = round((first_any["mono"] - release_mono) * 1000, 1) if first_any and release_mono else None
        _check(checks, "ff.third-party-after-release", "父释放后，其他合法进程在毫秒级拿到锁",
               delta is not None and delta <= 3000, "release->first observer acquire <=3000ms",
               {"delta_ms": delta, "observer": first_ext.get("role") if first_ext else None})
        rebuilt_ok = child_rebuilt is not None and child_rebuilt.get("creator_pid") == child_rebuilt.get("pid")
        _check(checks, "ff.child-rebuilt-new-instance", "子进程用新建 FileLock 在释放后成功获锁",
               rebuilt_ok, "child.rebuilt_acquired creator_pid=child pid",
               {k: child_rebuilt.get(k) for k in ("creator_pid", "pid", "wait_after_marker_seconds")} if child_rebuilt else None)
        _check(checks, "ff.no-role-fatal", "所有角色进程无致命异常、回收码为 0",
               not fatal_roles and _reaped_ok(records, "raw-poll") and _reaped_ok(records, "filelock-block"),
               "no role.fatal; reaped rc=0", {"fatal": len(fatal_roles)})
        metrics.update(parent_unlock_mono=round(release_mono, 4) if release_mono else None,
                       first_external_acquire_mono=round(first_ext["mono"], 4) if first_ext else None,
                       release_to_first_acquire_ms=delta,
                       release_to_first_contender_ms=delta_any,
                       first_contender_role=first_any.get("role") if first_any else None,
                       child_rebuilt_wait_seconds=child_rebuilt.get("wait_after_marker_seconds") if child_rebuilt else None)
        labels.extend(["HANDLE_CLOSED_IN_FORK_CHILD__REBUILD_OBJECT",
                       "LOCK_CONTESTABLE__AFTER_PARENT_FLOCK_UN",
                       "NATIVE_FLOCK_OPERATIONAL"])
        classification["handle_closed"] = {
            "category": "句柄已关 / 对象必须重建",
            "pass": bool(old_probe.get("closed") and reset_ok and reuse_ok),
            "evidence_events": ["atfork.bootstrap_child", "child.old_fd_probe",
                                "child.inherited_object_after_hooks", "child.reuse_inherited_raised"],
            "conclusion": "fork 后 filelock 的 after-fork 钩子已关闭继承 fd 并把旧 FileLock 重置为 -1 PID 外壳；"
                          "旧实例再 acquire 会抛 RuntimeError。值班处置：子进程必须 new FileLock(path) 自行 acquire，"
                          "不能复用父进程的锁对象/计数器。",
        }
        classification["lock_contestable"] = {
            "category": "锁可竞争（内核锁随 open file description）",
            "pass": delta is not None and delta <= 3000,
            "evidence_events": ["parent.release_begin", "kernel.flock(LOCK_UN)", "observer.acquired"],
            "conclusion": "父进程真正释放点是 flock(LOCK_UN) 返回（其后才 close）；该时刻之后独立进程的新 open 争抢成功。"
                          "子进程旧 fd 关闭只影响子进程引用，不等于父锁释放。",
        }

    elif scenario == "spawn-exec":
        probe = _first(records, "exec_worker.parent_fd_probe") or {}
        _check(checks, "se.fd-ebadf-after-exec", "exec 工作进程里父 fd 编号已不可用（CLOEXEC+close_fds）",
               probe.get("closed") is True and probe.get("errno") == 9,
               "F_GETFD -> EBADF(9)", {k: probe.get(k) for k in ("fd", "closed", "errno", "verdict")})
        nb = _first(records, "exec_worker.fresh_nb_contended")
        _check(checks, "se.fresh-contended", "新解释器中的新 FileLock 在父持锁时竞争失败",
               nb is not None, "exec_worker.fresh_nb_contended", bool(nb))
        unlocks = _kernel_unlocks(records)
        parent_pid = (_first(records, "parent.lock_acquired") or {}).get("pid")
        parent_unlock = next((r for r in unlocks if r.get("pid") == parent_pid), None) or (unlocks[-1] if unlocks else None)
        release_mono = parent_unlock["mono"] if parent_unlock else None
        worker_acq = _first(records, "exec_worker.rebuilt_acquired")
        after = [r for r in observer_acq if release_mono is not None and r["mono"] >= release_mono - 0.05]
        first_ext = min(after, key=lambda r: r["mono"]) if after else None
        delta = round((first_ext["mono"] - release_mono) * 1000, 1) if first_ext and release_mono else None
        any_contenders = observer_acq + _named(records, "exec_worker.rebuilt_acquired")
        after_any = [r for r in any_contenders if release_mono is not None and r["mono"] >= release_mono - 0.05]
        first_any = min(after_any, key=lambda r: r["mono"]) if after_any else None
        delta_any = round((first_any["mono"] - release_mono) * 1000, 1) if first_any and release_mono else None
        _check(checks, "se.release-boundary", "父 release 的 LOCK_UN 边界有内核轨迹", parent_unlock is not None,
               "kernel.flock LOCK_UN ok", None if parent_unlock else None)
        _check(checks, "se.contention-timing", "释放后 observer 与 exec worker 均获锁",
               delta is not None and delta <= 3000 and worker_acq is not None,
               "observer delta<=3000ms and exec_worker.rebuilt_acquired",
               {"observer_delta_ms": delta, "worker_acquired": bool(worker_acq),
                "first_contender_ms": delta_any})
        _check(checks, "se.reap-ok", "exec-worker 与 observer 回收码均为 0",
               not fatal_roles and _reaped_ok(records, "exec-worker") and _reaped_ok(records, "raw-poll"),
               "supervisor.role_reaped rc=0", {"fatal": len(fatal_roles)})
        metrics.update(release_to_first_acquire_ms=delta,
                       release_to_first_contender_ms=delta_any,
                       first_contender_role=first_any.get("role") if first_any else None,
                       worker_wait_after_marker=worker_acq.get("wait_after_marker_seconds") if worker_acq else None)
        labels.extend(["CLEAN_EXEC_SLATE__ALL_OBJECTS_REBUILT", "LOCK_CONTESTABLE__AFTER_RELEASE"])
        classification["handle_closed"] = {
            "category": "句柄已关 / 全新进程无继承状态",
            "pass": bool(probe.get("closed") and nb is not None and worker_acq is not None),
            "evidence_events": ["exec_worker.start", "exec_worker.parent_fd_probe",
                                "exec_worker.fresh_nb_contended", "exec_worker.rebuilt_acquired"],
            "conclusion": "subprocess+exec 是全新解释器：Python 默认 CLOEXEC 且 subprocess close_fds=True，"
                          "父锁 fd 不会跨 exec；filelock 单例/注册表/线程状态全部不存在。工作进程只能、也必须自建锁。",
        }
        classification["lock_contestable"] = {
            "category": "锁可竞争",
            "pass": delta is not None and delta <= 3000,
            "evidence_events": ["kernel.flock(LOCK_UN)", "observer.acquired", "exec_worker.rebuilt_acquired"],
            "conclusion": "父进程 release 后锁立即对其他合法进程可竞争；时间差见 metrics.release_to_first_acquire_ms。",
        }

    elif scenario in ("raw-fork-exit", "raw-fork-unlock"):
        mode = "exit" if scenario == "raw-fork-exit" else "unlock"
        parent_acq = _first(records, "raw_parent.lock_acquired") or {}
        parent_pid = parent_acq.get("pid")
        boot = [r for r in _named(records, "atfork.bootstrap_child")
                if r.get("raw_fd_alive_before_filelock_hook") is True]
        child_probe = _first(records, "raw_child.inherited_fd_probe") or {}
        _check(checks, "raw.parent-held", "裸 flock 父角色成功持锁", parent_acq.get("fd") is not None,
               "raw_parent.lock_acquired fd", parent_acq.get("fd"))
        _check(checks, "raw.fork-inherits-description", "fork 子进程在 filelock 体系之外继承到同一 fd（无钩子关闭）",
               bool(boot) and child_probe.get("closed") is False,
               "bootstrap alive + child F_GETFD ok",
               {"bootstrap": len(boot), "child_closed": child_probe.get("closed")})
        unlocks = _kernel_unlocks(records)
        parent_unlocks = [r for r in unlocks if r.get("pid") == parent_pid]
        child_release = _first(records, "raw_child.releasing_inherited_description")
        child_pid = (_first(records, "raw_child.start") or {}).get("pid")
        child_unlock = next((r for r in unlocks if r.get("pid") == child_pid), None)

        exit_event = _first(records, "raw_parent.os_exit_imminent")
        if mode == "exit":
            exit_mono = exit_event["mono"] if exit_event else None
            _check(checks, "raw.exit-no-unlock", "父进程按实验设计 os._exit，未做 LOCK_UN/close",
                   exit_event is not None and not parent_unlocks,
                   "os_exit_imminent present; no LOCK_UN from parent pid",
                   {"exit_event": bool(exit_event), "parent_unlock_count": len(parent_unlocks)})
            contended_after_exit = [
                r for r in _named(records, "observer.attempt")
                if r.get("result") == "contended" and exit_mono is not None
                and r["mono"] > exit_mono and (child_release is None or r["mono"] < child_release["mono"])
            ]
            _check(checks, "raw.lock-survives-parent-exit",
                   "父退出后、子释放前，第三方轮询持续 EWOULDBLOCK——锁随继承的 open description 存活",
                   len(contended_after_exit) >= 2, ">=2 contended attempts after parent exit",
                   {"contended_attempts_after_exit": len(contended_after_exit)})
            release_mono = (child_unlock or child_release or {}).get("mono") if (child_unlock or child_release) else None
            finished = _first(records, "supervisor.raw_child_finished_marker") or {}
            _check(checks, "raw.child-finished", "子进程完成释放并写 finished 标记",
                   finished.get("found") is True, "raw-child-finished marker", finished.get("found"))
            label = "LOCK_SURVIVES_PARENT_EXIT_VIA_INHERITED_OPEN_DESCRIPTION"
            conclusion = ("父进程退出只关闭它自己的 fd 引用；fork 子进程仍持有指向同一 open file description 的 dup fd，"
                          "flock 锁因此不释放，其他进程继续竞争失败，直到子进程 LOCK_UN/close 或退出。")
        else:
            release_event = _first(records, "raw_parent.released")
            parent_unlock = parent_unlocks[-1] if parent_unlocks else None
            release_mono = parent_unlock["mono"] if parent_unlock else (release_event["mono"] if release_event else None)
            dup_after = _first(records, "raw_child.duplicate_fd_after_parent_close") or {}
            _check(checks, "raw.unlock-boundary", "父进程显式 LOCK_UN+close 是真正释放边界",
                   parent_unlock is not None and release_event is not None,
                   "parent kernel LOCK_UN + raw_parent.released",
                   {"parent_unlock": bool(parent_unlock), "released_event": bool(release_event)})
            _check(checks, "raw.child-dup-survives", "父关闭后子进程的 dup fd 编号仍可访问（同一 open description）",
                   dup_after.get("closed") is False, "duplicate fd F_GETFD ok", dup_after.get("closed"))
            label = "EXPLICIT_PARENT_UNLOCK_RELEASES_SHARED_DESCRIPTION"
            conclusion = ("flock(LOCK_UN) 作用于共享的 open file description：父进程一次解锁，子进程的重复 fd 即使仍打开，"
                          "锁也立即释放；父随后 close 只减少引用计数。")

        after = [r for r in observer_acq if release_mono is not None and r["mono"] >= release_mono - 0.05]
        first_ext = min(after, key=lambda r: r["mono"]) if after else None
        delta = round((first_ext["mono"] - release_mono) * 1000, 1) if first_ext and release_mono else None
        _check(checks, "raw.third-party-timing", "释放边界后其他合法进程获锁（含 filelock 客户端与裸 flock 客户端互通）",
               delta is not None and delta <= 2000, "release->acquire <=2000ms",
               {"delta_ms": delta, "winner": first_ext.get("role") if first_ext else None,
                "method": first_ext.get("method") if first_ext else None})
        _check(checks, "raw.reap-ok", "observer 与 raw-parent 角色回收正常、无致命异常",
               not fatal_roles and _reaped_ok(records, "raw-poll") and _reaped_ok(records, "filelock-block"),
               "rc=0; no role.fatal", {"fatal": len(fatal_roles)})
        metrics.update(release_boundary_mono=round(release_mono, 4) if release_mono else None,
                        first_external_acquire_ms=delta, mode=mode)
        labels.append(label)
        classification["lock_contestable"] = {
            "category": "锁可竞争 / 释放时机",
            "pass": delta is not None and delta <= 2000,
            "evidence_events": ["raw_parent.lock_acquired", "kernel.flock", "observer.attempt", "observer.acquired"],
            "conclusion": conclusion,
        }
        classification["handle_closed"] = {
            "category": "句柄层级（裸 fd 与 filelock 托管 fd 的差异）",
            "pass": bool(child_probe.get("closed") is False),
            "evidence_events": ["atfork.bootstrap_child", "raw_child.inherited_fd_probe"],
            "conclusion": "裸 fd 不经 filelock 的 fork 登记，子进程原样继承；而 filelock 托管的 fd 会被 after-fork 钩子关闭。"
                           "值班排查时先分清锁句柄是哪一层对象。",
        }

    elif scenario == "soft-marker":
        acquired = _first(records, "parent.soft_acquired") or {}
        released = _first(records, "parent.soft_released") or {}
        unlinks = _named(records, "kernel.unlink")
        contended = _named(records, "observer.attempt")
        _check(checks, "soft.marker-held", "SoftFileLock 以标记文件存在性持锁（含 PID 记录）",
               acquired.get("marker_exists") is True and acquired.get("recorded_pid") is not None,
               "marker exists + recorded pid", {"marker": acquired.get("marker_exists"), "pid": acquired.get("recorded_pid")})
        _check(checks, "soft.contended", "持标记期间 soft observer NB 轮询持续失败",
               len(contended) >= 1 and all(r.get("result") == "contended" for r in contended),
               ">=1 contended attempt", len(contended))
        release_mono = released["mono"] if released else None
        _check(checks, "soft.release-unlinks-marker", "SoftFileLock 释放=删除标记文件（kernel.unlink 轨迹）",
               released.get("marker_exists_after_release") is False and bool(unlinks),
               "marker gone + kernel.unlink", {"marker_after": released.get("marker_exists_after_release"),
                                               "unlink_events": len(unlinks)})
        after = [r for r in observer_acq if release_mono is not None and r["mono"] >= release_mono - 0.05]
        first_ext = min(after, key=lambda r: r["mono"]) if after else None
        delta = round((first_ext["mono"] - release_mono) * 1000, 1) if first_ext and release_mono else None
        _check(checks, "soft.observer-acquires", "标记删除后其他 SoftFileLock 进程经 O_EXCL 创建获锁",
               delta is not None and delta <= 3000, "release->acquire <=3000ms", {"delta_ms": delta})
        _check(checks, "soft.reap-ok", "soft observer 回收码 0、无致命异常",
               not fatal_roles and _reaped_ok(records, "soft-poll"), "rc=0", {"fatal": len(fatal_roles)})
        metrics.update(release_to_first_acquire_ms=delta)
        labels.append("SOFT_MARKER_FALLBACK__RELEASE_IS_UNLINK")
        classification["platform_unsupported"] = {
            "category": "本机行为不支持时的降级路径",
            "pass": True,
            "evidence_events": ["parent.soft_acquired", "observer.attempt", "parent.soft_released", "kernel.unlink"],
            "conclusion": "当文件系统不支持 flock（ENOSYS，如部分网络/特殊挂载）或平台无 fcntl 时，filelock 自动降级为 "
                          "SoftFileLock 存在性标记：互斥靠 O_CREAT|O_EXCL，释放靠 unlink。轨迹签名是 marker/unlink 而非 "
                          "flock EWOULDBLOCK；判读时不要把两类锁的失败混为一谈。",
        }

    overall = all(check["pass"] for check in checks)
    verdict = {
        "lab_version": LAB_VERSION,
        "scenario": scenario,
        "run_dir": str(run_dir),
        "overall_pass": overall,
        "labels": labels,
        "metrics": metrics,
        "checks": checks,
        "oncall_classification": classification,
        "event_count": len(records),
    }
    (run_dir / "verdict.json").write_text(
        json.dumps(verdict, ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8"
    )
    return verdict


def finalize_scenario(run_dir: Path, scenario: str, *, fatal: str | None = None) -> dict[str, Any]:
    records = load_records(run_dir)
    merged = run_dir / "merged.jsonl"
    with merged.open("w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
    render_timeline(run_dir, records, scenario)
    verdict = build_verdict(scenario, records, run_dir)
    if fatal:
        verdict["fatal"] = fatal
        verdict["overall_pass"] = False
        (run_dir / "verdict.json").write_text(
            json.dumps(verdict, ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8"
        )
    return verdict


# --- CLI ---------------------------------------------------------------------
SCENARIOS: dict[str, tuple[Callable[..., None], dict[str, str]]] = {
    "capability": (scenario_capability, {}),  # type: ignore[dict-item]
    "fork-filelock": (scenario_fork_filelock, {}),
    "spawn-exec": (scenario_spawn_exec, {}),
    "raw-fork-exit": (scenario_raw_fork, {"mode": "exit"}),
    "raw-fork-unlock": (scenario_raw_fork, {"mode": "unlock"}),
    "soft-marker": (scenario_soft_marker, {}),
}
SCENARIO_ORDER = ["capability", "fork-filelock", "spawn-exec", "raw-fork-exit", "raw-fork-unlock", "soft-marker"]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lock_lab.py",
        description="filelock 子进程继承时间可控试验台（本地临时文件、真实父子进程轨迹）",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="运行一个或全部场景并生成轨迹与判定")
    run.add_argument("--scenario", default="all", choices=["all", *SCENARIO_ORDER])
    run.add_argument("--out-root", default=None, help="运行根目录（默认 $FORK_LAB_OUT_ROOT 或 $TMPDIR/fork-lock-lab）")
    run.add_argument("--hold", type=float, default=2.0, help="父进程持锁秒数，到时受控释放/退出（时间控制旋钮）")
    run.add_argument("--interval", type=float, default=0.05, help="轮询 observer 的尝试间隔秒")
    run.add_argument("--tail", type=float, default=1.0, help="收尾等待秒数")
    run.add_argument("--wait-timeout", type=float, default=12.0, help="角色等待锁/标记的超时秒")
    run.add_argument("--child-hold", type=float, default=0.6, help="子进程重建获锁后的持有秒数")
    run.add_argument("--child-release-delay", type=float, default=1.5, help="raw-exit 子进程在父退出后多久释放")
    run.add_argument("--release-trigger", choices=["timer", "file"], default="timer",
                     help="timer=按 --hold 自动；file=等待 markers/release-now（用 release 子命令触发）")
    run.add_argument("--manual-timeout", type=float, default=120.0, help="file 触发模式的最长等待秒")

    role = sub.add_parser("role", help=argparse.SUPPRESS)
    role.add_argument("role_kind", choices=["observer", "exec-worker", "raw-parent", "noop"])
    role.add_argument("--run-dir", required=True)
    role.add_argument("--tag", default="role")
    role.add_argument("--lock-path", default=None)
    role.add_argument("--parent-fd", type=int, default=-1)
    role.add_argument("--kind", default="native", choices=["native", "raw", "soft", "block-native"])
    role.add_argument("--interval", type=float, default=0.05)
    role.add_argument("--hold-seconds", type=float, default=0.25)
    role.add_argument("--wait-timeout", type=float, default=12.0)
    role.add_argument("--child-hold", type=float, default=0.6)
    role.add_argument("--mode", choices=["exit", "unlock"], default="exit")
    role.add_argument("--hold", type=float, default=2.0)
    role.add_argument("--child-release-delay", type=float, default=1.5)

    release = sub.add_parser("release", help="在 file 触发模式下发出 release-now 标记")
    release.add_argument("run_dir")

    show = sub.add_parser("show", help="打印某次运行的 timeline.txt 与 verdict.json")
    show.add_argument("run_dir")
    return parser


def cmd_run(args: argparse.Namespace) -> int:
    run_root = make_run_root(args.out_root)
    names = SCENARIO_ORDER if args.scenario == "all" else [args.scenario]
    summary: list[dict[str, Any]] = []
    for name in names:
        run_dir = run_root / name
        run_dir.mkdir(parents=True, exist_ok=True)
        tr = Tracer(run_dir, "orchestrator")
        tr.event("run.start", scenario=name, lab_version=LAB_VERSION,
                 options={k: v for k, v in vars(args).items() if k != "command"})
        function, extra = SCENARIOS[name]
        fatal_text: str | None = None
        try:
            function(run_dir, args, tr, **extra)  # type: ignore[operator]
            tr.event("run.scenario_finished")
        except BaseException:  # noqa: BLE001 - 任何场景崩溃都要落轨迹与判定
            fatal_text = traceback.format_exc()
            tr.event("run.fatal", traceback=fatal_text)
        finally:
            tr.close()
        verdict = finalize_scenario(run_dir, name, fatal=fatal_text)
        item = {
            "scenario": name,
            "run_dir": str(run_dir),
            "pass": bool(verdict.get("overall_pass")),
            "fatal": fatal_text,
            "timeline": str(run_dir / "timeline.txt"),
            "verdict": str(run_dir / "verdict.json"),
        }
        summary.append(item)
        print(f"\n=== {name}: {'PASS' if item['pass'] else 'FAIL'} ===")
        print(f"  run_dir : {run_dir}")
        print(f"  timeline: {run_dir / 'timeline.txt'}")
        print(f"  verdict : {run_dir / 'verdict.json'}")
        for check in verdict.get("checks", []):
            print(f"  [{'PASS' if check['pass'] else 'FAIL'}] {check['id']}: {check['title']}")
        for metric_key, metric_value in verdict.get("metrics", {}).items():
            print(f"  metric {metric_key} = {metric_value}")
        if fatal_text:
            print(fatal_text)

    (run_root / "run-summary.json").write_text(
        json.dumps({"lab_version": LAB_VERSION, "run_root": str(run_root), "scenarios": summary},
                   ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    print(f"\nrun_root: {run_root}")
    print("summary :", run_root / "run-summary.json")
    return 0 if all(item["pass"] for item in summary) else 1


def cmd_release(args: argparse.Namespace) -> int:
    path = write_marker(args.run_dir, "release-now", {"requested_by": "lock_lab.py release"})
    print(f"release marker written: {path}")
    return 0


def cmd_show(args: argparse.Namespace) -> int:
    run_dir = Path(args.run_dir)
    timeline = run_dir / "timeline.txt"
    if timeline.exists():
        print(timeline.read_text(encoding="utf-8"))
    verdict = run_dir / "verdict.json"
    if verdict.exists():
        print("\n--- verdict.json ---")
        print(verdict.read_text(encoding="utf-8"))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "run":
        return cmd_run(args)
    if args.command == "role":
        return cmd_role(args)
    if args.command == "release":
        return cmd_release(args)
    if args.command == "show":
        return cmd_show(args)
    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
