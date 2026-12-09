"""Run a command against two disposable localhost PostgreSQL clusters.

This is the local equivalent of ``.feedback/lab.py`` for environments without
the Linux laboratory VM.  It mirrors the reviewer harness used for the
psycopg cutover tasks: two independent ``initdb`` clusters on random free
TCP ports, with ``LAB_OLD_*`` / ``LAB_NEW_*`` / ``LAB_USER`` / ``LAB_DB``
environment variables exported for the child command.

PostgreSQL binaries are discovered from (in order):

* ``LO_PG_BIN`` (directory containing ``postgres``/``initdb``);
* a PostgreSQL install left by the sibling desktop review under
  ``jobs/76451/desktop-review/.../postgresql/install/bin``;
* ``PATH`` (Homebrew ``postgresql@*`` etc.).

Example::

    .venv/bin/python tools/local_pg.py -- .venv/bin/python -m lo_cutover.acceptance all
"""

from __future__ import annotations

from contextlib import ExitStack
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile


def find_pg_bin() -> Path:
    candidates: list[Path] = []
    if os.environ.get("LO_PG_BIN"):
        candidates.append(Path(os.environ["LO_PG_BIN"]))
    # Walk upwards to the shared ``jobs`` root; sibling review jobs (e.g. the
    # T10 psycopg review, uid 76451) built a relocatable PostgreSQL 17.7.
    for parent in Path(__file__).resolve().parents:
        if parent.name == "jobs":
            candidates.extend([
                parent / "76451/desktop-review/attempt-001/postgresql/install/bin",
                parent / "76451/desktop-review/attempt-002/postgresql/install/bin",
            ])
            break
    for directory in candidates:
        if (directory / "postgres").exists() and (directory / "initdb").exists():
            return directory
    from shutil import which
    found = which("postgres")
    if found:
        return Path(found).parent
    raise SystemExit(
        "PostgreSQL server binaries not found; set LO_PG_BIN to a directory "
        "containing postgres and initdb (the task reviewer builds PG 17 from "
        "source if needed)."
    )


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def main() -> int:
    if len(sys.argv) < 2 or sys.argv[1] != "--":
        raise SystemExit("usage: local_pg.py -- <command> [args...]")
    command = sys.argv[2:]
    pg_bin = find_pg_bin()
    work_root = Path(os.environ.get("LO_PG_HOME", tempfile.gettempdir()))
    work_root.mkdir(parents=True, exist_ok=True)
    review_tmp = work_root / "lo-cutover-pg"
    review_tmp.mkdir(parents=True, exist_ok=True)

    base_env = dict(os.environ)
    base_env.update({
        "LC_ALL": "C",
        "TZ": "UTC",
        "LAB_USER": os.environ.get("LO_PG_USER", "lab"),
        "LAB_PASSWORD": "",
        "LAB_DB": "postgres",
        "PGCONNECT_TIMEOUT": "5",
        "PYTHONUNBUFFERED": "1",
    })
    repo_root = Path(__file__).resolve().parents[1]
    pythonpath = os.pathsep.join([
        str(repo_root / "psycopg"), str(repo_root / "psycopg_pool"), str(repo_root)
    ])
    base_env["PYTHONPATH"] = pythonpath + os.pathsep + base_env.get("PYTHONPATH", "")

    def run_pg(*args: str, **kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.run([str(pg_bin / args[0]), *args[1:]],
                             env=base_env, check=True, text=True,
                             capture_output=True, **kwargs)  # type: ignore[arg-type]

    with tempfile.TemporaryDirectory(dir=review_tmp) as directory, ExitStack() as stack:
        for role in ("OLD", "NEW"):
            data = Path(directory) / role.lower()
            run_pg("initdb", "-D", str(data), "-A", "trust", "-U",
                   base_env["LAB_USER"], "--no-locale", "--encoding=UTF8",
                   stdout=subprocess.DEVNULL)
            port = free_port()
            socket_dir = Path(directory) / f"sock-{role.lower()}"
            socket_dir.mkdir()
            options = f"-h 127.0.0.1 -p {port} -k {socket_dir} -c unix_socket_directories={socket_dir}"
            log_path = data / "server.log"
            run_pg("pg_ctl", "-D", str(data), "-o", options, "-w", "-t", "20",
                   "-l", str(log_path), "start")
            stack.callback(lambda d=data: subprocess.run(
                [str(pg_bin / "pg_ctl"), "-D", str(d), "-m", "fast", "-w", "-t", "10", "stop"],
                env=base_env, capture_output=True, text=True))
            base_env[f"LAB_{role}_HOST"] = "127.0.0.1"
            base_env[f"LAB_{role}_PORT"] = str(port)
            print(f"local {role} cluster ready on 127.0.0.1:{port} (data={data})", flush=True)
        completed = subprocess.run(command, env=base_env)
        return completed.returncode


if __name__ == "__main__":
    raise SystemExit(main())
