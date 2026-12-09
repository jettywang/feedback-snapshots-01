"""Spawn two local nats-server domains and run the T30 scenario against them.

Mirrors the independent review harness: random loopback ports, old/new JetStream
domains, no monitoring port, brokers torn down when the child exits.

Usage:
    python t30_lab/local_two_brokers.py .venv/bin/python t30_lab/scenario_t30.py --quick
"""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent


def free_port() -> int:
    with socket.socket() as slot:
        slot.bind(("127.0.0.1", 0))
        return slot.getsockname()[1]


def main() -> int:
    if len(sys.argv) < 2:
        raise SystemExit("usage: local_two_brokers.py <command> [args...]")
    server = shutil.which("nats-server")
    if not server:
        raise SystemExit("nats-server is required on PATH")
    subprocess.run([server, "-v"], check=True, capture_output=True, text=True)

    workdir = Path(tempfile.mkdtemp(prefix="t30-brokers-", dir=str(HERE)))
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT / "nats" / "src") + os.pathsep + env.get("PYTHONPATH", "")
    env["T30_REPORT_PATH"] = str(workdir / "t30-report.json")

    with ExitStack() as resources:
        for side in ("old", "new"):
            port = free_port()
            conf = workdir / f"{side}.conf"
            store = workdir / side
            conf.write_text(
                f'listen: "127.0.0.1:{port}"\n' f'jetstream {{ domain: "{side}", store_dir: "{store}" }}\n',
                encoding="utf-8",
            )
            log = (workdir / f"{side}.log").open("wb")
            resources.callback(log.close)
            proc = subprocess.Popen([server, "-c", str(conf)], stdout=log, stderr=subprocess.STDOUT)

            def stop(process=proc):
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()

            resources.callback(stop)
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline and proc.poll() is None:
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                        pass
                    if "Server is ready" in (workdir / f"{side}.log").read_text(errors="replace"):
                        break
                except OSError:
                    pass
                time.sleep(0.03)
            else:
                print((workdir / f"{side}.log").read_text(errors="replace"), file=sys.stderr)
                raise SystemExit(f"{side} broker failed to start")
            env[f"LAB_{side.upper()}_HOST"] = "127.0.0.1"
            env[f"LAB_{side.upper()}_PORT"] = str(port)
            env[f"LAB_{side.upper()}_DOMAIN"] = side
            print(f"broker {side}: pid={proc.pid} port={port} conf={conf}", flush=True)
        print(f"broker workdir: {workdir}", flush=True)
        return subprocess.run(sys.argv[1:], env=env).returncode


if __name__ == "__main__":
    raise SystemExit(main())
