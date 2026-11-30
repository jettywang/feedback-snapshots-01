#!/usr/bin/env python3
"""Controlled, deterministic local program used as the build under attestation.

It deliberately self-reports the execution view from *inside* the process, so we
can compare what the spawned process actually saw against what in-toto writes
into the Link metadata (which is sampled from the *parent/recorder* side).

Self-reported evidence (printed as KEY=VALUE lines to stdout):
  APP_PID          operating system pid of this process
  APP_PPID         parent pid (the runner / shell that spawned us)
  APP_ARGV         the exact argv vector the process was started with
  APP_CWD          getcwd() as observed from inside the process at startup
  APP_CWD_POST     getcwd() after an optional internal os.chdir (boundary demo)
  APP_ENV_<NAME>   selected environment variables, after in-process filtering
  APP_SAMPLE_T     wall-clock (ISO-8601) and monotonic time at startup
  APP_HOSTNAME     platform node name (may differ from anything in the Link)

It also writes one product file relative to its own cwd, so product paths in
the Link reveal which directory the recorder hashed from.
"""
import json
import os
import platform
import sys
import time
from datetime import datetime, timezone

# Env vars we are willing to print. Anything not on this list stays internal
# to the process and is intentionally never disclosed (boundary / secret demo).
REPORT_ENV = ["PATH", "LAB_BUILD_ID", "LAB_PUBLIC_FLAG", "LAB_SECRET_TOKEN"]


def log(key, value):
    print(f"{key}={value}")


def main():
    startup_mono = time.monotonic()
    startup_wall = datetime.now(timezone.utc).isoformat()

    log("APP_PID", os.getpid())
    log("APP_PPID", os.getppid())
    log("APP_ARGV", json.dumps(sys.argv))
    log("APP_HOSTNAME", platform.node())
    log("APP_CWD", os.getcwd())

    for name in REPORT_ENV:
        present = name in os.environ
        if not present:
            log(f"APP_ENV_{name}", "<unset>")
        elif name == "LAB_SECRET_TOKEN":
            # The program holds a secret but refuses to publish its value.
            log(f"APP_ENV_{name}", "<redacted:present-but-not-disclosed>")
        else:
            log(f"APP_ENV_{name}", os.environ[name])

    log("APP_SAMPLE_T", f"{startup_wall}|mono={startup_mono:.6f}")

    # Optional in-process chdir: proves a child can move its own cwd after
    # start while the recorder's parent-side getcwd() never changes.
    post_cwd = os.getcwd()
    if "--internal-chdir" in sys.argv:
        target = sys.argv[sys.argv.index("--internal-chdir") + 1]
        os.chdir(target)
        post_cwd = os.getcwd()
    log("APP_CWD_POST", post_cwd)

    # Emit a product relative to the (possibly changed) current directory.
    out_name = os.environ.get("LAB_PRODUCT_NAME", "build-output.txt")
    with open(out_name, "w", encoding="utf-8") as handle:
        handle.write(
            "build-id={}\nstarted={}\ncwd={}\n".format(
                os.environ.get("LAB_BUILD_ID", "unknown"),
                startup_wall,
                os.getcwd(),
            )
        )
    log("APP_PRODUCT", os.path.abspath(out_name))
    return 0


if __name__ == "__main__":
    sys.exit(main())
