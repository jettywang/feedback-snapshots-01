#!/usr/bin/env python3
"""Surrogate in-toto recorder + external process observer.

Two distinct evidence products are emitted per run:

1. ``<step>.surrogate.link.json`` -- a field-for-field re-implementation of the
   relevant in-toto Link semantics from in_toto/runlib.py, in particular:
     * environment.workdir = parent-side os.getcwd(), sampled AFTER the child
       returns (see runlib.in_toto_run, lines ~575-577)
     * command           = the argv list handed to the subprocess
     * byproducts        = stdout/stderr/return-value
     * materials/products= SHA256 hashes recorded around execution
     * no timestamp field exists in the Link schema
   This file deliberately uses the *parent's* viewpoint, exactly like in-toto.

2. ``<step>.observer.json`` -- evidence an external observer can collect about
   the process that was *actually started* (pid, ppid, the argv used at spawn,
   best-effort cwd polling from outside via ``lsof``/``ps``, and the wall-clock
   sampling instants). Fields that cannot be observed from outside the process
   boundary are explicitly marked ``<not-observable-externally>``.
"""
import hashlib
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone


def utcnow_iso():
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def record_artifacts(base_dir):
    """Mirror in_toto.record_artifacts_as_dict for ordinary files under base."""
    artifacts = {}
    for root, dirs, files in os.walk(base_dir):
        dirs[:] = [d for d in dirs if d not in (".git",)]
        for name in files:
            if name.endswith(".link") or name.endswith(".link-unfinished"):
                continue
            full = os.path.join(root, name)
            rel = os.path.relpath(full, base_dir).replace("\\", "/")
            artifacts[rel] = {"sha256": sha256_file(full)}
    return dict(sorted(artifacts.items()))


def external_cwd_poll(pid):
    """Best-effort read of another process's cwd from outside.

    Linux exposes /proc/<pid>/cwd. macOS has no /proc; ``lsof -p <pid> -a -d cwd``
    is the closest external read. Either can race with a short-lived process, so
    a failure is reported as an explicit observability boundary, not guessed.
    Returns (cwd, source).
    """
    proc_cwd = f"/proc/{pid}/cwd"
    if os.path.exists(proc_cwd):
        try:
            return os.readlink(proc_cwd), "procfs"
        except OSError as exc:
            return f"<not-observable-externally:{exc}>", "procfs"
    try:
        out = subprocess.run(
            ["lsof", "-p", str(pid), "-a", "-d", "cwd", "-Fn"],
            capture_output=True, text=True, check=False, timeout=5,
        )
        for line in out.stdout.splitlines():
            if line.startswith("n"):
                return line[1:], "lsof"
        return "<not-observable-externally:process-exited-before-poll>", "lsof"
    except (OSError, subprocess.SubprocessError) as exc:
        return f"<not-observable-externally:{exc}>", "lsof"


def observe_cwd_while_alive(proc, poll_seconds=0.001, max_polls=2000):
    """Poll the child's cwd externally until it exits or a read succeeds.

    A successful external read proves what directory the OS had the process in,
    independent of anything the process itself prints. If the process exits
    before any read lands, the boundary is reported honestly.
    """
    samples = []
    final_cwd = None
    source = "none"
    polls = 0
    while proc.poll() is None and polls < max_polls:
        cwd, src = external_cwd_poll(proc.pid)
        samples.append(cwd)
        if not str(cwd).startswith("<not-observable"):
            final_cwd, source = cwd, src
            break
        time.sleep(poll_seconds)
        polls += 1
    if final_cwd is None and samples:
        final_cwd = samples[-1]
    return final_cwd, source, polls


def parse_app_stdout(text):
    """Parse KEY=VALUE self-report lines from the controlled build program."""
    report = {}
    for line in text.splitlines():
        if "=" in line:
            key, _, value = line.partition("=")
            report[key] = value
    return report


def run(step_name, cmd, project_dir, out_dir, env):
    os.makedirs(out_dir, exist_ok=True)
    timeline = []

    timeline.append(("recorder_cwd_at_start", utcnow_iso(), os.getcwd()))
    materials = record_artifacts(project_dir)
    timeline.append(("materials_recorded", utcnow_iso(), project_dir))

    spawn_wall_before = utcnow_iso()
    spawn_mono_before = time.monotonic()

    proc = subprocess.Popen(
        cmd, cwd=None, env=env, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, universal_newlines=True,
    )
    # While the child is alive, an external observer polls its real cwd.
    observed_cwd, cwd_source, polls = observe_cwd_while_alive(proc)
    stdout, stderr = proc.communicate()
    return_code = proc.returncode

    spawn_mono_after = time.monotonic()
    spawn_wall_after = utcnow_iso()
    timeline.append((
        "process_lifetime",
        f"{spawn_wall_before} -> {spawn_wall_after}",
        f"mono_delta={spawn_mono_after - spawn_mono_before:.6f}s",
    ))

    products = record_artifacts(project_dir)
    timeline.append(("products_recorded", utcnow_iso(), project_dir))

    # in-toto-compatible Link: parent-side getcwd sampled AFTER the child exits.
    workdir_sample_wall = utcnow_iso()
    link = {
        "_type": "link",
        "name": step_name,
        "materials": materials,
        "products": products,
        "command": list(cmd),
        "byproducts": {
            "stdout": stdout,
            "stderr": stderr,
            "return-value": return_code,
        },
        "environment": {
            # exact analogue of runlib.py: os.getcwd() in the recorder process
            "workdir": os.getcwd().replace("\\", "/"),
        },
    }
    timeline.append(("environment_workdir_sampled", workdir_sample_wall,
                     link["environment"]["workdir"]))

    app_report = parse_app_stdout(stdout)
    observer = {
        "step": step_name,
        "spawn": {
            "argv_used_at_spawn": list(cmd),
            "child_pid": proc.pid,
            "recorder_pid": os.getpid(),
            "recorder_cwd": os.getcwd(),
            "env_keys_present": sorted(env.keys()),
        },
        "external_observation": {
            "child_cwd_from_outside": observed_cwd,
            "child_cwd_source": cwd_source,
            "external_cwd_poll_count": polls,
            "child_internal_cwd": app_report.get(
                "APP_CWD", "<not-observable-externally>"),
            "child_internal_cwd_post_chdir": app_report.get(
                "APP_CWD_POST", "<not-observable-externally>"),
            "child_ppid_self_reported": app_report.get(
                "APP_PPID", "<not-observable-externally>"),
        },
        "child_self_report": app_report,
        "sampling_timeline": [
            {"event": e, "utc": t, "detail": d} for (e, t, d) in timeline
        ],
        "observability_boundaries": [
            "in-process memory, open file descriptors and internal state are not "
            "readable from outside the process",
            "a child that chdirs cannot have that new cwd captured by the "
            "recorder's parent-side os.getcwd()",
            "env var *values* inside the child are only known if the child itself "
            "prints them; the spawn env is the only externally known input",
        ],
    }

    link_path = os.path.join(out_dir, f"{step_name}.surrogate.link.json")
    obs_path = os.path.join(out_dir, f"{step_name}.observer.json")
    with open(link_path, "w", encoding="utf-8") as handle:
        json.dump(link, handle, indent=2, sort_keys=True)
    with open(obs_path, "w", encoding="utf-8") as handle:
        json.dump(observer, handle, indent=2, sort_keys=True)
    return link_path, obs_path


if __name__ == "__main__":
    # args: step project_dir out_dir -- cmd...
    step = sys.argv[1]
    project_dir = sys.argv[2]
    out_dir = sys.argv[3]
    sep = sys.argv.index("--")
    command = sys.argv[sep + 1:]
    lp, op = run(step, command, project_dir, out_dir, os.environ.copy())
    print(lp)
    print(op)
