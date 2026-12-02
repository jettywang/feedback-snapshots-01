"""Run one runtime launch configuration and explain what the launcher selected.

For a config JSON produced by install_mappings.py this script:
  1. executes the configured launch entry exactly as the worker runtime would
     (the generated launcher keeps its installer-written shebang), with the
     config-provided environment (notably PYTHONPATH);
  2. runs record_launcher.py for each configured module under the same env;
  3. collects the JSON load records appended during this scenario;
  4. writes evidence/scenario-<stem>.json and evidence/05-scenario-<stem>.txt.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

LAB_DIR = Path(__file__).resolve().parent
EVIDENCE_DIR = LAB_DIR / "evidence"


def read_new_records(log_path: Path | None, baseline_lines: int) -> list[dict]:
    if log_path is None or not log_path.exists():
        return []
    lines = log_path.read_text(encoding="utf-8").splitlines()
    new_lines = lines[baseline_lines:]
    records: list[dict] = []
    for line in new_lines:
        line = line.strip()
        if line:
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                records.append({"raw": line})
    return records


def count_lines(path: Path | None) -> int:
    if path is None or not path.exists():
        return 0
    return sum(1 for _ in path.open("r", encoding="utf-8"))


def run_entry(config: dict, env: dict[str, str]) -> dict:
    entry = Path(config["launch_entry"])
    result: dict = {
        "launch_entry": str(entry),
        "entry_exists": entry.exists(),
        "is_executable": os.access(entry, os.X_OK) if entry.exists() else False,
        "stat_mode": oct(entry.stat().st_mode & 0o777) if entry.exists() else None,
    }

    if not entry.exists():
        result["exec"] = {
            "started": False,
            "error": "FileNotFoundError: configured launch entry does not exist on disk",
        }
        return result

    started = time.monotonic()
    try:
        proc = subprocess.run(
            [str(entry)],
            cwd=config.get("cwd") or None,
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        result["exec"] = {
            "started": True,
            "returncode": proc.returncode,
            "stdout": proc.stdout,
            "stderr": proc.stderr,
            "duration_seconds": round(time.monotonic() - started, 3),
        }
    except FileNotFoundError as exc:
        result["exec"] = {"started": False, "error": f"FileNotFoundError: {exc}"}
    except subprocess.TimeoutExpired as exc:
        result["exec"] = {"started": True, "error": "timeout",
                          "stdout": exc.stdout or "", "stderr": exc.stderr or ""}
    return result


def run_recorders(modules: list[str], env: dict[str, str]) -> list[dict]:
    results = []
    for module in modules:
        proc = subprocess.run(
            [sys.executable, str(LAB_DIR / "record_launcher.py"), module],
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        parsed = None
        try:
            parsed = json.loads(proc.stdout)
        except json.JSONDecodeError:
            start = proc.stdout.find("{")
            end = proc.stdout.rfind("}")
            if start != -1 and end > start:
                try:
                    parsed = json.loads(proc.stdout[start:end + 1])
                except json.JSONDecodeError:
                    parsed = None
        results.append({
            "module": module,
            "returncode": proc.returncode,
            "recorder_record": parsed,
            "stdout": proc.stdout,
            "stderr": proc.stderr,
        })
    return results


def build_verdict(config: dict, entry_result: dict, recorders: list[dict],
                  new_records: list[dict]) -> str:
    expected = config.get("expect_loaded_file_contains")
    if not entry_result["entry_exists"]:
        return (
            "VERDICT=ENTRY_MISSING: the configured launch entry is not present at "
            "the mapped path; this is an install/scheme-delivery failure (an "
            "explicit scheme entry was never written for this root), NOT a path "
            "selection drift."
        )

    loaded_files = []
    for rec in new_records:
        if rec.get("loaded_package_file"):
            loaded_files.append(rec["loaded_package_file"])
        if rec.get("module_file"):
            loaded_files.append(rec["module_file"])
    for rec in recorders:
        rr = rec.get("recorder_record")
        if isinstance(rr, dict) and rr.get("module_file"):
            loaded_files.append(rr["module_file"])

    unique = sorted(set(loaded_files))
    if expected:
        matched = any(expected in path for path in unique)
        if matched:
            return (f"VERDICT=EXPECTED_PATH_SELECTED: actual loaded module(s) contain "
                    f"{expected!r} -> {unique}")
        return (f"VERDICT=UNEXPECTED_PATH: expected substring {expected!r}; "
                f"actual loaded module(s): {unique}")
    return f"VERDICT=RAN: loaded module(s): {unique}"


def render_text(config_path: Path, config: dict, entry_result: dict,
                recorders: list[dict], new_records: list[dict],
                verdict: str) -> str:
    out: list[str] = []
    bar = "=" * 78
    out.append(bar)
    out.append(f"SCENARIO {config['case_id']}  (config: {config_path.name})")
    out.append(bar)
    out.append(f"description: {config['description']}")
    out.append(f"launch_entry: {config['launch_entry']}")
    out.append(f"entry_exists : {entry_result['entry_exists']} "
               f"(mode={entry_result.get('stat_mode')}, "
               f"executable={entry_result['is_executable']})")
    out.append(f"runtime env  : PYTHONPATH={config['env'].get('PYTHONPATH')!r}")
    out.append(f"               DEPLOY_DIAG_LOAD_LOG="
               f"{config['env'].get('DEPLOY_DIAG_LOAD_LOG')!r}")

    exec_info = entry_result.get("exec", {})
    if exec_info.get("started"):
        out.append("")
        out.append("--- generated/explicit launcher stdout ---")
        out.append(exec_info.get("stdout", "").rstrip() or "(no stdout)")
        if exec_info.get("stderr", "").strip():
            out.append("--- launcher stderr ---")
            out.append(exec_info["stderr"].rstrip())
        out.append(f"launcher return code: {exec_info.get('returncode')} "
                   f"({exec_info.get('duration_seconds')}s)")
    else:
        out.append("")
        out.append("--- launch could not start ---")
        out.append(str(exec_info.get("error")))

    for rec in recorders:
        out.append("")
        out.append(f"--- local record launcher: import {rec['module']!r} "
                   f"(rc={rec['returncode']}) ---")
        rr = rec.get("recorder_record")
        if rr:
            out.append(json.dumps(rr, ensure_ascii=False, indent=2, sort_keys=True))
        else:
            out.append(rec.get("stdout", "").rstrip())
            if rec.get("stderr", "").strip():
                out.append("stderr: " + rec["stderr"].rstrip())

    out.append("")
    out.append("--- load records appended by this scenario ---")
    if new_records:
        for rec in new_records:
            out.append(json.dumps(rec, ensure_ascii=False, sort_keys=True))
    else:
        out.append("(none)")

    out.append("")
    out.append(verdict)
    out.append(bar)
    return "\n".join(out)


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: run_scenario.py <config.json>", file=sys.stderr)
        return 2
    config_path = Path(sys.argv[1]).resolve()
    config = json.loads(config_path.read_text(encoding="utf-8"))

    env = os.environ.copy()
    env.update({k: str(v) for k, v in config.get("env", {}).items()})

    log_path = Path(config["env"]["DEPLOY_DIAG_LOAD_LOG"]) if config.get("env", {}).get(
        "DEPLOY_DIAG_LOAD_LOG") else None
    baseline = count_lines(log_path)

    entry_result = run_entry(config, env)
    recorders = run_recorders(config.get("record_modules", []), env)
    new_records = read_new_records(log_path, baseline)
    verdict = build_verdict(config, entry_result, recorders, new_records)
    text = render_text(config_path, config, entry_result, recorders,
                       new_records, verdict)

    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    stem = config_path.stem
    (EVIDENCE_DIR / f"05-scenario-{stem}.txt").write_text(text + "\n",
                                                           encoding="utf-8")
    (EVIDENCE_DIR / f"scenario-{stem}.json").write_text(
        json.dumps({"config": str(config_path), "config_data": config,
                    "entry_result": entry_result, "recorders": recorders,
                    "new_load_records": new_records, "verdict": verdict},
                   ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8")

    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
