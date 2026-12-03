"""Stage replay orchestrator for the cibuildwheel repair-lineage investigation.

The orchestrator mirrors the shared cibuildwheel stage sequence implemented in
``cibuildwheel/platforms/macos.py`` / ``linux.py`` / ``windows.py``:

    before_all -> before_build -> Building wheel (built_wheel/*.whl)
    -> Repairing wheel ({wheel} -> repair double, output in repaired_wheel/)
    -> glob selection (one wheel, or Linux multi-wheel guard)
    -> Auditing wheel -> Testing wheel (skipped in this synthetic replay)
    -> move_file(repaired_wheel, output_dir/<name>)
    -> cleanup (real cibuildwheel rmtree's the per-identifier tmp dir;
       this investigation deliberately retains the staging tree as evidence)

Two cases are produced into one archive:

* ``case-rename``      : repair double retags/renames the wheel; the unique
                         candidate is selected and moved into ``wheelhouse/``.
* ``case-candidates``  : repair double emits three candidates (one sharing the
                         exact released basename from the other case); the
                         multi-candidate guard stops before any move.

All ledgers use archive-relative paths plus SHA-256 content digests.
"""

from __future__ import annotations

import argparse
import os
import platform
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cibw_forensics import evidence as ev
from cibw_forensics import grounding
from cibw_forensics.wheel_factory import (
    ABI_TAG,
    DIST_NAME,
    DIST_VERSION,
    PY_TAG,
    RAW_PLATFORM_TAG,
    RENAMED_PLATFORM_TAG,
    synthesize_raw_wheel,
    wheel_filename,
    wheel_summary,
)

PACKAGE_DIR = Path(__file__).resolve().parent
INVESTIGATION_DIR = PACKAGE_DIR.parent
DOUBLE_SCRIPT = PACKAGE_DIR / "repair_double.py"

IDENTIFIER = "cp312-cp312-linux_x86_64"
RAW_WHEEL_BASENAME = wheel_filename(DIST_NAME, DIST_VERSION, PY_TAG, ABI_TAG, RAW_PLATFORM_TAG)
RELEASE_BASENAME = wheel_filename(DIST_NAME, DIST_VERSION, PY_TAG, ABI_TAG, RENAMED_PLATFORM_TAG)

CASE_RENAME = "case-rename"
CASE_CANDIDATES = "case-candidates"

# Use cibuildwheel's own command preparer / move helper when the pinned
# repository environment is available; otherwise fall back to stdlib semantics
# that document the same contract.
try:  # pragma: no cover - environment dependent
    from cibuildwheel.errors import (  # type: ignore[import-not-found]
        RepairStepProducedMultipleWheelsError,
    )
    from cibuildwheel.util.file import move_file as cibw_move_file  # type: ignore[import-not-found]
    from cibuildwheel.util.helpers import prepare_command as cibw_prepare_command  # type: ignore[import-not-found]

    CIBW_HELPERS_AVAILABLE = True
except Exception:  # noqa: BLE001 - the harness must run with plain stdlib Python too
    CIBW_HELPERS_AVAILABLE = False
    RepairStepProducedMultipleWheelsError = None  # type: ignore[assignment]
    cibw_move_file = None  # type: ignore[assignment]
    cibw_prepare_command = None  # type: ignore[assignment]


def safe_prepare_command(template: str, **kwargs: Any) -> str:
    """Minimal ``cibuildwheel.util.helpers.format_safe`` stand-in."""
    result = template
    for key, value in kwargs.items():
        result = result.replace("{" + key + "}", str(value))
    return result


def prepare_command(template: str, **kwargs: Any) -> str:
    if cibw_prepare_command is not None:
        return cibw_prepare_command(template, **kwargs)
    return safe_prepare_command(template, **kwargs)


def compat_move_file(src_file: Path, dst_file: Path) -> Path:
    """Stdlib re-implementation of ``cibuildwheel.util.file.move_file`` semantics."""
    src = src_file.resolve(strict=True)
    dst = dst_file.resolve()
    if dst.is_dir():
        raise IsADirectoryError("dst_file must be a target filename, not a directory")
    dst.unlink(missing_ok=True)
    dst.parent.mkdir(parents=True, exist_ok=True)
    return Path(shutil.move(str(src), str(dst))).resolve(strict=True)


def move_file(src: Path, dst: Path) -> Path:
    if cibw_move_file is not None:
        return cibw_move_file(src, dst)
    return compat_move_file(src, dst)


def cibuildwheel_version() -> str | None:
    try:
        import cibuildwheel  # type: ignore[import-not-found]

        return getattr(cibuildwheel, "__version__", None)
    except Exception:  # noqa: BLE001
        return None


@dataclass(frozen=True)
class CaseSpec:
    case_id: str
    mode: str
    expected_outcome: str
    call_id: str


CASE_SPECS: tuple[CaseSpec, ...] = (
    CaseSpec(CASE_RENAME, "rename", "released", "case-rename:repair:001"),
    CaseSpec(CASE_CANDIDATES, "candidates", "candidates_pending_review", "case-candidates:repair:001"),
)


class CaseRecorder:
    def __init__(self, archive: Path, spec: CaseSpec) -> None:
        self.archive = archive
        self.spec = spec
        self.case_dir = archive / "cases" / spec.case_id
        self.logs_dir = self.case_dir / "logs"
        self.stages_path = self.logs_dir / "stages.jsonl"
        self.seq = 0
        self.logs_dir.mkdir(parents=True, exist_ok=True)

    def rel(self, path: Path) -> str:
        return Path(path).resolve().relative_to(self.archive.resolve()).as_posix()

    def emit(self, stage: str, event: str, **detail: Any) -> dict[str, Any]:
        self.seq += 1
        record: dict[str, Any] = {
            "schema": ev.SCHEMA_STAGE,
            "seq": self.seq,
            "at_utc": ev.now_iso(),
            "case_id": self.spec.case_id,
            "stage": stage,
            "event": event,
        }
        record.update(detail)
        ev.append_jsonl(self.stages_path, record)
        return record

    def run_shell_stage(
        self,
        stage: str,
        event: str,
        command: str,
        *,
        cwd: Path | None = None,
        env: dict[str, str] | None = None,
        timeout: int = 120,
    ) -> subprocess.CompletedProcess[str]:
        self.emit(
            stage,
            event + ":start",
            command_template=command,
            runner="/bin/sh -c (mirrors cibuildwheel.util.cmd.shell)",
        )
        completed = subprocess.run(
            ["/bin/sh", "-c", command],
            cwd=str(cwd or self.case_dir),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        self.emit(
            stage,
            event + ":finish",
            prepared_command=command,
            returncode=completed.returncode,
            stdout_tail=completed.stdout[-2000:],
            stderr_tail=completed.stderr[-2000:],
        )
        if completed.returncode != 0:
            raise RuntimeError(
                f"{self.spec.case_id} stage {stage} failed ({completed.returncode}): "
                f"{completed.stderr[-1000:]}"
            )
        return completed


def _write_stage_state(id_dir: Path, *, archive: Path, note: str) -> dict[str, Any]:
    entries = ev.inventory(id_dir)
    payload = {
        "schema": "cibw-forensics/staging-state/v1",
        "recorded_at_utc": ev.now_iso(),
        "staging_dir_rel": id_dir.relative_to(Path(archive)).as_posix(),
        "files": entries,
        "retention_note": note,
    }
    ev.write_json(id_dir / "stage-state.json", payload)
    return payload


def _run_case(archive: Path, spec: CaseSpec, base_env: dict[str, str]) -> dict[str, Any]:
    recorder = CaseRecorder(archive, spec)
    case_dir = recorder.case_dir
    identifier_dir = case_dir / "pipeline" / IDENTIFIER
    built_dir = identifier_dir / "built_wheel"
    repaired_dir = identifier_dir / "repaired_wheel"
    wheelhouse = case_dir / "wheelhouse"
    calls_log = archive / "calls" / f"{spec.case_id}.calls.jsonl"
    moves_log = archive / "moves" / f"{spec.case_id}.moves.jsonl"

    built_dir.mkdir(parents=True, exist_ok=True)
    repaired_dir.mkdir(parents=True, exist_ok=True)
    wheelhouse.mkdir(parents=True, exist_ok=True)
    calls_log.parent.mkdir(parents=True, exist_ok=True)
    moves_log.parent.mkdir(parents=True, exist_ok=True)
    # Create the ledger slot even when no move will ever be recorded (the
    # candidates case terminates at selection); an empty JSONL means zero moves.
    moves_log.touch(exist_ok=True)

    env = base_env.copy()
    env["CIBUILDWHEEL_BUILD_IDENTIFIER"] = IDENTIFIER

    # Stage 1: before_all (once per pipeline run; synthetic no-op hook).
    recorder.run_shell_stage(
        "before_all",
        "before_all",
        ': # cibw-forensics synthetic CIBW_BEFORE_ALL (no real project hook)',
        cwd=case_dir,
        env=env,
    )

    # Stage 2: before_build (per identifier; synthetic no-op hook).
    recorder.run_shell_stage(
        "before_build",
        "before_build",
        ': # cibw-forensics synthetic CIBW_BEFORE_BUILD (build is synthesized locally)',
        cwd=case_dir,
        env=env,
    )

    # Stage 3: Building wheel -> built_wheel/<raw>.whl (deterministic synthetic).
    raw_wheel = built_dir / RAW_WHEEL_BASENAME
    recorder.emit(
        "build",
        "Building wheel...",
        cibw_log_step="Building wheel...",
        real_equivalent=(
            "python -m build <package> --wheel --outdir="
            f"{recorder.rel(built_dir)}  (or: python -m pip wheel <pkg> --wheel-dir=... --no-deps)"
        ),
        output_dir_rel=recorder.rel(built_dir),
        frontend="synthetic-wheel-factory (local fixtures only)",
    )
    synthesize_raw_wheel(raw_wheel)
    raw_summary = wheel_summary(raw_wheel)
    recorder.emit(
        "build",
        "build-produced-raw-wheel",
        output=ev.digest_ref(raw_wheel, root=archive),
        wheel_summary=raw_summary,
        glob_rule='cibuildwheel: built_wheel = next(built_wheel_dir.glob("*.whl"))',
    )
    if raw_summary["zip_integrity"] != "ok":
        raise RuntimeError(f"synthetic raw wheel is corrupt: {raw_wheel}")

    # Stage 4: Repairing wheel -> invoke the action-recording double with the
    # exact placeholder contract {wheel} / {dest_dir} used by cibuildwheel.
    command_template = (
        f'"{sys.executable}" "{DOUBLE_SCRIPT}" '
        f'--call-id {spec.call_id} --case-id {spec.case_id} --mode {spec.mode} '
        f'--calls-log "{calls_log}" -w "{{dest_dir}}" "{{wheel}}"'
    )
    prepared = prepare_command(
        command_template,
        wheel=raw_wheel,
        dest_dir=repaired_dir,
        delocate_archs="x86_64",
        package=".",
        project=".",
    )
    recorder.emit(
        "repair",
        "Repairing wheel...",
        cibw_log_step="Repairing wheel...",
        configured_repair_command_shape=(
            "CIBW_REPAIR_WHEEL_COMMAND (linux default): "
            "auditwheel repair -w {dest_dir} {wheel}"
        ),
        double_command_template=command_template,
        placeholder_contract={"wheel": recorder.rel(raw_wheel), "dest_dir": recorder.rel(repaired_dir)},
        call_id=spec.call_id,
        calls_log_rel=recorder.rel(calls_log),
        helper_used="cibuildwheel.util.helpers.prepare_command" if cibw_prepare_command else "stdlib-format-safe-fallback",
    )
    repair_run = subprocess.run(
        ["/bin/sh", "-c", prepared],
        cwd=str(INVESTIGATION_DIR),
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    recorder.emit(
        "repair",
        "repair-double-finished",
        prepared_command=prepared,
        returncode=repair_run.returncode,
        stdout_tail=repair_run.stdout[-3000:],
        stderr_tail=repair_run.stderr[-3000:],
        call_id=spec.call_id,
    )
    if repair_run.returncode != 0:
        raise RuntimeError(
            f"repair double failed for {spec.case_id}: {repair_run.stderr[-2000:]}"
        )

    call_records = ev.read_jsonl(calls_log)
    call_record = next((item for item in call_records if item.get("call_id") == spec.call_id), None)
    if call_record is None:
        raise RuntimeError(f"repair call record {spec.call_id} missing from {calls_log}")

    # Stage 5: selection — mirror the platform glob guards.
    candidate_wheels = sorted(repaired_dir.glob("*.whl"))
    candidate_summaries = [wheel_summary(path) for path in candidate_wheels]
    recorder.emit(
        "select",
        "glob-repaired-wheels",
        glob_pattern="repaired_wheel_dir.glob('*.whl')",
        candidates=[ev.digest_ref(path, root=archive) for path in candidate_wheels],
        candidate_summaries=candidate_summaries,
    )

    outcome: dict[str, Any] = {
        "case_id": spec.case_id,
        "mode": spec.mode,
        "call_id": spec.call_id,
        "calls_log_rel": recorder.rel(calls_log),
        "moves_log_rel": recorder.rel(moves_log),
        "raw_input": ev.digest_ref(raw_wheel, root=archive),
        "repair_call_input_sha256": call_record["input"]["sha256"],
        "repair_outputs": call_record.get("outputs", []),
    }

    if spec.mode == "candidates":
        # Real Linux behaviour (cibuildwheel/platforms/linux.py ~405-411):
        # more than one wheel in repaired_wheel -> RepairStepProducedMultipleWheelsError.
        error_class = "cibuildwheel.errors.RepairStepProducedMultipleWheelsError"
        error_message = (
            f"repair step left {len(candidate_wheels)} wheels in {recorder.rel(repaired_dir)}; "
            "cibuildwheel refuses to auto-select and aborts before the final move"
        )
        raised = None
        if RepairStepProducedMultipleWheelsError is not None:
            try:
                raise RepairStepProducedMultipleWheelsError([path.name for path in candidate_wheels])
            except RepairStepProducedMultipleWheelsError as exc:  # type: ignore[misc]
                raised = f"{type(exc).__name__}: {exc}"
        recorder.emit(
            "select",
            "multiple-candidates-abort",
            error_class=error_class,
            error_message=error_message,
            raised_by_real_cibuildwheel_class=raised,
            guard_anchor="cibuildwheel/platforms/linux.py:405-411",
            decision="stop_before_final_move; all candidates remain in staging for review",
        )
        status = {
            "schema": "cibw-forensics/release-status/v1",
            "case_id": spec.case_id,
            "released": False,
            "terminated_stage": "select",
            "at_utc": ev.now_iso(),
            "error_class": error_class,
            "error_message": error_message,
            "candidates_pending_review": [
                {
                    "rel": recorder.rel(path),
                    "basename": path.name,
                    "sha256": ev.sha256_file(path),
                    "size": path.stat().st_size,
                }
                for path in candidate_wheels
            ],
            "other_staging_files": [
                ev.digest_ref(path, root=archive)
                for path in sorted(repaired_dir.rglob("*"))
                if path.is_file() and path.suffix != ".whl"
            ],
            "move_records": 0,
            "review_instruction": (
                "Quarantine these candidates; do not promote by filename. "
                "Triage via calls log + digests, then choose exactly one repair output."
            ),
        }
        ev.write_json(wheelhouse / "release-status.json", status)
        _write_stage_state(
            identifier_dir,
            archive=archive,
            note=(
                "Forensic retention: real cibuildwheel removes the per-identifier tmp dir "
                "(macos.py:806 shutil.rmtree; Linux /tmp/cibuildwheel is container-ephemeral). "
                "This replay keeps built_wheel/ and repaired_wheel/ untouched so the actual repair "
                "input and every candidate can be re-inspected."
            ),
        )
        recorder.emit(
            "run",
            "run-terminated-candidates-pending-review",
            release_status_rel=recorder.rel(wheelhouse / "release-status.json"),
        )
        outcome["outcome"] = "candidates_pending_review"
        outcome["release"] = None
        outcome["pending_candidates"] = status["candidates_pending_review"]
        return outcome

    # rename mode: exactly one repaired candidate -> select it.
    if len(candidate_wheels) != 1:
        raise RuntimeError(
            f"{spec.case_id}: expected exactly one renamed candidate, got {len(candidate_wheels)}"
        )
    selected = candidate_wheels[0]
    recorder.emit(
        "select",
        "unique-candidate-selected",
        selection_rule="mirrors macOS `repaired_wheel = next(repaired_wheel_dir.glob('*.whl'))`",
        selected=ev.digest_ref(selected, root=archive),
    )

    # Stage 6: audit (real cibuildwheel/audit.py stage) — not exercised by the
    # synthetic double investigation; record the skip honestly.
    recorder.emit(
        "audit",
        "Auditing wheel... (skipped in synthetic replay)",
        cibw_log_step="Auditing wheel...",
        anchor="cibuildwheel/platforms/macos.py:643 run_audit(...)",
        reason="No audit requirements / abi3audit command are configured for the local fixture replay.",
        wheel=recorder.rel(selected),
    )

    # Stage 7: tests (CIBW_TEST_COMMAND) — skipped: no real interpreter venv.
    recorder.emit(
        "test",
        "Testing wheel... (skipped in synthetic replay)",
        cibw_log_step="Testing wheel...",
        anchor="cibuildwheel/platforms/macos.py:645-792",
        reason="Synthetic wheels are forensic fixtures, not installable packages under test.",
        wheel=recorder.rel(selected),
    )

    # Stage 8: final move into output_dir (= wheelhouse), via cibuildwheel's
    # own move_file when available, with an action ledger of the move.
    output_wheel = wheelhouse / selected.name
    move_id = f"move-{spec.case_id}-001"
    src_before = ev.digest_ref(selected, root=archive)
    moved_resolved = move_file(selected, output_wheel)
    dst_after = ev.digest_ref(output_wheel, root=archive)
    if moved_resolved != output_wheel.resolve():
        recorder.emit(
            "publish-move",
            "move-resolved-differently",
            moved_resolved=str(moved_resolved),
            expected=str(output_wheel.resolve()),
        )
    if src_before["sha256"] != dst_after["sha256"]:
        raise RuntimeError("final move changed content digest; move must be byte-preserving")
    if selected.exists():
        raise RuntimeError(f"source still present after move: {selected}")

    move_record = {
        "schema": ev.SCHEMA_MOVE,
        "move_id": move_id,
        "case_id": spec.case_id,
        "call_id": spec.call_id,
        "at_utc": ev.now_iso(),
        "stage": "publish-move",
        "mechanism": (
            "cibuildwheel.util.file.move_file (cibuildwheel 4.3.5 pinned seed)"
            if cibw_move_file is not None
            else "stdlib shutil.move with move_file-compatible semantics (fallback)"
        ),
        "cibuildwheel_helper_used": cibw_move_file is not None,
        "src": src_before,
        "dst": dst_after,
        "byte_preserved": True,
        "evidence_role": "final move evidence tying the selected staging candidate to the published object",
    }
    ev.append_jsonl(moves_log, move_record)
    recorder.emit(
        "publish-move",
        "moved-to-output-dir",
        move_id=move_id,
        output_dir_rel=recorder.rel(wheelhouse),
        move=move_record,
        anchor="cibuildwheel/platforms/macos.py:797-803 (output_dir.joinpath(repaired_wheel.name); move_file)",
    )

    # Cross-check: the moved release digest must equal the repair call output.
    repair_output = call_record["outputs"][0]
    if repair_output["sha256"] != dst_after["sha256"]:
        raise RuntimeError(
            "release digest does not match the repair call's produced candidate digest"
        )
    if call_record["input"]["sha256"] != raw_summary["sha256"]:
        raise RuntimeError("call input digest does not match the preserved built_wheel artifact")

    release_manifest = {
        "schema": "cibw-forensics/release-manifest/v1",
        "case_id": spec.case_id,
        "released": True,
        "generated_at_utc": ev.now_iso(),
        "release": dst_after,
        "selected_candidate": src_before,
        "move": {
            "move_id": move_id,
            "ledger_rel": recorder.rel(moves_log),
        },
        "repair_call": {
            "call_id": spec.call_id,
            "log_rel": recorder.rel(calls_log),
            "mode": spec.mode,
            "input": {
                "basename": call_record["input"]["basename"],
                "sha256": call_record["input"]["sha256"],
                "preserved_rel": recorder.rel(raw_wheel),
            },
            "produced": call_record["outputs"],
        },
        "ancestor_chain": [
            {"hop": 1, "stage": "build", "object": recorder.rel(raw_wheel), "sha256": raw_summary["sha256"]},
            {
                "hop": 2,
                "stage": "repair-call",
                "call_id": spec.call_id,
                "input_sha256": call_record["input"]["sha256"],
                "output_sha256": repair_output["sha256"],
                "rename": f"{RAW_WHEEL_BASENAME} -> {selected.name}",
            },
            {"hop": 3, "stage": "select", "object": recorder.rel(selected), "sha256": src_before["sha256"]},
            {"hop": 4, "stage": "final-move", "move_id": move_id, "object": recorder.rel(output_wheel), "sha256": dst_after["sha256"]},
        ],
        "stage_anchors": [
            "cibuildwheel/platforms/macos.py:498-499 (built_wheel / repaired_wheel dirs)",
            "cibuildwheel/platforms/macos.py:621-629 (prepare_command {wheel}/{dest_dir} + shell)",
            "cibuildwheel/platforms/macos.py:634 (glob selected repaired wheel)",
            "cibuildwheel/platforms/macos.py:797-803 (output_dir + move_file)",
        ],
    }
    ev.write_json(wheelhouse / "RELEASE_MANIFEST.json", release_manifest)

    _write_stage_state(
        identifier_dir,
        archive=archive,
        note=(
            "Forensic retention: after a real successful run cibuildwheel executes "
            "shutil.rmtree(identifier_tmp_dir) at cibuildwheel/platforms/macos.py:806, deleting "
            "built_wheel/ and the (now emptied) repaired_wheel/. This investigation keeps the "
            "raw repair input and the staging directory for chain-of-custody review."
        ),
    )
    recorder.emit(
        "run",
        "run-complete-released",
        release_rel=recorder.rel(output_wheel),
        release_sha256=dst_after["sha256"],
        release_manifest_rel=recorder.rel(wheelhouse / "RELEASE_MANIFEST.json"),
    )

    outcome["outcome"] = "released"
    outcome["release"] = dst_after
    outcome["move_id"] = move_id
    outcome["release_manifest_rel"] = recorder.rel(wheelhouse / "RELEASE_MANIFEST.json")
    outcome["pending_candidates"] = []
    return outcome


DEFAULT_ARCHIVE = INVESTIGATION_DIR / "archive"


def run(archive: Path | str = DEFAULT_ARCHIVE, run_id: str = "repro-fixed") -> dict[str, Any]:
    archive = Path(archive)
    if archive.exists():
        shutil.rmtree(archive)
    for directory in ("calls", "moves", "reports", "cases"):
        (archive / directory).mkdir(parents=True, exist_ok=True)

    base_env = os.environ.copy()
    base_env["PYTHONIOENCODING"] = "utf-8"

    outcomes = {spec.case_id: _run_case(archive, spec, base_env) for spec in CASE_SPECS}

    grounding_report = grounding.check_grounding()
    manifest = {
        "schema": ev.SCHEMA_MANIFEST,
        "run_id": run_id,
        "generated_at_utc": ev.now_iso(),
        "toolkit": "repair-lineage-investigation",
        "toolkit_version": "1.0.0",
        "task": "cibuildwheel repair-step lineage and final selection forensics",
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "cibuildwheel_importable": CIBW_HELPERS_AVAILABLE,
        "cibuildwheel_version": cibuildwheel_version(),
        "cibuildwheel_helper_used_for_move": cibw_move_file is not None,
        "repo_root": str(grounding.repository_root()),
        "seed_git_sha": grounding.seed_git_sha(),
        "grounding": {
            "anchors_total": len(grounding_report),
            "anchors_found": sum(1 for item in grounding_report if item["found"]),
            "all_found": all(item["found"] for item in grounding_report),
        },
        "cases": outcomes,
        "evidence_files": ev.inventory(archive),
    }
    ev.write_json(archive / "RUN_MANIFEST.json", manifest)
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the two-case cibuildwheel repair lineage replay")
    parser.add_argument("--archive", type=Path, default=DEFAULT_ARCHIVE)
    parser.add_argument("--run-id", default="repro-fixed")
    args = parser.parse_args(argv)
    manifest = run(args.archive, run_id=args.run_id)
    print(f"[orchestrate] archive={args.archive}")
    print(
        f"[orchestrate] grounding {manifest['grounding']['anchors_found']}/"
        f"{manifest['grounding']['anchors_total']} anchors; "
        f"cibuildwheel helpers={manifest['cibuildwheel_helper_used_for_move']}"
    )
    for case_id, outcome in manifest["cases"].items():
        release = outcome.get("release")
        print(
            f"[orchestrate] {case_id}: outcome={outcome['outcome']} "
            f"release={release['rel'] if release else '-'} "
            f"pending={len(outcome.get('pending_candidates', []))}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
