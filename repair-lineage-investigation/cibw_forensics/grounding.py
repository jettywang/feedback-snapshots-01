"""Verify the replay's stage map against the pinned cibuildwheel source.

Every anchor is a literal statement from the seed checkout (the workspace is
the cibuildwheel repository at the feedback seed commit).  The investigation
replays the same stage order and directory roles; this module makes that
mapping machine-checkable instead of relying on prose.
"""

from __future__ import annotations

import os
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from cibw_forensics.evidence import write_json


def repository_root() -> Path:
    override = os.environ.get("CIBW_REPO_ROOT")
    if override:
        return Path(override)
    # cibw_forensics/grounding.py -> cibw_forensics/ -> investigation/ -> repo root
    return Path(__file__).resolve().parents[2]


@dataclass(frozen=True)
class Anchor:
    anchor_id: str
    file: str
    needle: str
    stage: str
    why: str


ANCHORS: tuple[Anchor, ...] = (
    Anchor(
        "macos-before-all",
        "cibuildwheel/platforms/macos.py",
        'log.step("Running before_all...")',
        "before_all",
        "Per-platform once-per-run hook before the Python config loop.",
    ),
    Anchor(
        "macos-before-build",
        "cibuildwheel/platforms/macos.py",
        'log.step("Running before_build...")',
        "before_build",
        "Per-identifier pre-build hook inside the build loop.",
    ),
    Anchor(
        "macos-built-wheel-dir",
        "cibuildwheel/platforms/macos.py",
        'built_wheel_dir = identifier_tmp_dir / "built_wheel"',
        "build",
        "Raw build output directory ({--wheel-dir}/{--outdir} target).",
    ),
    Anchor(
        "macos-building-wheel",
        "cibuildwheel/platforms/macos.py",
        'log.step("Building wheel...")',
        "build",
        "Build frontend invocation (pip wheel / python -m build / uv build).",
    ),
    Anchor(
        "macos-built-wheel-glob",
        "cibuildwheel/platforms/macos.py",
        'built_wheel = next(built_wheel_dir.glob("*.whl"))',
        "build",
        "cibuildwheel picks the single produced raw wheel by glob.",
    ),
    Anchor(
        "macos-repaired-wheel-dir",
        "cibuildwheel/platforms/macos.py",
        'repaired_wheel_dir = identifier_tmp_dir / "repaired_wheel"',
        "repair",
        "Repair {dest_dir}; the repair command writes candidates here.",
    ),
    Anchor(
        "macos-repair-step",
        "cibuildwheel/platforms/macos.py",
        'log.step("Repairing wheel...")',
        "repair",
        "CIBW_REPAIR_WHEEL_COMMAND execution stage.",
    ),
    Anchor(
        "macos-repair-placeholders",
        "cibuildwheel/platforms/macos.py",
        "wheel=built_wheel,",
        "repair",
        "{wheel} is the actual raw wheel handed to the repair command.",
    ),
    Anchor(
        "macos-repair-dest-placeholder",
        "cibuildwheel/platforms/macos.py",
        "dest_dir=repaired_wheel_dir,",
        "repair",
        "{dest_dir} is the repaired_wheel staging directory.",
    ),
    Anchor(
        "macos-repaired-glob-first",
        "cibuildwheel/platforms/macos.py",
        'repaired_wheel = next(repaired_wheel_dir.glob("*.whl"))',
        "select",
        "macOS/Windows selection takes the first glob hit after repair.",
    ),
    Anchor(
        "macos-run-audit",
        "cibuildwheel/platforms/macos.py",
        "run_audit(tmp_dir=tmp_path, build_options=build_options, wheel=repaired_wheel)",
        "audit",
        "Separate audit stage (cibuildwheel/audit.py) after repair selection.",
    ),
    Anchor(
        "macos-output-path",
        "cibuildwheel/platforms/macos.py",
        "output_wheel = build_options.output_dir.joinpath(repaired_wheel.name)",
        "publish-move",
        "Final published object keeps the repaired wheel's (possibly renamed) name.",
    ),
    Anchor(
        "macos-move-file",
        "cibuildwheel/platforms/macos.py",
        "moved_wheel = move_file(repaired_wheel, output_wheel)",
        "publish-move",
        "The final move from staging into output_dir is performed by cibuildwheel.",
    ),
    Anchor(
        "macos-staging-cleanup",
        "cibuildwheel/platforms/macos.py",
        "shutil.rmtree(identifier_tmp_dir)",
        "cleanup",
        "Real runs delete the staging tree; this investigation retains it as evidence.",
    ),
    Anchor(
        "linux-built-wheel-dir",
        "cibuildwheel/platforms/linux.py",
        'built_wheel_dir = temp_dir / "built_wheel"',
        "build",
        "In-container raw build directory (/tmp/cibuildwheel/built_wheel).",
    ),
    Anchor(
        "linux-repaired-wheel-dir",
        "cibuildwheel/platforms/linux.py",
        'repaired_wheel_dir = temp_dir / "repaired_wheel"',
        "repair",
        "In-container repair dest directory (/tmp/cibuildwheel/repaired_wheel).",
    ),
    Anchor(
        "linux-multiple-wheels-guard",
        "cibuildwheel/platforms/linux.py",
        "raise errors.RepairStepProducedMultipleWheelsError([p.name for p in too_many])",
        "select",
        "Linux aborts when repair leaves more than one wheel: candidates are not selected.",
    ),
    Anchor(
        "linux-move-to-container-output",
        "cibuildwheel/platforms/linux.py",
        'container.call(["mv", repaired_wheel, container_output_dir])',
        "publish-move",
        "Inside the container the selected wheel is moved to /output.",
    ),
    Anchor(
        "linux-copy-output-back",
        "cibuildwheel/platforms/linux.py",
        "container.copy_out(container_output_dir, options.globals.output_dir)",
        "publish-move",
        "The /output tree is copied back to the host output_dir (wheelhouse).",
    ),
    Anchor(
        "file-move-file-def",
        "cibuildwheel/util/file.py",
        "def move_file(src_file: Path, dst_file: Path) -> Path:",
        "publish-move",
        "The shared safe-move helper used by macOS/Windows final moves.",
    ),
    Anchor(
        "file-move-overwrite",
        "cibuildwheel/util/file.py",
        "dst_file.unlink(missing_ok=True)",
        "publish-move",
        "move_file overwrites an existing destination filename.",
    ),
    Anchor(
        "file-move-shutil",
        "cibuildwheel/util/file.py",
        "resulting_file = shutil.move(str(src_file), str(dst_file))",
        "publish-move",
        "Cross-filesystem-safe move returning the resolved destination.",
    ),
    Anchor(
        "errors-multiple-wheels",
        "cibuildwheel/errors.py",
        "class RepairStepProducedMultipleWheelsError(FatalError):",
        "select",
        "The exact error raised by the multi-candidate termination scenario.",
    ),
    Anchor(
        "audit-run-audit-def",
        "cibuildwheel/audit.py",
        "def run_audit(",
        "audit",
        "Audit command stage implementation referenced by the task evidence map.",
    ),
    Anchor(
        "packaging-parse-wheel-filename",
        "cibuildwheel/util/packaging.py",
        "from packaging.utils import parse_wheel_filename",
        "identity",
        "cibuildwheel parses wheel tags from filenames for compatibility selection.",
    ),
    Anchor(
        "defaults-linux-repair-command",
        "cibuildwheel/resources/defaults.toml",
        'repair-wheel-command = "auditwheel repair -w {dest_dir} {wheel}"',
        "repair",
        "Real Linux default repair command and placeholder contract.",
    ),
    Anchor(
        "defaults-macos-repair-command",
        "cibuildwheel/resources/defaults.toml",
        'repair-wheel-command = "delocate-wheel --require-archs {delocate_archs} -w {dest_dir} -v {wheel}"',
        "repair",
        "Real macOS default repair command (rename/retag via delocate).",
    ),
)


def check_grounding(repo_root: Path | None = None) -> list[dict[str, Any]]:
    root = Path(repo_root) if repo_root is not None else repository_root()
    results: list[dict[str, Any]] = []
    for anchor in ANCHORS:
        target = root / anchor.file
        found_line: int | None = None
        found = False
        if target.is_file():
            lines = target.read_text(encoding="utf-8").splitlines()
            for line_number, line in enumerate(lines, start=1):
                if anchor.needle in line:
                    found = True
                    found_line = line_number
                    break
        results.append(
            {
                **asdict(anchor),
                "found": found,
                "line": found_line,
                "file_exists": target.is_file(),
                "resolved_file": str(target),
            }
        )
    return results


def seed_git_sha(repo_root: Path | None = None) -> str | None:
    root = Path(repo_root) if repo_root is not None else repository_root()
    try:
        completed = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            check=True,
            capture_output=True,
            text=True,
            timeout=10,
        )
        return completed.stdout.strip()
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return None


def write_grounding_report(output_path: Path) -> dict[str, Any]:
    results = check_grounding()
    report = {
        "schema": "cibw-forensics/grounding/v1",
        "repo_root": str(repository_root()),
        "seed_git_sha": seed_git_sha(),
        "anchors_total": len(results),
        "anchors_found": sum(1 for item in results if item["found"]),
        "all_found": all(item["found"] for item in results),
        "anchors": results,
    }
    write_json(output_path, report)
    return report


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Check cibuildwheel stage anchors in the pinned source")
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args()
    results = check_grounding()
    for item in results:
        status = "OK " if item["found"] else "MISS"
        line = item["line"] or "-"
        print(f"[{status}] {item['anchor_id']:<38} {item['file']}:{line}  ({item['stage']})")
    print(f"\n{sum(1 for item in results if item['found'])}/{len(results)} anchors found")
    if args.json_out is not None:
        write_grounding_report(args.json_out)
    return 0 if all(item["found"] for item in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
