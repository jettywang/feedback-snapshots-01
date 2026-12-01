"""Audit which deployed wheel files truly need the executable bit.

This is a read-only *audit* harness. It builds a small, fully controlled wheel
using only :mod:`zipfile` (no build backend, no subprocess, no execution of the
packaged code), installs it through the real ``installer`` write path under
several controlled umasks, and correlates three things for every deployed
object:

1. The wheel member's input declaration (Unix mode in the ZIP external
   attributes, and the ``is_executable`` flag that ``WheelFile`` derives from
   it -- see :meth:`installer.sources.WheelFile.get_contents`).
2. The role-based decision at the write entry point (the ``is_executable``
   argument received by ``WheelDestination.write_file`` / ``write_script``).
3. The permission bits that actually land on disk, after the destination
   policy (``make_file_executable`` and, for generated entry points, the
   read/exec mirroring in ``SchemeDictionaryDestination.write_script``).

The packaged source is never run: bytecode compilation is disabled, the entry
point launchers are only written to disk (never invoked), and a sentinel module
that raises on import plus the absence of ``__pycache__`` prove it.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import io
import json
import os
import stat
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Any

from installer.destinations import SchemeDictionaryDestination
from installer.records import RecordEntry
from installer.sources import WheelFile
from installer.utils import copyfileobj_with_hashing

# Allow running both from a checkout (src layout) and an installed environment.
_REPO_SRC = Path(__file__).resolve().parent.parent / "src"
if _REPO_SRC.is_dir() and str(_REPO_SRC) not in sys.path:
    sys.path.insert(0, str(_REPO_SRC))

DIST = "auditsmall"
VERSION = "1.0.0"
DIST_INFO = f"{DIST}-{VERSION}.dist-info"
DATA_DIR = f"{DIST}-{VERSION}.data"
WHEEL_NAME = f"{DIST}-{VERSION}-py3-none-any.whl"

# (wheel path, bytes content, unix mode declared in the ZIP external attrs).
WheelMember = tuple[str, bytes, int]

# Umasks chosen so every permission class (user/group/other, read/write/exec)
# is exercised by at least one mask.
CONTROLLED_UMASKS = (0o022, 0o027, 0o077)

SENTINEL = f"""\
raise RuntimeError(
    "auditsmall package code must never execute during the permission audit"
)
"""


def _hash_record(path: str, content: bytes) -> str:
    """Build a RECORD row (path, base64-url hash, size) for a wheel member."""
    with io.BytesIO(content) as stream:
        digest, size = copyfileobj_with_hashing(stream, io.BytesIO(), "sha256")
    return f"{path},sha256={digest},{size}"


def build_wheel(wheel_dir: Path) -> tuple[Path, dict[str, int]]:
    """Build the audit wheel purely with zipfile; return its path and mode map.

    No project code is executed here: members are written from in-memory bytes
    and explicit :class:`zipfile.ZipInfo` objects carry the declared modes.
    """
    members: list[WheelMember] = [
        # Package code: ordinary modules, never executable (imported, not run).
        (f"{DIST}/__init__.py", b'__all__ = ["main"]\n', 0o644),
        (f"{DIST}/cli.py", b"def main() -> int:\n    return 0\n", 0o644),
        # Sentinel: importing this must fail, proving the code is never run.
        (f"{DIST}/_run_marker.py", SENTINEL.encode(), 0o644),
        # A data-tree script that the wheel *declares* executable (role-driven).
        (f"{DATA_DIR}/scripts/declared-tool", b"#!python\nprint('hi')\n", 0o755),
        # A data-tree script without any declared exec bit.
        (f"{DATA_DIR}/scripts/plain-script", b"#!python\nprint('noexec')\n", 0o644),
        # Plain data payloads: executable and non-executable declarations.
        (f"{DATA_DIR}/data/{DIST}/runnable.bin", b"binary but flagged exec\n", 0o755),
        (f"{DATA_DIR}/data/{DIST}/payload.bin", b"ordinary data\n", 0o644),
        # A header is never an executable object.
        (f"{DATA_DIR}/headers/{DIST}.h", b"#pragma once\n", 0o644),
        # dist-info metadata is generated/shipped as ordinary files.
        (f"{DIST_INFO}/WHEEL", _wheel_metadata(), 0o644),
        (f"{DIST_INFO}/METADATA", _package_metadata(), 0o644),
        (f"{DIST_INFO}/entry_points.txt", _entry_points_text(), 0o644),
        (f"{DIST_INFO}/top_level.txt", f"{DIST}\n".encode(), 0o644),
    ]

    record_lines = [
        _hash_record(path, content) for path, content, _mode in members
    ]
    record_lines.append(f"{DIST_INFO}/RECORD,,")
    record_payload = ("\n".join(record_lines) + "\n").encode()
    members.append((f"{DIST_INFO}/RECORD", record_payload, 0o644))

    wheel_path = wheel_dir / WHEEL_NAME
    declared_modes: dict[str, int] = {}
    with zipfile.ZipFile(wheel_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for path, content, unix_mode in members:
            info = zipfile.ZipInfo(path)
            # external_attr high 16 bits hold the Unix mode (regular file + perms).
            info.external_attr = (stat.S_IFREG | unix_mode) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, content)
            declared_modes[path] = unix_mode

    return wheel_path, declared_modes


def _wheel_metadata() -> bytes:
    return (
        "Wheel-Version: 1.0\n"
        "Generator: audit-executable-permissions\n"
        "Root-Is-Purelib: true\n"
        "Tag: py3-none-any\n"
    ).encode()


def _package_metadata() -> bytes:
    return (
        "Metadata-Version: 2.1\n"
        f"Name: {DIST}\n"
        f"Version: {VERSION}\n"
        "Summary: Wheel used by the executable-bit audit\n"
        "Author: audit\n"
        "Author-email: audit@example.invalid\n"
    ).encode()


def _entry_points_text() -> bytes:
    return (
        "[console_scripts]\n"
        f"{DIST}-cli = {DIST}.cli:main\n"
        "[gui_scripts]\n"
        f"{DIST}-gui = {DIST}.gui:launch\n"
    ).encode()


@dataclasses.dataclass
class WriteCall:
    """A single call observed at the destination write entry point."""

    kind: str  # "file" or "script"
    scheme: str
    path: str
    is_executable: bool
    detail: str


@dataclasses.dataclass
class SpyDestination(SchemeDictionaryDestination):
    """Wrap the real destination and record each permission decision.

    Delegates every byte and every chmod to the real implementation; this only
    observes the ``is_executable`` argument and generated-script metadata so the
    audit can correlate role-based decisions with on-disk results.
    """

    def __post_init__(self) -> None:
        self.calls: list[WriteCall] = []

    def write_file(  # type: ignore[no-untyped-def]
        self, scheme, path, stream, is_executable
    ):
        self.calls.append(
            WriteCall(
                "file", str(scheme), os.fspath(path),
                bool(is_executable), "wheel member",
            )
        )
        return super().write_file(scheme, path, stream, is_executable)

    def write_script(self, name, module, attr, section):  # type: ignore[no-untyped-def]
        record = super().write_script(name, module, attr, section)
        self.calls.append(
            WriteCall(
                "script",
                "scripts",
                record.path,
                True,
                f"generated {section} entry point -> {module}:{attr}",
            )
        )
        return record


def _scheme_dirs(prefix: Path) -> dict[str, str]:
    return {
        scheme: str(prefix / scheme)
        for scheme in ("purelib", "platlib", "headers", "scripts", "data")
    }


def _install_once(
    wheel_path: Path,
    work_dir: Path,
    umask: int,
    *,
    shared_group_dir: bool,
    preseed: dict[str, int] | None,
) -> dict[str, Any]:
    """Install the wheel under one umask; return observed rows and checks."""
    prefix = work_dir / f"umask-{umask:03o}"
    scheme_dirs = _scheme_dirs(prefix)
    for target in scheme_dirs.values():
        os.makedirs(target)

    # Model an existing shared (setgid, group-writable) directory policy.
    shared_dir = Path(scheme_dirs["data"])
    if shared_group_dir:
        os.chmod(shared_dir, 0o2775)

    # Pre-create target files with permissions that have no wheel-declared basis,
    # so we can check whether unknown/unrelated bits are inherited or stripped.
    preseeded: dict[str, int] = {}
    for rel_path, mode in (preseed or {}).items():
        target = prefix / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.touch()
        os.chmod(target, mode)
        preseeded[str(target)] = mode

    old_umask = os.umask(umask)
    try:
        destination = SpyDestination(
            scheme_dict=scheme_dirs,
            interpreter=sys.executable,
            script_kind="posix",
            bytecode_optimization_levels=(),  # never compile/import package code
            overwrite_existing=True,  # exercise the preseeded targets
        )
        with WheelFile.open(wheel_path) as source:
            from installer._core import install

            install(source, destination, {})
    finally:
        os.umask(old_umask)

    rows = _collect_rows(prefix, destination.calls)
    directory_modes = _collect_directory_modes(prefix, shared_dir)
    checks = _safety_checks(prefix, preseeded)
    return {
        "umask": f"0o{umask:03o}",
        "shared_group_dir": {
            "path": os.path.relpath(shared_dir, prefix),
            "configured_mode": "0o2775",
            "mode_after_install": f"0o{shared_dir.stat().st_mode & 0o7777:04o}",
            "setgid_retained": bool(shared_dir.stat().st_mode & stat.S_ISGID),
        },
        "directory_modes": directory_modes,
        "rows": rows,
        "checks": checks,
    }


def _collect_directory_modes(prefix: Path, shared_dir: Path) -> list[dict[str, str]]:
    """Record full directory modes (including setgid) created during install."""
    result = []
    for root, dirs, _files in os.walk(prefix):
        for name in dirs:
            directory = Path(root) / name
            mode = directory.stat().st_mode & 0o7777
            result.append(
                {
                    "path": str(directory.relative_to(prefix)),
                    "mode": f"0o{mode:04o}",
                    "setgid": bool(mode & stat.S_ISGID),
                }
            )
    return sorted(result, key=lambda item: item["path"])


def _collect_rows(prefix: Path, calls: list[WriteCall]) -> list[dict[str, Any]]:
    """Join write-entry decisions with the final modes found on disk."""
    call_index = {(call.scheme, call.path): call for call in calls}
    rows: list[dict[str, Any]] = []
    for root, _dirs, files in os.walk(prefix):
        for name in files:
            absolute = Path(root) / name
            scheme = absolute.relative_to(prefix).parts[0]
            rel_path = str(absolute.relative_to(prefix / scheme))
            mode = absolute.stat().st_mode & 0o7777
            call = call_index.get((scheme, rel_path))
            if call is None:
                # RECORD is emitted inside finalize_installation, not via the
                # overridden write_file entry point, so it has no observed call.
                role = "generated RECORD (finalize_installation)"
                kind = None
                entry_exec = None
            else:
                role = call.detail
                kind = call.kind
                entry_exec = call.is_executable
            rows.append(
                {
                    "scheme": scheme,
                    "path": rel_path,
                    "role": role,
                    "write_entry": kind,
                    "entry_is_executable": entry_exec,
                    "final_mode": f"0o{mode:04o}",
                    "final_has_exec_bit": bool(mode & 0o111),
                }
            )
    rows.sort(key=lambda row: (row["scheme"], row["path"]))
    return rows


def _safety_checks(prefix: Path, preseeded: dict[str, int]) -> dict[str, Any]:
    """Verify package code never runs and report preseeded-file outcomes."""
    pycache = [
        str(path.relative_to(prefix))
        for path in prefix.rglob("__pycache__")
        if path.is_dir()
    ]
    preseed_results = {}
    for absolute, original_mode in preseeded.items():
        final_mode = Path(absolute).stat().st_mode & 0o7777
        preseed_results[os.path.relpath(absolute, prefix)] = {
            "preexisting_mode": f"0o{original_mode:04o}",
            "final_mode": f"0o{final_mode:04o}",
            "exec_bit_retained_without_declaration": bool(
                (original_mode & 0o111) and (final_mode & 0o111)
            ),
        }
    return {
        "sentinel_module_imported": f"{DIST}._run_marker" in sys.modules,
        "pycache_generated": pycache,
        "package_code_executed": (
            f"{DIST}._run_marker" in sys.modules or bool(pycache)
        ),
        "preseeded_files": preseed_results,
    }


def run_audit(report_dir: Path) -> dict[str, Any]:
    """Build the wheel, run every controlled install, assemble the report."""
    wheel_dir = report_dir / "wheel"
    wheel_dir.mkdir(parents=True)
    wheel_path, declared_modes = build_wheel(wheel_dir)

    # The source-side declaration, read back through the real WheelFile path.
    source_declarations: list[dict[str, Any]] = []
    with WheelFile.open(wheel_path) as source:
        for record_elements, _stream, is_executable in source.get_contents():
            wheel_member = record_elements[0]
            source_declarations.append(
                {
                    "wheel_path": wheel_member,
                    "declared_unix_mode": f"0o{declared_modes[wheel_member]:04o}",
                    "wheelfile_is_executable": is_executable,
                }
            )
    source_declarations.sort(key=lambda item: item["wheel_path"])

    runs: list[dict[str, Any]] = []
    for umask in CONTROLLED_UMASKS:
        run_dir = report_dir / "runs" / f"umask-{umask:03o}"
        run_dir.mkdir(parents=True)
        # data/auditsmall/payload.bin: preseeded with an unexplained exec bit,
        # while the wheel member itself declares 0o644 (no exec).
        preseed = {f"data/{DIST}/payload.bin": 0o755}
        runs.append(
            _install_once(
                wheel_path,
                run_dir,
                umask,
                shared_group_dir=True,
                preseed=preseed,
            )
        )

    return {
        "wheel": wheel_path.name,
        "pipeline": {
            "source_flag": "installer/sources.py:333-334 (external_attr >> 16, mode & 0o111)",
            "core_dispatch": "installer/_core.py:97-128 (get_contents -> write_file) and :85-94 (entry points -> write_script)",
            "destination_chmod": "installer/destinations.py:191-192 (make_file_executable) and :249-252 (entry-point exec mirror)",
            "exec_formula": "installer/utils.py:270-272 (chmod(0o777 & ~umask | 0o111))",
        },
        "source_declarations": source_declarations,
        "runs": runs,
    }


def _markdown_report(report: dict[str, Any]) -> str:
    lines = [
        "# Executable-bit audit for `installer` deployments",
        "",
        "## Permission pipeline (real write entry points)",
        "",
        "- Source flag: `WheelFile.get_contents` reads the ZIP Unix mode "
        "(`external_attr >> 16`) and sets `is_executable = S_ISREG(mode) and mode & 0o111`.",
        "- Core dispatch: `install()` passes that flag to `destination.write_file`; "
        "entry points from `entry_points.txt` go through `destination.write_script`.",
        "- Destination policy: regular files are opened with the umask in effect and only "
        "chmod-ed when `is_executable` is true (`make_file_executable`: "
        "`0o777 & ~umask | 0o111`). Generated POSIX entry points are always "
        "made executable and then mirror read bits onto the exec bits.",
        "",
        "## Wheel input declarations",
        "",
        "| Wheel member | Declared mode | WheelFile is_executable |",
        "| --- | --- | --- |",
    ]
    for item in report["source_declarations"]:
        lines.append(
            f"| `{item['wheel_path']}` | {item['declared_unix_mode']} | "
            f"{item['wheelfile_is_executable']} |"
        )

    for run in report["runs"]:
        shared = run["shared_group_dir"]
        lines.extend(
            [
                "",
                f"## Install under umask {run['umask']}",
                "",
                f"Shared directory `{shared['path']}` configured as "
                f"{shared['configured_mode']}; after install {shared['mode_after_install']} "
                f"(setgid retained: `{shared['setgid_retained']}`).",
                "",
                "### Directory modes",
                "",
                "| Directory | Mode | setgid |",
                "| --- | --- | --- |",
            ]
        )
        for item in run["directory_modes"]:
            lines.append(
                f"| `{item['path']}` | {item['mode']} | {item['setgid']} |"
            )
        lines.extend(
            [
                "",
                "### File modes",
                "",
                "| Scheme | Deployed path | Role | Entry says exec | Final mode | Final exec bit |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for row in run["rows"]:
            lines.append(
                f"| {row['scheme']} | `{row['path']}` | {row['role']} | "
                f"{row['entry_is_executable']} | {row['final_mode']} | "
                f"{row['final_has_exec_bit']} |"
            )
        checks = run["checks"]
        lines.extend(
            [
                "",
                "Safety and inheritance checks:",
                "",
                f"- Package code executed: `{checks['package_code_executed']}` "
                f"(sentinel imported: `{checks['sentinel_module_imported']}`, "
                f"__pycache__: {checks['pycache_generated'] or 'none'}).",
            ]
        )
        for rel_path, outcome in checks["preseeded_files"].items():
            lines.append(
                f"- Preseeded `{rel_path}`: {outcome['preexisting_mode']} -> "
                f"{outcome['final_mode']}; unexplained exec bit retained without a "
                f"declaration: `{outcome['exec_bit_retained_without_declaration']}`."
            )
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--report-dir",
        type=Path,
        default=None,
        help="Where to write the wheel, installs and reports (default: a $TMPDIR temp dir).",
    )
    args = parser.parse_args(argv)

    if args.report_dir is None:
        report_dir = Path(tempfile.mkdtemp(prefix="installer-exec-audit-"))
    else:
        report_dir = args.report_dir
        report_dir.mkdir(parents=True, exist_ok=True)

    report = run_audit(report_dir)
    (report_dir / "audit-report.json").write_text(json.dumps(report, indent=2))
    (report_dir / "audit-report.md").write_text(_markdown_report(report))

    print(_markdown_report(report))
    print(f"Reports written under: {report_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
