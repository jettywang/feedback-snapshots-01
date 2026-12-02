"""Drive the REAL installer process with two offline scheme mappings (+partial).

This imports the repository's own ``installer`` package (editable install via
``.venv/lib/python3.12/site-packages/installer.pth`` -> ``../src``) and calls
the same public API that ``python -m installer`` uses::

    WheelFile.open(wheel) -> SchemeDictionaryDestination(scheme_dict=...)
    installer.install(source, destination, {})

Three mappings are created:

* M_STAGE   — old staging root, every scheme under ``roots/stage``.
* M_RELEASE — candidate release mapping that SPLITS schemes across two roots:
              library schemes -> ``roots/release`` (candidate library root),
              scripts scheme  -> ``roots/release-launchers`` (separate launcher
              root). Same wheel bytes / same version as stage.
* M_PARTIAL — incomplete mapping that installs only ``locprobe``; the
              ``locops`` distribution (and therefore its explicit
              ``.data/scripts/locops-helper`` scheme entry) is never installed
              there. This is the "explicit scheme missing" branch.

The script also writes the runtime launch configs under ``configs/`` that the
worker process is (mis)configured with.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path

LAB_DIR = Path(__file__).resolve().parent
WHEELS_DIR = LAB_DIR / "wheels"
ROOTS_DIR = LAB_DIR / "roots"
CONFIGS_DIR = LAB_DIR / "configs"
LOGS_DIR = LAB_DIR / "logs"
EVIDENCE_DIR = LAB_DIR / "evidence"

sys.path.insert(0, str(LAB_DIR.parent / "src"))

import installer  # noqa: E402
from installer._core import _determine_scheme, _process_WHEEL_file  # noqa: E402
from installer.destinations import SchemeDictionaryDestination  # noqa: E402
from installer.sources import WheelFile  # noqa: E402
from installer.utils import get_launcher_kind, parse_entrypoints  # noqa: E402

PYTHON = sys.executable
KIND = get_launcher_kind()

WHEEL_PROBE = WHEELS_DIR / "locprobe-1.0.0-py3-none-any.whl"
WHEEL_OPS = WHEELS_DIR / "locops-1.0.0-py3-none-any.whl"


def scheme_dict(base: Path) -> dict[str, str]:
    """A conventional per-scheme mapping rooted at ``base`` (scheme dirs named
    explicitly so the mapping is readable in the diagnosis)."""
    return {
        "purelib": str(base / "pylib"),
        "platlib": str(base / "platlib"),
        "scripts": str(base / "bin"),
        "data": str(base / "share"),
        "headers": str(base / "include"),
    }


# The two offline installation mappings from the task, plus the partial one.
MAPPINGS: dict[str, dict[str, str]] = {
    "stage": scheme_dict(ROOTS_DIR / "stage"),
    "release": {
        # Candidate release root: independently readable library/data/headers.
        "purelib": str(ROOTS_DIR / "release" / "pylib"),
        "platlib": str(ROOTS_DIR / "release" / "platlib"),
        "data": str(ROOTS_DIR / "release" / "share"),
        "headers": str(ROOTS_DIR / "release" / "include"),
        # Explicit scripts scheme mapped to a DIFFERENT root than the library.
        "scripts": str(ROOTS_DIR / "release-launchers" / "bin"),
    },
    "partial": scheme_dict(ROOTS_DIR / "partial"),
}

INSTALL_SET: dict[str, list[Path]] = {
    "stage": [WHEEL_PROBE, WHEEL_OPS],
    "release": [WHEEL_PROBE, WHEEL_OPS],
    "partial": [WHEEL_PROBE],  # locops deliberately absent
}


class Trace:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def emit(self, text: str = "") -> None:
        self.lines.append(text)
        print(text)

    def write(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(self.lines) + "\n", encoding="utf-8")


def trace_wheel(
    trace: Trace,
    mapping_name: str,
    dest: SchemeDictionaryDestination,
    wheel: Path,
    install: bool,
) -> None:
    trace.emit(f"\n  --- wheel: {wheel.name} ---")
    with WheelFile.open(wheel) as source:
        source.validate_record(validate_contents=True)
        trace.emit(f"  WheelFile dist-info = {source.dist_info_dir!r}; "
                   f"wheel RECORD hash/size validation: OK")

        wheel_text = source.read_dist_info("WHEEL")
        trace.emit("  WHEEL declaration:")
        for line in wheel_text.strip().splitlines():
            trace.emit(f"    | {line}")

        root_scheme = _process_WHEEL_file(source)
        trace.emit(f"  [installer._core._process_WHEEL_file] -> root scheme "
                   f"(archive root) = {root_scheme!r}")

        if "entry_points.txt" in source.dist_info_filenames:
            ep_text = source.read_dist_info("entry_points.txt")
            trace.emit("  entry_points.txt declarations -> generated launchers:")
            for name, module, attr, section in parse_entrypoints(ep_text):
                target = dest._path_with_destdir("scripts", name)
                trace.emit(
                    f"    {section}_scripts: {name} = {module}:{attr} "
                    f"-> write_script(scheme='scripts') -> {target}"
                )

        trace.emit("  archive entries -> scheme determination -> mapped target:")
        for record_elements, _stream, is_executable in source.get_contents():
            path = record_elements[0]
            if path == f"{source.dist_info_dir}/RECORD":
                continue
            scheme, dest_path = _determine_scheme(
                path=path, source=source, root_scheme=root_scheme
            )
            target = dest._path_with_destdir(scheme, dest_path)
            trace.emit(
                f"    {path:62s} -> scheme={scheme:8s} rel={dest_path:28s} "
                f"-> {target}"
                f"{' [exec]' if is_executable else ''}"
            )

        if install:
            import installer as installer_pkg

            installer_pkg.install(source, dest, {})
            trace.emit("  installer.install(...) completed; RECORD rewritten.")

    # Post-install on-disk verification for every expected mapped file.
    trace.emit("  on-disk verification after install:")
    with WheelFile.open(wheel) as source:
        for record_elements, _stream, _is_exec in source.get_contents():
            path = record_elements[0]
            if path == f"{source.dist_info_dir}/RECORD":
                continue
            scheme, dest_path = _determine_scheme(
                path=path, source=source,
                root_scheme=_process_WHEEL_file(source),
            )
            target = dest._path_with_destdir(scheme, dest_path)
            if target.exists():
                mode = target.stat().st_mode & 0o777
                trace.emit(
                    f"    OK  {target}  ({target.stat().st_size} bytes, "
                    f"mode {mode:03o})"
                )
            else:
                trace.emit(f"    MISSING  {target}")

    record_path = (
        Path(dest.scheme_dict["purelib"])
        / f"{wheel.name.split('-')[0]}-1.0.0.dist-info"
        / "RECORD"
    )
    if not record_path.exists():
        record_path = (
            Path(dest.scheme_dict[root_scheme])
            / f"{wheel.name.split('-')[0]}-1.0.0.dist-info"
            / "RECORD"
        )
    trace.emit(f"  reopened install RECORD at: {record_path} "
               f"({'exists' if record_path.exists() else 'ABSENT'})")


def write_configs() -> list[Path]:
    CONFIGS_DIR.mkdir(parents=True, exist_ok=True)
    log_file = str(LOGS_DIR / "load-records.jsonl")
    lab = str(LAB_DIR)
    stage_bin = MAPPINGS["stage"]["scripts"]
    stage_lib = MAPPINGS["stage"]["purelib"]
    release_lib = MAPPINGS["release"]["purelib"]
    release_launchers = MAPPINGS["release"]["scripts"]
    partial_lib = MAPPINGS["partial"]["purelib"]
    partial_bin = MAPPINGS["partial"]["scripts"]

    configs = [
        {
            "file": "worker.old.json",
            "case_id": "01-old-config-points-to-stage",
            "description": "候选根 release 已就绪，但运行配置仍把 worker 启动入口指向暂存旧根 stage 的生成启动器，PYTHONPATH 也指向 stage 库。",
            "launch_entry": f"{stage_bin}/loc-worker",
            "cwd": lab,
            "env": {
                "PYTHONPATH": stage_lib,
                "DEPLOY_DIAG_LOAD_LOG": log_file,
            },
            "record_modules": ["locprobe"],
            "expect_entry_exists": True,
            "expect_loaded_file_contains": "roots/stage/pylib/locprobe/__init__.py",
        },
        {
            "file": "worker.stage-helper.json",
            "case_id": "02-stage-explicit-scheme-helper",
            "description": "核对 stage 映射中 wheel 显式 .data/scripts 条目 locops-helper（#!python 占位 shebang 被 installer 改写）。",
            "launch_entry": f"{stage_bin}/locops-helper",
            "cwd": lab,
            "env": {
                "PYTHONPATH": stage_lib,
                "DEPLOY_DIAG_LOAD_LOG": log_file,
            },
            "record_modules": ["locops"],
            "expect_entry_exists": True,
            "expect_loaded_file_contains": "roots/stage/pylib/locops/__init__.py",
        },
        {
            "file": "worker.mixed.json",
            "case_id": "03-new-launcher-with-old-pythonpath",
            "description": "启动器已切换到 release 的独立启动器根，但运行环境 PYTHONPATH 仍指向 stage 库：证明启动器路径 alone 不决定加载模块。",
            "launch_entry": f"{release_launchers}/loc-worker",
            "cwd": lab,
            "env": {
                "PYTHONPATH": stage_lib,
                "DEPLOY_DIAG_LOAD_LOG": log_file,
            },
            "record_modules": ["locprobe"],
            "expect_entry_exists": True,
            "expect_loaded_file_contains": "roots/stage/pylib/locprobe/__init__.py",
        },
        {
            "file": "worker.new.json",
            "case_id": "04-switch-config-to-release",
            "description": "切换运行配置：入口指向 release 映射生成的新启动器根，PYTHONPATH 指向候选库根 release/pylib，应复核到新模块。",
            "launch_entry": f"{release_launchers}/loc-worker",
            "cwd": lab,
            "env": {
                "PYTHONPATH": release_lib,
                "DEPLOY_DIAG_LOAD_LOG": log_file,
            },
            "record_modules": ["locprobe"],
            "expect_entry_exists": True,
            "expect_loaded_file_contains": "roots/release/pylib/locprobe/__init__.py",
        },
        {
            "file": "worker.missing.json",
            "case_id": "05-missing-explicit-scheme-install",
            "description": "配置引用 partial 根下的显式 scheme 脚本 locops-helper，但 partial 映射只安装了 locprobe，locops 从未装入该根。",
            "launch_entry": f"{partial_bin}/locops-helper",
            "cwd": lab,
            "env": {
                "PYTHONPATH": partial_lib,
                "DEPLOY_DIAG_LOAD_LOG": log_file,
            },
            "record_modules": ["locprobe", "locops"],
            "expect_entry_exists": False,
            "expect_loaded_file_contains": None,
        },
    ]

    written: list[Path] = []
    for cfg in configs:
        config_file = cfg.pop("file")
        path = CONFIGS_DIR / config_file
        path.write_text(json.dumps(cfg, ensure_ascii=False, indent=2) + "\n",
                        encoding="utf-8")
        written.append(path)
        print(f"wrote config {path.relative_to(LAB_DIR)}")
    return written


def main() -> int:
    if not WHEEL_PROBE.exists() or not WHEEL_OPS.exists():
        print("wheels missing; run build_wheels.py first", file=sys.stderr)
        return 2

    if ROOTS_DIR.exists():
        shutil.rmtree(ROOTS_DIR)
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    ROOTS_DIR.mkdir(parents=True)

    trace = Trace()
    trace.emit("deploy-lab install mapping trace")
    trace.emit(f"python interpreter (sys.executable) = {PYTHON}")
    trace.emit(f"installer package = {installer.__file__} (version {installer.__version__})")
    trace.emit(f"launcher kind = {KIND!r}")
    trace.emit("offline wheelhouse = wheels/ (no network used)")

    trace.emit("\n== Two offline scheme mappings (+ partial) ==")
    for name, mapping in MAPPINGS.items():
        trace.emit(f"MAPPING {name}:")
        for scheme, target in mapping.items():
            trace.emit(f"  {scheme:8s} -> {target}")

    for mapping_name, wheels in INSTALL_SET.items():
        trace.emit(f"\n============================================================")
        trace.emit(f"INSTALL WITH MAPPING {mapping_name}")
        trace.emit(f"============================================================")
        destination = SchemeDictionaryDestination(
            scheme_dict=MAPPINGS[mapping_name],
            interpreter=PYTHON,
            script_kind=KIND,
            bytecode_optimization_levels=(),
            overwrite_existing=True,
        )
        for wheel in wheels:
            trace_wheel(trace, mapping_name, destination, wheel, install=True)

    configs = write_configs()

    trace.write(EVIDENCE_DIR / "02-mapping-trace.txt")

    (LOGS_DIR / "mappings.json").write_text(
        json.dumps({"python": PYTHON, "installer_file": installer.__file__,
                    "mappings": MAPPINGS,
                    "configs": [str(p) for p in configs]},
                   ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"\ntrace written to evidence/02-mapping-trace.txt")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
