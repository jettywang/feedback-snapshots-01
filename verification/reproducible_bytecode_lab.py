#!/usr/bin/env python3
"""Acceptance scenario for optional reproducible bytecode compilation.

This is the end-to-end check described in the task:

1. Build one small wheel containing source files routed to both ``purelib``
   and ``platlib``.
2. Install it with ``SchemeDictionaryDestination(reproducible_bytecode=True)``
   into two different staging ``destdir`` roots, using one shared deployment
   scheme mapping, at two optimization levels.
3. Give the staged sources different mtimes and recompile through the
   destination. Read the actual ``.pyc`` files: compare whole-artifact
   digests, hash invalidation flags and the embedded code-object filenames.
4. Import the modules from both staged trees in fresh interpreters.
5. Change one source item (a second wheel version), install into a third
   root, and confirm only that module's artifacts change while the other
   modules stay byte-identical.
6. Mutate one installed source in place and confirm import-time hash
   invalidation picks up the change.
7. Confirm the default (non-reproducible) install still emits timestamp
   bytecode, keeps the RECORD contract, and that a destdir-less install
   behaves normally.

The script writes a JSON receipt next to this file (``receipts/``) and exits
non-zero if any check fails. It only relies on the standard library and the
``installer`` package from the repository checkout.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import marshal
import os
import struct
import subprocess
import sys
import tempfile
import textwrap
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src"
if SRC_ROOT.is_dir() and str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from installer import install as installer_install  # noqa: E402
from installer.destinations import SchemeDictionaryDestination  # noqa: E402
from installer.records import RecordEntry  # noqa: E402
from installer.sources import WheelFile  # noqa: E402

LEVELS = (0, 1)
WHEEL_FILENAME = "repdemo-1.0.0-py3-none-any.whl"

PURE_INIT = textwrap.dedent('''\
    """repdemo package (purelib)."""

    PACKAGE = "repdemo"
''')

PURE_MOD_V1 = textwrap.dedent('''\
    """Purelib module with an assert (optimization-level sensitive)."""

    PURE_VALUE = "pure-v1"

    def pure_label() -> str:
        assert PURE_VALUE == "pure-v1"
        return PURE_VALUE
''')

PURE_MOD_V2 = textwrap.dedent('''\
    """Purelib module, one source item changed."""

    PURE_VALUE = "pure-v2-changed"

    def pure_label() -> str:
        assert PURE_VALUE == "pure-v2-changed"
        return PURE_VALUE
''')

PLAT_INIT = textwrap.dedent('''\
    """platpkg package (platlib)."""

    PACKAGE = "platpkg"
''')

PLAT_MOD = textwrap.dedent('''\
    """Platlib module."""

    PLAT_VALUE = "plat-v1"

    def plat_label() -> str:
        return PLAT_VALUE
''')

MODULES: tuple[tuple[str, str], ...] = (
    ("purelib", "repdemo/__init__.py"),
    ("purelib", "repdemo/puremod.py"),
    ("platlib", "platpkg/__init__.py"),
    ("platlib", "platpkg/platmod.py"),
)

IMPORT_PROBE = textwrap.dedent("""\
    import importlib
    import sys

    for name in sys.argv[1:]:
        module = importlib.import_module(name)
        value = getattr(module, "PURE_VALUE", None)
        if value is None:
            value = getattr(module, "PLAT_VALUE", None)
        print(f"{name}|{value}|{module.__file__}")
""")


@dataclass
class Report:
    checks: list[dict[str, object]] = field(default_factory=list)
    failures: int = 0

    def check(self, name: str, condition: bool, detail: str = "") -> bool:
        passed = bool(condition)
        self.checks.append({"name": name, "passed": passed, "detail": detail})
        status = "PASS" if passed else "FAIL"
        print(f"[{status}] {name}" + (f" -- {detail}" if detail and not passed else ""))
        if not passed:
            self.failures += 1
        return passed


def record_row(arcname: str, data: bytes) -> str:
    digest = (
        base64.urlsafe_b64encode(hashlib.sha256(data).digest())
        .decode("ascii")
        .rstrip("=")
    )
    return f"{arcname},sha256={digest},{len(data)}\n"


def build_wheel(path: Path, pure_module: str = PURE_MOD_V1) -> Path:
    dist_info = "repdemo-1.0.0.dist-info"
    data_dir = "repdemo-1.0.0.data"
    files = {
        "repdemo/__init__.py": PURE_INIT.encode(),
        "repdemo/puremod.py": pure_module.encode(),
        f"{data_dir}/platlib/platpkg/__init__.py": PLAT_INIT.encode(),
        f"{data_dir}/platlib/platpkg/platmod.py": PLAT_MOD.encode(),
        f"{dist_info}/WHEEL": (
            b"Wheel-Version: 1.0\n"
            b"Generator: reproducible-bytecode-lab\n"
            b"Root-Is-Purelib: true\n"
            b"Tag: py3-none-any\n"
        ),
        f"{dist_info}/METADATA": (
            b"Metadata-Version: 2.1\nName: repdemo\nVersion: 1.0.0\n"
        ),
    }
    record = "".join(record_row(name, data) for name, data in files.items())
    record += f"{dist_info}/RECORD,,\n"
    files[f"{dist_info}/RECORD"] = record.encode()
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    return path


def layout(workdir: Path) -> dict[str, str]:
    formal = workdir / "formal-deploy"
    return {
        "purelib": str(formal / "lib" / "python3.12" / "site-packages"),
        "platlib": str(formal / "lib" / "python3.12" / "plat-packages"),
        "headers": str(formal / "include"),
        "scripts": str(formal / "bin"),
        "data": str(formal / "share"),
    }


def make_destination(
    scheme_dict: dict[str, str], destdir: Path, *, reproducible: bool, levels=LEVELS
) -> SchemeDictionaryDestination:
    return SchemeDictionaryDestination(
        scheme_dict=scheme_dict,
        interpreter=sys.executable,
        script_kind="posix",
        bytecode_optimization_levels=tuple(levels),
        destdir=str(destdir),
        reproducible_bytecode=reproducible,
    )


def install(wheel: Path, destination: SchemeDictionaryDestination) -> None:
    with WheelFile.open(wheel) as source:
        installer_install(
            source=source, destination=destination, additional_metadata={}
        )


def staged_scheme_dir(destination: SchemeDictionaryDestination, scheme: str) -> Path:
    return Path(destination._path_with_destdir(scheme, ""))


def pyc_for(
    destination: SchemeDictionaryDestination, scheme: str, relative: str, level: int
) -> Path:
    source = staged_scheme_dir(destination, scheme) / relative
    optimization = "" if level == 0 else str(level)
    return Path(
        importlib.util.cache_from_source(str(source), optimization=optimization)
    )


def read_pyc(path: Path) -> tuple[str, int, str]:
    data = path.read_bytes()
    if data[:4] != importlib.util.MAGIC_NUMBER:
        raise AssertionError(f"bad magic in {path}")
    flags = struct.unpack("<I", data[4:8])[0]
    code = marshal.loads(data[16:])
    return hashlib.sha256(data).hexdigest(), flags, code.co_filename


def import_probe(
    site_dirs: list[Path], modules: list[str]
) -> dict[str, tuple[str, str]]:
    env = os.environ.copy()
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = os.pathsep.join(
        [str(directory) for directory in site_dirs] + ([existing] if existing else [])
    )
    proc = subprocess.run(
        [sys.executable, "-c", IMPORT_PROBE, *modules],
        capture_output=True,
        text=True,
        env=env,
    )
    if proc.returncode != 0:
        raise AssertionError(f"import probe failed: {proc.stderr}")
    result: dict[str, tuple[str, str]] = {}
    for line in proc.stdout.strip().splitlines():
        name, value, module_file = line.split("|", 2)
        result[name] = (value, module_file)
    return result


def main() -> int:
    workdir = Path(
        os.environ.get("REPRO_LAB_WORKDIR")
        or tempfile.mkdtemp(
            prefix="repro-bytecode-lab-", dir=os.environ.get("TMPDIR") or None
        )
    )
    workdir.mkdir(parents=True, exist_ok=True)
    report = Report()
    print(f"workdir: {workdir}")
    print(f"python: {sys.version.split()[0]} ({sys.executable})")
    try:
        import installer

        print(
            f"installer: {getattr(installer, '__version__', '?')} at {Path(installer.__file__).parent}"
        )
    except Exception as exc:  # pragma: no cover - diagnostic
        print(f"installer import failed: {exc}")

    schemes = layout(workdir)
    wheel_v1 = build_wheel(workdir / "wheel-v1" / WHEEL_FILENAME)
    wheel_v2 = build_wheel(
        workdir / "wheel-v2" / WHEEL_FILENAME, pure_module=PURE_MOD_V2
    )

    root_a = workdir / "stage-a"
    root_b = workdir / "stage-b"
    root_c = workdir / "stage-c-changed"
    dest_a = make_destination(schemes, root_a, reproducible=True)
    dest_b = make_destination(schemes, root_b, reproducible=True)
    dest_c = make_destination(schemes, root_c, reproducible=True)

    print("\n== install v1 into two staging roots (reproducible, levels 0,1) ==")
    install(wheel_v1, dest_a)
    install(wheel_v1, dest_b)

    # Different source mtimes on the two machines; recompile via the destination.
    for destination, mtime in ((dest_a, 1_700_000_000), (dest_b, 1_750_000_000)):
        for scheme, relative in MODULES:
            source = staged_scheme_dir(destination, scheme) / relative
            os.utime(source, (mtime, mtime))
        for scheme, relative in MODULES:
            destination._compile_bytecode(scheme, RecordEntry(relative, None, None))

    print("\n== compare actual bytecode across roots ==")
    all_equal = True
    all_hash = True
    all_formal = True
    no_leak = True
    for scheme, relative in MODULES:
        formal_name = str(Path(schemes[scheme]) / relative)
        for level in LEVELS:
            pyc_a = pyc_for(dest_a, scheme, relative, level)
            pyc_b = pyc_for(dest_b, scheme, relative, level)
            ok_files = pyc_a.is_file() and pyc_b.is_file()
            if not report.check(
                f"pyc exists {scheme}/{relative} level={level}",
                ok_files,
                f"{pyc_a} / {pyc_b}",
            ):
                all_equal = False
                continue
            digest_a, flags_a, fn_a = read_pyc(pyc_a)
            digest_b, flags_b, fn_b = read_pyc(pyc_b)
            identical = pyc_a.read_bytes() == pyc_b.read_bytes()
            all_equal &= identical
            report.check(
                f"identical digest {Path(relative).name} L{level}",
                identical and digest_a == digest_b,
                f"{digest_a[:16]} vs {digest_b[:16]}",
            )
            hash_based = bool(flags_a & 0b1) and bool(flags_b & 0b1)
            all_hash &= hash_based
            report.check(
                f"hash invalidation flags {Path(relative).name} L{level}",
                hash_based,
                f"flags A={flags_a} B={flags_b}",
            )
            formal = fn_a == formal_name == fn_b
            all_formal &= formal
            report.check(
                f"embedded formal path {Path(relative).name} L{level}",
                formal,
                f"{fn_a}",
            )
            leak = (
                str(root_a) in fn_a
                or str(root_b) in fn_b
                or "stage-a" in fn_b
                or "stage-b" in fn_a
            )
            no_leak &= not leak
            report.check(
                f"no staging path leak {Path(relative).name} L{level}",
                not leak,
                f"{fn_a} / {fn_b}",
            )

    level_differs = (
        pyc_for(dest_a, "purelib", "repdemo/puremod.py", 0).read_bytes()
        != pyc_for(dest_a, "purelib", "repdemo/puremod.py", 1).read_bytes()
    )
    report.check("optimization level changes artifact (assert module)", level_differs)

    print("\n== import behaviour from staged trees ==")
    site_a = [
        staged_scheme_dir(dest_a, "purelib"),
        staged_scheme_dir(dest_a, "platlib"),
    ]
    site_b = [
        staged_scheme_dir(dest_b, "purelib"),
        staged_scheme_dir(dest_b, "platlib"),
    ]
    imported_a = import_probe(site_a, ["repdemo.puremod", "platpkg.platmod"])
    imported_b = import_probe(site_b, ["repdemo.puremod", "platpkg.platmod"])
    report.check(
        "import root A pure value",
        imported_a["repdemo.puremod"][0] == "pure-v1",
        str(imported_a["repdemo.puremod"]),
    )
    report.check(
        "import root A plat value",
        imported_a["platpkg.platmod"][0] == "plat-v1",
        str(imported_a["platpkg.platmod"]),
    )
    report.check(
        "import root B pure value",
        imported_b["repdemo.puremod"][0] == "pure-v1",
        str(imported_b["repdemo.puremod"]),
    )
    report.check(
        "import root B plat value",
        imported_b["platpkg.platmod"][0] == "plat-v1",
        str(imported_b["platpkg.platmod"]),
    )
    report.check(
        "import A loads from staged root",
        Path(imported_a["repdemo.puremod"][1]).is_relative_to(root_a),
        imported_a["repdemo.puremod"][1],
    )

    print("\n== change one source item (wheel v2 -> third root) ==")
    install(wheel_v2, dest_c)
    changed = ("purelib", "repdemo/puremod.py")
    for scheme, relative in MODULES:
        for level in LEVELS:
            pyc_v1 = pyc_for(dest_a, scheme, relative, level)
            pyc_v2 = pyc_for(dest_c, scheme, relative, level)
            differs = pyc_v1.read_bytes() != pyc_v2.read_bytes()
            expected_change = (scheme, relative) == changed
            report.check(
                f"mutation {'changes' if expected_change else 'keeps'} "
                f"{Path(relative).name} L{level}",
                differs == expected_change,
            )
    imported_c = import_probe(
        [staged_scheme_dir(dest_c, "purelib"), staged_scheme_dir(dest_c, "platlib")],
        ["repdemo.puremod", "platpkg.platmod"],
    )
    report.check(
        "v2 import pure changed",
        imported_c["repdemo.puremod"][0] == "pure-v2-changed",
        str(imported_c["repdemo.puremod"]),
    )
    report.check(
        "v2 import plat unchanged",
        imported_c["platpkg.platmod"][0] == "plat-v1",
        str(imported_c["platpkg.platmod"]),
    )

    print("\n== import-time invalidation after in-place source edit ==")
    mutated = staged_scheme_dir(dest_a, "purelib") / "repdemo" / "puremod.py"
    mutated.write_text(PURE_MOD_V2, encoding="utf-8")
    reimported = import_probe(site_a, ["repdemo.puremod"])
    report.check(
        "checked-hash pyc invalidated by source content change",
        reimported["repdemo.puremod"][0] == "pure-v2-changed",
        str(reimported["repdemo.puremod"]),
    )

    print("\n== default install path and RECORD contract ==")
    dest_normal = make_destination(
        schemes, workdir / "stage-normal", reproducible=False
    )
    install(wheel_v1, dest_normal)
    timestamp_ok = True
    for scheme, relative in MODULES:
        for level in LEVELS:
            _, flags, _ = read_pyc(pyc_for(dest_normal, scheme, relative, level))
            timestamp_ok &= not (flags & 0b1)
    report.check("default mode emits timestamp pyc headers", timestamp_ok)

    records = list((workdir / "stage-normal").rglob("RECORD"))
    record_text = records[0].read_text() if records else ""
    report.check(
        "RECORD written exactly once", len(records) == 1, f"{len(records)} RECORDs"
    )
    report.check("RECORD has no bytecode rows", ".pyc" not in record_text)
    report.check("RECORD lists pure module", "repdemo/puremod.py" in record_text)
    report.check("RECORD lists plat module", "platpkg/platmod.py" in record_text)

    plain_root = workdir / "plain-install"
    plain_schemes = {
        "purelib": str(plain_root / "site-packages"),
        "platlib": str(plain_root / "plat-packages"),
        "headers": str(plain_root / "include"),
        "scripts": str(plain_root / "bin"),
        "data": str(plain_root / "share"),
    }
    plain_dest = SchemeDictionaryDestination(
        scheme_dict=plain_schemes,
        interpreter=sys.executable,
        script_kind="posix",
        bytecode_optimization_levels=list(LEVELS),
        destdir=None,
        reproducible_bytecode=False,
    )
    install(wheel_v1, plain_dest)
    plain_source = Path(plain_schemes["purelib"]) / "repdemo" / "puremod.py"
    plain_pyc = Path(
        importlib.util.cache_from_source(str(plain_source), optimization="")
    )
    plain_reading = read_pyc(plain_pyc) if plain_pyc.is_file() else None
    report.check(
        "plain install writes source and pyc",
        plain_source.is_file() and plain_pyc.is_file(),
    )
    report.check(
        "plain pyc embeds real scheme path",
        plain_reading is not None and plain_reading[2] == str(plain_source),
        plain_reading[2] if plain_reading else "missing pyc",
    )
    plain_import = import_probe(
        [Path(plain_schemes["purelib"]), Path(plain_schemes["platlib"])],
        ["repdemo.puremod", "platpkg.platmod"],
    )
    report.check(
        "plain install imports",
        plain_import["repdemo.puremod"][0] == "pure-v1"
        and plain_import["platpkg.platmod"][0] == "plat-v1",
        str(plain_import),
    )

    print("\n== CLI entry point with --reproducible-bytecode ==")
    cli_root = workdir / "cli-stage"
    env = os.environ.copy()
    env["PYTHONPATH"] = str(SRC_ROOT) + (
        os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else ""
    )
    cli = subprocess.run(
        [
            sys.executable,
            "-m",
            "installer",
            str(wheel_v1),
            "-d",
            str(cli_root),
            "--reproducible-bytecode",
        ],
        capture_output=True,
        text=True,
        env=env,
        cwd=str(REPO_ROOT),
    )
    cli_pycs = list(cli_root.rglob("*.pyc")) if cli.returncode == 0 else []
    cli_hash = all(
        (struct.unpack("<I", p.read_bytes()[4:8])[0] & 0b1) for p in cli_pycs
    )
    cli_no_leak = all(
        str(cli_root) not in marshal.loads(p.read_bytes()[16:]).co_filename
        for p in cli_pycs
    )
    report.check(
        "CLI --reproducible-bytecode succeeds with hash pycs",
        cli.returncode == 0 and bool(cli_pycs) and cli_hash and cli_no_leak,
        cli.stderr[-400:],
    )

    verdict = "PASS" if report.failures == 0 else "FAIL"
    receipt = {
        "verdict": verdict,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "python": sys.version.split()[0],
        "executable": sys.executable,
        "repo_root": str(REPO_ROOT),
        "workdir": str(workdir),
        "levels": list(LEVELS),
        "total_checks": len(report.checks),
        "passed_checks": len(report.checks) - report.failures,
        "failed_checks": report.failures,
        "checks": report.checks,
    }
    receipt_dir = REPO_ROOT / "verification" / "receipts"
    receipt_dir.mkdir(parents=True, exist_ok=True)
    receipt_path = receipt_dir / "reproducible-bytecode.json"
    receipt_path.write_text(
        json.dumps(receipt, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    workdir_receipt = workdir / "receipt.json"
    workdir_receipt.write_text(
        json.dumps(receipt, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )

    print(f"\nreceipt: {receipt_path}")
    print(f"workdir receipt: {workdir_receipt}")
    print(
        f"VERDICT: {verdict} ({len(report.checks) - report.failures}/{len(report.checks)} checks passed)"
    )
    return 0 if report.failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
