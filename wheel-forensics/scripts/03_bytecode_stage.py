#!/usr/bin/env python3
"""Stage 2: explicit local bytecode generation with a recorded failure stage.

Every installed ``.py`` listed in the post-install RECORD is compiled with
the running interpreter via ``py_compile.compile(..., doraise=True,
optimize=0)``. Per-module results are written to a stage ledger; the
fixture's ``fdpkg/broken.py`` is expected to fail with SyntaxError exactly
once. For successful modules the script:

* copies the produced ``.pyc`` into the evidence bytecode directory;
* writes a recursive ``dis`` listing of every code object;
* re-compiles the same source to a second ``.pyc`` and compares bytes
  (full header+payload and, as a fallback, the marshalled code payload).

Exit code is 0 when the observed failure set equals ``--expect-failure``
(the controlled failure happened where planned), 2 otherwise.

Usage:
    python 03_bytecode_stage.py --root DIR --out stage-bytecode.json \
        --bytecode-dir evidence/bytecode --expect-failure fdpkg/broken.py
"""

from __future__ import annotations

import argparse
import dis
import importlib.util
import io
import json
import marshal
import py_compile
import shutil
import struct
import sys
import traceback
from datetime import datetime, timezone
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))
sys.path.insert(0, str(SCRIPT_DIR.parent.parent / "src"))

from installer.records import RecordEntry, parse_record_file  # noqa: E402
from wf_lib import (  # noqa: E402
    PYC_HEADER_SIZE,
    find_installed_record,
    parse_pyc_header,
    sha256_bytes,
    sha256_file,
    write_json,
)


def flatten_rel(rel: str) -> str:
    return rel.replace("/", "__").replace(".py", "")


def dump_disassembly(code: object) -> str:
    """Recursively disassemble a code object and its nested code constants."""
    buffer = io.StringIO()

    def walk(code_obj: object, qualname: str, depth: int) -> None:
        indent = "  " * depth
        print(f"{indent}==== code object: {qualname} "
              f"(name={code_obj.co_name!r}, filename={code_obj.co_filename!r}) ====",
              file=buffer)
        dis.dis(code_obj, file=buffer, depth=1)  # type: ignore[attr-defined]
        for const in code_obj.co_consts:  # type: ignore[attr-defined]
            if hasattr(const, "co_code"):
                walk(const, f"{qualname}.<nested:{const.co_name}>", depth + 1)

    walk(code, getattr(code, "co_qualname", code.co_name), 0)  # type: ignore[attr-defined]
    return buffer.getvalue()


def compile_one(source: Path, pyc_target: Path) -> dict[str, object]:
    """Compile one source file; return a result record (never raises)."""
    pyc_target.parent.mkdir(parents=True, exist_ok=True)
    try:
        py_compile.compile(
            str(source),
            cfile=str(pyc_target),
            doraise=True,
            optimize=0,
        )
    except py_compile.PyCompileError as exc:
        syntax = getattr(exc, "exc_value", None)
        syntax_info: dict[str, object] = {}
        if isinstance(syntax, SyntaxError):
            syntax_info = {
                "exception": "SyntaxError",
                "msg": syntax.msg,
                "filename": syntax.filename,
                "lineno": syntax.lineno,
                "offset": syntax.offset,
                "end_lineno": getattr(syntax, "end_lineno", None),
                "end_offset": getattr(syntax, "end_offset", None),
                "text": syntax.text,
            }
        return {
            "status": "failed",
            "stage": "bytecode_generate",
            "stage_detail": (
                "py_compile.compile(doraise=True, optimize=0) "
                f"for {source.relative_to(source.parents[1]) if len(source.parents) > 1 else source}"
            ),
            "error_wrapper": type(exc).__name__,
            "error_message": str(exc),
            "syntax_error": syntax_info or None,
            "traceback": traceback.format_exc(),
            "pyc_expected": str(pyc_target),
            "pyc_produced": pyc_target.exists(),
        }

    if not pyc_target.exists():
        return {
            "status": "failed",
            "stage": "bytecode_generate",
            "error_wrapper": "MissingPycAfterCompile",
            "error_message": f"py_compile returned without error but {pyc_target} is absent",
            "pyc_produced": False,
        }

    pyc_bytes = pyc_target.read_bytes()
    header = parse_pyc_header(pyc_bytes)
    try:
        code_obj = marshal.loads(pyc_bytes[PYC_HEADER_SIZE:])
        marshal_ok = True
        marshal_error = None
    except Exception as exc:  # noqa: BLE001
        code_obj = None
        marshal_ok = False
        marshal_error = repr(exc)

    dis_text = dump_disassembly(code_obj) if code_obj is not None else ""
    return {
        "status": "ok",
        "stage": "bytecode_generate",
        "pyc_path": str(pyc_target),
        "pyc_rel": str(pyc_target.relative_to(source.parents[2]))
        if _is_relative_to(pyc_target, source.parents[2])
        else pyc_target.name,
        "pyc_size": len(pyc_bytes),
        "pyc_sha256": sha256_bytes(pyc_bytes),
        "pyc_header": header,
        "marshal_load_ok": marshal_ok,
        "marshal_error": marshal_error,
        "code_qualname": getattr(code_obj, "co_qualname", None) if code_obj else None,
        "code_filename_embedded": getattr(code_obj, "co_filename", None) if code_obj else None,
        "disassembly_chars": len(dis_text),
        "_dis_text": dis_text,  # consumed by main to write the .dis.txt evidence
        "_pyc_bytes": pyc_bytes,  # consumed by main to copy the .pyc evidence
    }


def _is_relative_to(path: Path, base: Path) -> bool:
    try:
        path.relative_to(base)
        return True
    except ValueError:
        return False


def recompile_compare(source: Path, produced_pyc: Path, recheck_dir: Path, flat: str) -> dict[str, object]:
    """Independently recompile the designated source and compare bytes."""
    recheck_dir.mkdir(parents=True, exist_ok=True)
    recheck_pyc = recheck_dir / f"{flat}.recheck.cpython-{sys.version_info.major}{sys.version_info.minor}.pyc"
    try:
        py_compile.compile(str(source), cfile=str(recheck_pyc), doraise=True, optimize=0)
    except py_compile.PyCompileError as exc:
        return {"recompile_ok": False, "error": str(exc)}
    produced = produced_pyc.read_bytes()
    recompiled = recheck_pyc.read_bytes()
    payload_equal = produced[PYC_HEADER_SIZE:] == recompiled[PYC_HEADER_SIZE:]
    full_equal = produced == recompiled
    code_equal = False
    try:
        code_a = marshal.loads(produced[PYC_HEADER_SIZE:])
        code_b = marshal.loads(recompiled[PYC_HEADER_SIZE:])
        code_equal = marshal.dumps(code_a) == marshal.dumps(code_b)
    except Exception as exc:  # noqa: BLE001
        code_equal = False
    return {
        "recompile_ok": True,
        "recheck_pyc": str(recheck_pyc),
        "full_pyc_byte_identical": full_equal,
        "marshal_payload_byte_identical": payload_equal,
        "marshalled_code_object_identical": code_equal,
        "produced_pyc_sha256": sha256_bytes(produced),
        "recompiled_pyc_sha256": sha256_bytes(recompiled),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--record", type=Path, default=None)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--bytecode-dir", required=True, type=Path)
    parser.add_argument("--recheck-dir", type=Path, default=None)
    parser.add_argument("--expect-failure", default="fdpkg/broken.py")
    args = parser.parse_args()

    root: Path = args.root.resolve()
    record_path = args.record.resolve() if args.record else find_installed_record(root)
    if not record_path.exists():
        raise SystemExit(f"installed RECORD not found: {record_path}")
    bytecode_dir: Path = args.bytecode_dir
    dis_dir = bytecode_dir / "dis"
    recheck_dir: Path = args.recheck_dir or (bytecode_dir / "recheck")
    dis_dir.mkdir(parents=True, exist_ok=True)

    rows = list(parse_record_file(record_path.read_text(encoding="utf-8").splitlines()))
    py_rels = [
        RecordEntry.from_elements(*row).path
        for row in rows
        if RecordEntry.from_elements(*row).path.endswith(".py")
    ]

    modules: list[dict[str, object]] = []
    for rel in py_rels:
        source = root / rel
        if not source.exists():
            modules.append(
                {
                    "source_rel": rel,
                    "status": "missing_source",
                    "stage": "bytecode_generate",
                    "error_message": f"RECORD lists {rel} but the source file is absent",
                }
            )
            continue
        pyc_target = Path(importlib.util.cache_from_source(str(source)))
        result = compile_one(source, pyc_target)
        result["source_rel"] = rel
        result["source_path"] = str(source)
        result["source_sha256"] = sha256_file(source)
        result["source_size"] = source.stat().st_size

        flat = flatten_rel(rel)
        if result["status"] == "ok":
            pyc_bytes = result.pop("_pyc_bytes")  # type: ignore[arg-type]
            dis_text = result.pop("_dis_text")  # type: ignore[arg-type]
            evidence_pyc = bytecode_dir / f"{flat}.pyc"
            evidence_pyc.write_bytes(pyc_bytes)
            (dis_dir / f"{flat}.dis.txt").write_text(dis_text, encoding="utf-8")
            result["evidence_pyc_copy"] = str(evidence_pyc)
            result["evidence_disassembly"] = str(dis_dir / f"{flat}.dis.txt")
            result["offline_recompile_check"] = recompile_compare(
                source, pyc_target, recheck_dir, flat
            )
        else:
            result.pop("_dis_text", None)
            result.pop("_pyc_bytes", None)
        modules.append(result)

    failed_rels = [m["source_rel"] for m in modules if m.get("status") == "failed"]
    expected = args.expect_failure
    controlled_ok = failed_rels == [expected]

    stage_doc = {
        "stage_id": "02_local_bytecode_generation",
        "started_utc": datetime.now(timezone.utc).isoformat(),
        "stage_name": "bytecode_generate",
        "interpreter": {
            "python_version": sys.version.split()[0],
            "executable": sys.executable,
            "magic_hex": importlib.util.MAGIC_NUMBER.hex(),
            "cache_tag": sys.implementation.cache_tag,
            "optimize": 0,
            "compiler": "py_compile.compile(doraise=True)",
        },
        "installed_record": str(record_path),
        "install_root": str(root),
        "modules_total": len(py_rels),
        "succeeded": sum(1 for m in modules if m.get("status") == "ok"),
        "failed": len(failed_rels),
        "expected_single_failure": expected,
        "observed_failure_rels": failed_rels,
        "controlled_failure_as_planned": controlled_ok,
        "failure_stage_preserved": (
            "Each failed module records stage=bytecode_generate with the exact "
            "PyCompileError/SyntaxError (type, message, file, line, offset, text)."
        ),
        "modules": modules,
    }
    write_json(args.out, stage_doc)

    print(f"[03] bytecode stage: {stage_doc['succeeded']} ok, {stage_doc['failed']} failed")
    for module in modules:
        if module.get("status") == "ok":
            check = module.get("offline_recompile_check", {})
            print(
                f"  OK   {module['source_rel']:24s} -> {Path(str(module['pyc_path'])).name} "
                f"| full-pyc recompile identical={check.get('full_pyc_byte_identical')}"
            )
        else:
            se = module.get("syntax_error") or {}
            print(
                f"  FAIL {module['source_rel']:24s} @ stage={module.get('stage')} "
                f"{se.get('exception', module.get('error_wrapper'))}: "
                f"{se.get('msg', module.get('error_message'))}"
            )
    print(f"[03] stage ledger -> {args.out}")
    if not controlled_ok:
        print(
            f"[03] CONTROLLED FAILURE MISMATCH: expected only {expected!r}, "
            f"observed {failed_rels!r}",
            file=sys.stderr,
        )
        return 2
    print(f"[03] controlled failure confirmed exactly at {expected}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
