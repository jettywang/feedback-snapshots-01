#!/usr/bin/env python3
"""Upper-layer release gate adapter for the shipped ``pipenv check --scan`` entry.

Why this exists
---------------
The Pipenv scan entry (``pipenv/routines/scan.py:do_scan``) ends with
``sys.exit(exit_code)`` where ``exit_code`` is the Safety subprocess return
code.  It therefore gives the CI gate exactly one bit, and in two edge cases
that bit is misleading:

1. ``Pipfile.lock`` missing -> ``do_scan`` returns implicitly at
   ``pipenv/routines/scan.py`` (``if not project.lockfile.exists: return``),
   so the entry exits 0 *without running the scanner*.  A missing ``Pipfile``
   instead surfaces as an uncaught ``FileNotFoundError`` (exit 1 + traceback).
2. Safety can exit 0 while returning only partial records (truncated JSON,
   a report that only lists affected packages, or an inventory that omits
   locked packages).  The entry neither reconciles records against the known
   dependency scope nor judges coverage.

This adapter wraps the *unchanged* entry, preserves the tool's own status
(entry/tool exit code, stderr, ``report_meta``), independently builds the
known scope from ``Pipfile.lock``, normalises findings across the legacy
``safety check`` and ``safety scan`` JSON shapes, reconciles the reported
scanned inventory against the known scope, and emits one verdict with two
independent axes:

* ``findings``  - affected entries present / absent / unknown
* ``coverage``  - complete / partial / unprovable / not_run

Both facts are carried as separate fields and as stable reason codes, so the
automation upper layer can recognise ``FINDINGS_PRESENT`` and
``COVERAGE_PARTIAL`` (or ``COVERAGE_UNPROVABLE``) at the same time.

Stdlib only.  Exit codes of this adapter: 0 = gate pass, 1 = gate block
(``--policy strict``), 2 = adapter usage/runtime error.  Under
``--policy advisory`` the adapter always exits 0 and only writes the verdict.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

SCHEMA = "pipenv-scan-gate/1"

# Stable reason codes consumed by the CI upper layer / decision table.
R_MANIFEST_PIPFILE_MISSING = "MANIFEST_PIPFILE_MISSING"
R_MANIFEST_LOCKFILE_MISSING = "MANIFEST_LOCKFILE_MISSING"
R_LOCKFILE_UNREADABLE = "LOCKFILE_UNREADABLE"
R_ENTRY_CRASHED = "ENTRY_CRASHED"
R_SCAN_NOT_INVOKED = "SCAN_NOT_INVOKED"
R_SAFETY_INSTALL_DECLINED = "SAFETY_INSTALL_DECLINED"
R_TOOL_NONZERO_EXIT = "TOOL_NONZERO_EXIT"
R_REPORT_MISSING = "REPORT_MISSING"
R_REPORT_UNPARSEABLE = "REPORT_UNPARSEABLE"
R_REPORT_SCHEMA_UNKNOWN = "REPORT_SCHEMA_UNKNOWN"
R_FINDINGS_PRESENT = "FINDINGS_PRESENT"
R_FINDING_OUTSIDE_SCOPE = "FINDING_OUTSIDE_KNOWN_SCOPE"
R_RECORDS_PARTIAL = "REPORT_RECORDS_PARTIAL"
R_COVERAGE_PARTIAL = "COVERAGE_PARTIAL"
R_COVERAGE_UNPROVABLE = "COVERAGE_UNPROVABLE"
R_SCOPE_COMPLETE_CLEAN = "SCOPE_COMPLETE_CLEAN"

BLOCK_REASONS = {
    R_MANIFEST_PIPFILE_MISSING,
    R_MANIFEST_LOCKFILE_MISSING,
    R_LOCKFILE_UNREADABLE,
    R_ENTRY_CRASHED,
    R_SCAN_NOT_INVOKED,
    R_SAFETY_INSTALL_DECLINED,
    R_TOOL_NONZERO_EXIT,
    R_REPORT_MISSING,
    R_REPORT_UNPARSEABLE,
    R_REPORT_SCHEMA_UNKNOWN,
    R_FINDINGS_PRESENT,
    R_FINDING_OUTSIDE_SCOPE,
    R_RECORDS_PARTIAL,
    R_COVERAGE_PARTIAL,
    R_COVERAGE_UNPROVABLE,
}

_NAME_RE = re.compile(r"[-_.]+")


def canonical_name(name: str) -> str:
    """PEP 503 normalisation for package-name comparison."""
    return _NAME_RE.sub("-", name).lower()


def now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat()


# ---------------------------------------------------------------------------
# Known dependency scope (the "确知的依赖范围"), independent of the scanner.
# ---------------------------------------------------------------------------


def read_known_scope(project_dir: Path) -> dict[str, Any]:
    """Build the authoritative known scope from the project manifests.

    ``Pipfile.lock`` is the same resolved scope ``pipenv requirements`` turns
    into the temporary file that the scan routine computes (but, in scan mode,
    never passes to Safety - see docs/scan-gate-integration.md).
    """
    pipfile = project_dir / "Pipfile"
    lockfile = project_dir / "Pipfile.lock"

    if not pipfile.is_file():
        return {"status": "missing_pipfile", "source": "Pipfile.lock", "packages": []}
    if not lockfile.is_file():
        return {"status": "missing_lockfile", "source": "Pipfile.lock", "packages": []}

    try:
        data = json.loads(lockfile.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {
            "status": "unreadable",
            "source": "Pipfile.lock",
            "error": f"{type(exc).__name__}: {exc}",
            "packages": [],
        }

    packages: list[dict[str, str]] = []
    seen: set[str] = set()
    for section, entries in data.items():
        if section.startswith("_") or not isinstance(entries, dict):
            continue
        for raw_name, meta in entries.items():
            canon = canonical_name(raw_name)
            if canon in seen:
                continue
            seen.add(canon)
            version = "*"
            if isinstance(meta, dict):
                version = str(meta.get("version", "*") or "*").lstrip("=")
            packages.append({"name": raw_name, "canonical": canon, "version": version})

    packages.sort(key=lambda item: item["canonical"])
    return {
        "status": "known",
        "source": "Pipfile.lock",
        "lockfile": str(lockfile),
        "pipfile": str(pipfile),
        "packages": packages,
        "known_names": sorted(item["canonical"] for item in packages),
    }


# ---------------------------------------------------------------------------
# Report extraction / normalisation (tolerant of the two Safety JSON shapes).
# ---------------------------------------------------------------------------


def extract_json_blob(text: str) -> tuple[dict[str, Any] | None, str | None]:
    """Extract the scanner JSON object from stdout that may carry Pipenv lines.

    In non-quiet mode ``do_scan`` writes Safety's raw stdout after Pipenv's
    own console lines (PEP 508 / temp-file notices).  ``--output json`` makes
    the Safety payload a JSON document which is the *last* complete object in
    the stream.  A naive "first ``{`` that decodes" would accept a complete
    nested object (e.g. ``report_meta``) inside a truncated outer report, so
    we only accept a decode whose remaining trailing text is blank.
    """
    if not text:
        return None, "empty stdout"
    try:
        obj = json.loads(text)
        if isinstance(obj, dict):
            return obj, None
        return None, "top-level JSON is not an object"
    except json.JSONDecodeError:
        pass

    decoder = json.JSONDecoder()
    candidates: list[tuple[int, dict[str, Any]]] = []
    for index, char in enumerate(text):
        if char != "{":
            continue
        try:
            obj, end = decoder.raw_decode(text[index:])
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and not text[index + end :].strip():
            candidates.append((index, obj))
    if candidates:
        candidates.sort(key=lambda item: item[0])
        return candidates[0][1], None
    return None, "no complete JSON object spanning to end of stdout"


def _records_from_list(items: Any) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    if not isinstance(items, list):
        return records
    for item in items:
        if not isinstance(item, dict):
            continue
        package = item.get("package_name") or item.get("package") or item.get("name")
        if not package:
            continue
        records.append(
            {
                "id": item.get("vulnerability_id") or item.get("id"),
                "cve": item.get("cve"),
                "package": package,
                "package_canonical": canonical_name(str(package)),
                "version": item.get("analyzed_version") or item.get("version"),
                "spec": item.get("vulnerable_spec") or item.get("specifier"),
                "url": item.get("more_info_url"),
                "advisory": item.get("advisory"),
            }
        )
    return records


def extract_findings(report: dict[str, Any]) -> list[dict[str, Any]]:
    candidates: list[Any] = []
    if isinstance(report.get("vulnerabilities"), list):
        candidates.append(report["vulnerabilities"])
    scan_results = report.get("scan_results")
    if isinstance(scan_results, dict) and isinstance(scan_results.get("vulnerabilities"), list):
        candidates.append(scan_results["vulnerabilities"])
    records: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for items in candidates:
        for record in _records_from_list(items):
            key = (str(record["id"]), record["package_canonical"])
            if key in seen:
                continue
            seen.add(key)
            records.append(record)
    return records


def extract_scanned_inventory(report: dict[str, Any]) -> tuple[set[str] | None, str]:
    """Return the set of packages the report says it scanned.

    Returns ``(None, basis)`` when the report shape does not enumerate the
    analysed dependency set (the legacy ``safety check --json`` shape only
    lists *vulnerable* packages) — coverage is then unprovable.
    """
    lists: list[tuple[Any, str]] = []
    scan_results = report.get("scan_results")
    if isinstance(scan_results, dict):
        lists.append((scan_results.get("dependencies"), "scan_results.dependencies"))
        lists.append((scan_results.get("scanned_dependencies"), "scan_results.scanned_dependencies"))
    for key in ("dependencies", "scanned_dependencies", "scanned_packages", "packages"):
        lists.append((report.get(key), f"report.{key}"))
    meta = report.get("report_meta")
    if isinstance(meta, dict):
        for key in ("scanned", "scanned_packages_list", "scanned_dependencies"):
            lists.append((meta.get(key), f"report_meta.{key}"))

    for items, basis in lists:
        if isinstance(items, list) and items:
            names: set[str] = set()
            for item in items:
                if isinstance(item, str):
                    names.add(canonical_name(item))
                elif isinstance(item, dict):
                    name = item.get("name") or item.get("package_name") or item.get("package")
                    if name:
                        names.add(canonical_name(str(name)))
            if names:
                return names, basis
    return None, "report does not enumerate scanned dependencies"


def _tail(text: str, limit: int = 4000) -> str:
    if not text:
        return ""
    return text[-limit:]


def _stdout_looks_like_report(stdout: str) -> bool:
    """True when stdout carries a scanner JSON payload that failed extraction."""
    stripped = stdout.lstrip()
    if stripped.startswith("{"):
        return True
    return any(
        marker in stdout
        for marker in ('"report_meta"', '"vulnerabilities"', '"scan_results"')
    )


def detect_short_circuit(stdout: str, stderr: str) -> list[str]:
    """Recognise the entry's pre-scan / skip return paths from their text."""
    combined = f"{stdout}\n{stderr}"
    markers = [
        ("Vulnerability scanning skipped", R_SAFETY_INSTALL_DECLINED),
        ("Vulnerability scanning aborted", R_SCAN_NOT_INVOKED),
        ("Safety installation was reported successful but module not found", R_SCAN_NOT_INVOKED),
    ]
    return [code for marker, code in markers if marker in combined]


# ---------------------------------------------------------------------------
# Verdict classification (the executable form of the decision table).
# ---------------------------------------------------------------------------


def classify(
    *,
    project_dir: Path,
    argv: list[str],
    returncode: int,
    stdout: str,
    stderr: str,
) -> dict[str, Any]:
    scope = read_known_scope(project_dir)
    report, parse_error = extract_json_blob(stdout)

    meta = report.get("report_meta") if isinstance(report, dict) else None
    meta_count = meta.get("vulnerabilities_found") if isinstance(meta, dict) else None

    findings = extract_findings(report) if report is not None else []
    record_count = len(findings)
    counts_consistent = not (
        isinstance(meta_count, int) and meta_count > record_count
    )

    known_names = set(scope.get("known_names") or [])
    for record in findings:
        record["in_known_scope"] = (not known_names) or record["package_canonical"] in known_names

    reasons: list[str] = []
    coverage: dict[str, Any] = {
        "status": "unprovable",
        "basis": "none",
        "scanned_names": [],
        "missing_names": [],
        "extra_names": [],
        "reasons": [],
    }

    # ── Scope / manifest axis ──────────────────────────────────────────────
    if scope["status"] == "missing_pipfile":
        reasons.append(R_MANIFEST_PIPFILE_MISSING)
        reasons.append(R_SCAN_NOT_INVOKED)
        coverage["status"] = "not_run"
        coverage["reasons"].append("Pipfile absent; the entry fails before scanning")
    elif scope["status"] == "missing_lockfile":
        reasons.append(R_MANIFEST_LOCKFILE_MISSING)
        reasons.append(R_SCAN_NOT_INVOKED)
        coverage["status"] = "not_run"
        coverage["reasons"].append(
            "Pipfile.lock absent; do_scan returns at scan.py lockfile guard"
        )
    elif scope["status"] == "unreadable":
        reasons.append(R_LOCKFILE_UNREADABLE)
        coverage["status"] = "not_run"
        coverage["reasons"].append(scope.get("error", "lockfile unreadable"))

    # ── Tool / entry status axis (tool's own state is preserved verbatim) ──
    tool_status: dict[str, Any] = {
        "entry_exit_code": returncode,
        "exit_code_source": "pipenv-entry",
        "tool_exit_code": returncode if report is not None else None,
        "note": (
            "When a JSON report is present the scan ran and scan.py propagated "
            "Safety's return code with sys.exit(exit_code). With no report the "
            "entry may have short-circuited or crashed; tool_exit_code is unknown."
        ),
        "stderr_tail": _tail(stderr),
        "report_meta": meta if isinstance(meta, dict) else None,
        "report_parse_ok": report is not None,
        "report_parse_error": parse_error,
    }

    if "Traceback (most recent call last)" in stderr:
        reasons.append(R_ENTRY_CRASHED)

    short_circuit = detect_short_circuit(stdout, stderr)
    reasons.extend(short_circuit)

    if report is None:
        if _stdout_looks_like_report(stdout):
            reasons.append(R_REPORT_UNPARSEABLE)
        else:
            reasons.append(R_REPORT_MISSING)
        if returncode != 0 and R_ENTRY_CRASHED not in reasons:
            # A non-zero entry code with no report is most likely the scanner
            # process failing; keep the code as the tool's preserved status.
            reasons.append(R_TOOL_NONZERO_EXIT)
        if R_SAFETY_INSTALL_DECLINED in reasons or (
            R_SCAN_NOT_INVOKED in reasons and scope["status"] == "known"
        ):
            coverage["status"] = "not_run"
            coverage["basis"] = "entry-short-circuit"
            coverage["reasons"].append(
                "the Pipenv entry returned before launching the scanner "
                "(safety missing / install declined / aborted)"
            )
        elif coverage["status"] != "not_run":
            coverage["status"] = "unprovable"
            coverage["basis"] = "no-report"
    else:
        if returncode != 0:
            reasons.append(R_TOOL_NONZERO_EXIT)
        if not isinstance(meta, dict) and not findings:
            reasons.append(R_REPORT_SCHEMA_UNKNOWN)

        # ── Findings axis ───────────────────────────────────────────────────
        has_findings = record_count > 0 or (
            isinstance(meta_count, int) and meta_count > 0 and record_count == 0
        )
        if has_findings:
            reasons.append(R_FINDINGS_PRESENT)
        for record in findings:
            if known_names and record["package_canonical"] not in known_names:
                reasons.append(R_FINDING_OUTSIDE_SCOPE)
                break
        if not counts_consistent:
            reasons.append(R_RECORDS_PARTIAL)

        # ── Coverage axis: reconcile reported inventory against K ───────────
        if scope["status"] == "known":
            scanned, basis = extract_scanned_inventory(report)
            if scanned is None:
                coverage["status"] = "unprovable"
                coverage["basis"] = basis
                coverage["reasons"].append(
                    "report shape lists no scanned-dependency inventory "
                    "(legacy check JSON only contains vulnerable records)"
                )
                reasons.append(R_COVERAGE_UNPROVABLE)
            else:
                missing = sorted(known_names - scanned)
                extra = sorted(scanned - known_names)
                coverage["scanned_names"] = sorted(scanned)
                coverage["missing_names"] = missing
                coverage["extra_names"] = extra
                coverage["basis"] = basis

                meta_cov = meta.get("coverage") if isinstance(meta, dict) else None
                tool_says_partial = False
                if isinstance(meta, dict):
                    tool_says_partial = (
                        meta.get("scan_status") in ("partial", "incomplete", "failed")
                        or bool(meta.get("partial"))
                        or bool(meta.get("errors"))
                    )
                if isinstance(meta_cov, dict):
                    tool_says_partial = tool_says_partial or meta_cov.get("status") in (
                        "partial",
                        "incomplete",
                        "failed",
                    )
                report_errors = report.get("errors") or (
                    meta.get("errors") if isinstance(meta, dict) else None
                )
                if report_errors:
                    tool_says_partial = True

                if missing or tool_says_partial:
                    coverage["status"] = "partial"
                    if missing:
                        coverage["reasons"].append(
                            f"{len(missing)} known package(s) absent from scanned "
                            f"inventory: {', '.join(missing)}"
                        )
                    if tool_says_partial:
                        coverage["reasons"].append(
                            "tool report self-declares partial/incomplete coverage "
                            "(report_meta/errors)"
                        )
                    reasons.append(R_COVERAGE_PARTIAL)
                else:
                    coverage["status"] = "complete"
                    coverage["reasons"].append(
                        f"reported inventory ({len(scanned)}) matches known scope "
                        f"({len(known_names)}) by canonical name"
                    )
        # scope not known -> coverage stays not_run

    # Deduplicate reasons while preserving order.
    seen_reasons: set[str] = set()
    unique_reasons = [r for r in reasons if not (r in seen_reasons or seen_reasons.add(r))]

    findings_axis = {
        "status": "present" if R_FINDINGS_PRESENT in unique_reasons else (
            "absent" if report is not None and scope["status"] == "known" else "unknown"
        ),
        "has_findings": R_FINDINGS_PRESENT in unique_reasons,
        "record_count": record_count,
        "meta_vulnerabilities_found": meta_count,
        "counts_consistent": counts_consistent,
        "records": findings,
    }

    block = any(code in BLOCK_REASONS for code in unique_reasons)
    decision = "block" if block else "pass"
    if decision == "pass":
        unique_reasons.append(R_SCOPE_COMPLETE_CLEAN)

    verdict = {
        "schema": SCHEMA,
        "generated_at": now_iso(),
        "entry": {
            "argv": argv,
            "cwd": str(project_dir.resolve()),
            "pipenv_entry": "pipenv check --scan --system --output json",
        },
        "scope": scope,
        "tool": tool_status,
        "findings": findings_axis,
        "coverage": coverage,
        "gate": {
            "decision": decision,
            "reason_codes": unique_reasons,
            "axes": {
                "findings": findings_axis["status"],
                "coverage": coverage["status"],
                "tool_exit": returncode,
                "scope": scope["status"],
            },
        },
    }
    return verdict


def format_summary(verdict: dict[str, Any]) -> str:
    gate = verdict["gate"]
    lines = [
        f"[scan-gate] decision={gate['decision'].upper()} "
        f"findings={verdict['findings']['status']} "
        f"coverage={verdict['coverage']['status']} "
        f"entry_rc={verdict['tool']['entry_exit_code']}",
        f"[scan-gate] reason_codes={', '.join(gate['reason_codes']) or '(none)'}",
    ]
    cov = verdict["coverage"]
    if cov.get("missing_names"):
        lines.append(f"[scan-gate] missing from scanned inventory: {', '.join(cov['missing_names'])}")
    for record in verdict["findings"]["records"]:
        lines.append(
            f"[scan-gate] finding {record['id']} {record['package']} "
            f"{record['version']} spec={record['spec']}"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Classify `pipenv check --scan` results against the known lockfile scope."
    )
    parser.add_argument("--project-dir", required=True, type=Path, help="Project directory with Pipfile(.lock)")
    parser.add_argument(
        "--verdict-out",
        type=Path,
        default=None,
        help="Write the structured verdict JSON here (default: <project-dir>/scan-gate-verdict.json)",
    )
    parser.add_argument(
        "--policy",
        choices=["strict", "advisory"],
        default="strict",
        help="strict: exit 1 when the decision is block; advisory: always exit 0",
    )
    parser.add_argument(
        "--entry-python",
        default=sys.executable,
        help="Python interpreter used to launch `python -m pipenv` (default: current)",
    )
    parser.add_argument(
        "--entry-input",
        default=None,
        help="Optional stdin text for the entry (e.g. 'n\\n' to decline safety install)",
    )
    parser.add_argument(
        "--raw-dir",
        type=Path,
        default=None,
        help="Directory where the raw entry stdout/stderr are saved as evidence",
    )
    parser.add_argument(
        "--no-system",
        action="store_true",
        help="Do not pass --system (use when the project virtualenv is prepared)",
    )
    args = parser.parse_args(argv)

    project_dir = args.project_dir.resolve()
    if not project_dir.is_dir():
        print(f"[scan-gate] project dir not found: {project_dir}", file=sys.stderr)
        return 2

    entry_cmd = [args.entry_python, "-m", "pipenv", "check", "--scan", "--output", "json"]
    if not args.no_system:
        entry_cmd.insert(4, "--system")

    try:
        proc = subprocess.run(
            entry_cmd,
            cwd=str(project_dir),
            capture_output=True,
            text=True,
            input=args.entry_input,
            env=None,  # inherit the caller environment (incl. PYTHONPATH doubles / CI vars)
            check=False,
        )
    except OSError as exc:
        print(f"[scan-gate] failed to launch entry: {exc}", file=sys.stderr)
        return 2

    if args.raw_dir is not None:
        try:
            args.raw_dir.mkdir(parents=True, exist_ok=True)
            (args.raw_dir / "entry.stdout.txt").write_text(proc.stdout or "", encoding="utf-8")
            (args.raw_dir / "entry.stderr.txt").write_text(proc.stderr or "", encoding="utf-8")
        except OSError as exc:
            print(f"[scan-gate] cannot dump raw streams: {exc}", file=sys.stderr)

    verdict = classify(
        project_dir=project_dir,
        argv=entry_cmd,
        returncode=proc.returncode,
        stdout=proc.stdout or "",
        stderr=proc.stderr or "",
    )

    verdict_path = args.verdict_out or (project_dir / "scan-gate-verdict.json")
    try:
        verdict_path.write_text(json.dumps(verdict, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    except OSError as exc:
        print(f"[scan-gate] cannot write verdict {verdict_path}: {exc}", file=sys.stderr)
        return 2

    print(format_summary(verdict))
    print(f"[scan-gate] verdict written to {verdict_path}")

    if args.policy == "strict" and verdict["gate"]["decision"] == "block":
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
