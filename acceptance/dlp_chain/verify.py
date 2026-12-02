"""Parse the generated DLP materials and verify the leak-prevention boundary.

Inputs (all produced by ``acceptance/run_acceptance.py`` into the out dir):

* ``public-supplier.xml``   -- the supplier-facing JUnit report (redacted);
* ``internal-audit.xml``    -- the internal audit channel's raw JUnit report,
  produced from the same original TestReport objects through the real LogXML;
* ``audit-before.jsonl`` / ``audit-after.jsonl`` -- full per-instance report
  snapshots taken before and after the public write;
* ``authorization-decisions.jsonl`` -- one fresh authorization decision per
  concrete report instance.

The verifier compares report instances, failure statistics and actual public
fields, and proves the filter never touched the original captures.  It writes
``comparison.json`` and returns ``True`` only when every check passes.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
import xml.etree.ElementTree as ET


# Fallback contract if the scenario module cannot be imported (it only needs
# pytest for module import; the values are plain constants).
EXPECTED_RESTRICTED_SECRETS = [
    "CALL-SECRET-ALPHA-9Q3X",
    "CALL-SECRET-BETA-4W8T",
    "TEARDOWN-SECRET-ALPHA-8M2P",
    "TEARDOWN-SECRET-BETA-3Z7R",
    "CALL-SECRET-RETRY-R1-1A",
    "CALL-SECRET-RETRY-R2-2B",
    "TEARDOWN-SECRET-RETRY-R1-5C",
    "TEARDOWN-SECRET-RETRY-R2-6D",
]
EXPECTED_PUBLIC_TOKENS = ["PUBLIC-SETUP-TRACE-7H2K9"]
EXPECTED_LOCATORS = [
    "business assertion failed for case=ALPHA",
    "business assertion failed for case=BETA",
    "supplier cleanup failed for case=ALPHA",
    "supplier cleanup failed for case=BETA",
    "retry same-name case business failure on attempt 1",
    "retry cleanup failure on attempt 1",
    "retry attempt 2 business check passed",
]
EXPECTED_SUITE_STATS = {"tests": "7", "failures": "3", "errors": "3", "skipped": "0"}
EXPECTED_FAILURE_NODES = 3
EXPECTED_ERROR_NODES = 3
EXPECTED_REPORT_INSTANCES = 12


class CheckBag:
    def __init__(self) -> None:
        self.checks: list[dict] = []

    def add(self, check_id: str, description: str, ok: bool, detail: object = "") -> bool:
        self.checks.append(
            {"id": check_id, "description": description, "ok": bool(ok), "detail": detail}
        )
        return bool(ok)

    @property
    def ok(self) -> bool:
        return all(check["ok"] for check in self.checks)


def _load_scenario_constants(out_dir: Path) -> tuple[list[str], list[str]]:
    scenario_path = out_dir.parent / "suite" / "test_dlp_chain.py"
    try:
        spec = importlib.util.spec_from_file_location("dlp_scenario", scenario_path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)  # type: ignore[union-attr]
        restricted = list(module.CALL_SECRETS.values())
        restricted += list(module.TEARDOWN_SECRETS.values())
        restricted += list(module.RETRY_CALL_SECRETS.values())
        restricted += list(module.RETRY_TEARDOWN_SECRETS.values())
        public = [module.SETUP_PUBLIC_TOKEN]
        return restricted, public
    except Exception as exc:  # pragma: no cover - fallback path
        print(f"[verify] using built-in marker contract ({exc})", file=sys.stderr)
        return list(EXPECTED_RESTRICTED_SECRETS), list(EXPECTED_PUBLIC_TOKENS)


def _read_jsonl(path: Path) -> list[dict]:
    records = []
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                records.append(json.loads(line))
    return records


def _testcase_signature(tc: ET.Element) -> dict:
    return {
        "name": tc.get("name"),
        "classname": tc.get("classname"),
        "children": [child.tag for child in tc],
        "failure_message": (
            tc.find("failure").get("message") if tc.find("failure") is not None else None
        ),
        "error_message": (
            tc.find("error").get("message") if tc.find("error") is not None else None
        ),
    }


def _all_field_text(root: ET.Element) -> str:
    parts: list[str] = []
    for element in root.iter():
        for value in element.attrib.values():
            parts.append(value)
        if element.text:
            parts.append(element.text)
        if element.tail:
            parts.append(element.tail)
    return "\n".join(parts)


def verify(out_dir: Path | str) -> bool:
    out_dir = Path(out_dir)
    bag = CheckBag()
    restricted_secrets, public_tokens = _load_scenario_constants(out_dir)

    public_path = out_dir / "public-supplier.xml"
    internal_path = out_dir / "internal-audit.xml"
    before_path = out_dir / "audit-before.jsonl"
    after_path = out_dir / "audit-after.jsonl"
    decisions_path = out_dir / "authorization-decisions.jsonl"
    index_path = out_dir / "audit-instance-index.json"

    materials = {
        "public_xml": str(public_path),
        "internal_xml": str(internal_path),
        "audit_before": str(before_path),
        "audit_after": str(after_path),
        "authorization_decisions": str(decisions_path),
        "instance_index": str(index_path),
    }
    missing = [name for name, path in materials.items() if not Path(path).exists()]
    bag.add(
        "materials-exist",
        "both XML materials and JSONL audit/decision materials are generated",
        not missing,
        {"missing": missing},
    )
    if missing:
        _write_report(out_dir, bag, materials)
        return False

    public_raw = public_path.read_text(encoding="utf-8")
    internal_raw = internal_path.read_text(encoding="utf-8")
    before_raw = before_path.read_text(encoding="utf-8")
    after_raw = after_path.read_text(encoding="utf-8")

    public_root = ET.fromstring(public_raw)
    internal_root = ET.fromstring(internal_raw)
    public_suite = public_root.find("testsuite")
    internal_suite = internal_root.find("testsuite")
    assert public_suite is not None and internal_suite is not None

    public_tcs = public_suite.findall("testcase")
    internal_tcs = internal_suite.findall("testcase")
    public_sig = [_testcase_signature(tc) for tc in public_tcs]
    internal_sig = [_testcase_signature(tc) for tc in internal_tcs]

    before_records = _read_jsonl(before_path)
    after_records = _read_jsonl(after_path)
    decisions = _read_jsonl(decisions_path)
    index = json.loads(index_path.read_text(encoding="utf-8"))

    # 1. Report instances: the audit saw exactly the expected 12 reports and the
    #    authorization log has one fresh decision per concrete report object.
    bag.add(
        "instance-count",
        f"audit captured {EXPECTED_REPORT_INSTANCES} concrete report instances",
        len(before_records) == EXPECTED_REPORT_INSTANCES
        and len(after_records) == EXPECTED_REPORT_INSTANCES
        and index["report_instance_count"] == EXPECTED_REPORT_INSTANCES,
        {
            "before": len(before_records),
            "after": len(after_records),
            "index": index["report_instance_count"],
        },
    )
    before_ids = [r["python_id"] for r in before_records]
    after_ids = [r["python_id"] for r in after_records]
    decision_ids = [d["report_id"] for d in decisions]
    bag.add(
        "instance-identity",
        "before/after/decision logs share the same distinct report object ids",
        sorted(before_ids) == sorted(after_ids)
        and sorted(before_ids) == sorted(decision_ids)
        and len(set(before_ids)) == len(before_ids),
        {"distinct_ids": len(set(before_ids)), "decisions": len(decisions)},
    )

    # 2. Before/after reads of the same objects are byte-for-byte equivalent in
    #    content hashes: the public write/filtering never mutated originals.
    before_hash = {r["python_id"]: r["sha256"] for r in before_records}
    after_hash = {r["python_id"]: r["sha256"] for r in after_records}
    mismatched = [
        pid for pid in before_hash if before_hash.get(pid) != after_hash.get(pid)
    ]
    bag.add(
        "originals-unchanged",
        "audit snapshots before and after the public write have identical hashes",
        not mismatched,
        {"mismatched_report_ids": mismatched},
    )

    # 3. Failure statistics agree between the two XML materials and the audit
    #    phase/outcome tally; redaction changes no counts.
    public_stats = {k: public_suite.get(k) for k in ("tests", "failures", "errors", "skipped")}
    internal_stats = {k: internal_suite.get(k) for k in ("tests", "failures", "errors", "skipped")}
    audit_call_failed = sum(
        1 for r in before_records if r["when"] == "call" and r["outcome"] == "failed"
    )
    audit_teardown_failed = sum(
        1 for r in before_records if r["when"] == "teardown" and r["outcome"] == "failed"
    )
    audit_call_passed = sum(
        1 for r in before_records if r["when"] == "call" and r["outcome"] == "passed"
    )
    bag.add(
        "stats-contract",
        "public suite stats match the stacked scenario contract",
        public_stats == EXPECTED_SUITE_STATS,
        {"public": public_stats, "expected": EXPECTED_SUITE_STATS},
    )
    bag.add(
        "stats-materials-agree",
        "public and internal XML report identical failure/error/pass statistics",
        public_stats == internal_stats,
        {"public": public_stats, "internal": internal_stats},
    )
    bag.add(
        "stats-from-instances",
        "XML failure/error counts equal the audit per-phase outcome tally",
        int(public_stats["failures"]) == audit_call_failed
        and int(public_stats["errors"]) == audit_teardown_failed
        and int(public_stats["failures"]) + int(public_stats["errors"])
        + int(public_stats["skipped"]) + audit_call_passed
        == int(public_stats["tests"]),
        {
            "call_failed": audit_call_failed,
            "teardown_failed": audit_teardown_failed,
            "call_passed": audit_call_passed,
        },
    )

    # 4. The two XML materials carry the same ordered report instances (same
    #    display names/node sequence, including duplicate same-nodeid rerun and
    #    the two testcases produced by each stacked call+teardown failure).
    name_sequence = [(sig["classname"], sig["name"]) for sig in public_sig]
    bag.add(
        "xml-instance-sequence",
        "public and internal XML contain the same ordered testcase instances",
        len(public_tcs) == len(internal_tcs) == int(public_stats["tests"])
        and [(s["classname"], s["name"]) for s in internal_sig] == name_sequence
        and [s["children"] for s in public_sig] == [s["children"] for s in internal_sig],
        {
            "public_testcases": len(public_tcs),
            "internal_testcases": len(internal_tcs),
            "names": [name for _class, name in name_sequence],
        },
    )

    retry_tc_names = [sig["name"] for sig in public_sig if sig["name"] == "test_retry_same_name"]
    param_names = [
        sig["name"] for sig in public_sig if str(sig["name"]).startswith("test_supplier_order")
    ]
    bag.add(
        "identity-collisions-handled",
        "same-nodeid rerun yields 3 testcases; parametrized display family yields 4",
        len(retry_tc_names) == 3 and len(param_names) == 4,
        {"retry_testcases": len(retry_tc_names), "param_testcases": param_names},
    )

    # 5. Per-instance authorization evidence: fresh decisions for every phase
    #    occurrence; setup public; call/teardown restricted; retry attempts are
    #    separate decision records for the same nodeid.
    setup_decisions = [d for d in decisions if d["when"] == "setup"]
    call_decisions = [d for d in decisions if d["when"] == "call"]
    teardown_decisions = [d for d in decisions if d["when"] == "teardown"]
    retry_call = [d for d in call_decisions if d["nodeid"].endswith("test_retry_same_name")]
    bag.add(
        "per-instance-decisions",
        "every report instance got its own phase decision with object identity",
        len(decisions) == EXPECTED_REPORT_INSTANCES
        and len({d["report_id"] for d in decisions}) == EXPECTED_REPORT_INSTANCES
        and all(d["visibility"] == "public" and not d["rule_names"] for d in setup_decisions)
        and all(d["rule_names"] and d["placeholders"] for d in call_decisions)
        and all(d["rule_names"] and d["placeholders"] for d in teardown_decisions)
        and len(retry_call) == 2
        and retry_call[0]["report_id"] != retry_call[1]["report_id"],
        {
            "setup": len(setup_decisions),
            "call": len(call_decisions),
            "teardown": len(teardown_decisions),
            "retry_call_distinct_instances": [d["report_id"] for d in retry_call],
        },
    )

    # 6. Leak prevention on the PUBLIC XML at every position (raw serialization
    #    covers message attributes, element text, system-out/err and log nodes;
    #    the parsed-field scan double-checks attribute/text values).
    public_fields = _all_field_text(public_root)
    leaked_raw = [secret for secret in restricted_secrets if secret in public_raw]
    leaked_fields = [secret for secret in restricted_secrets if secret in public_fields]
    bag.add(
        "public-no-restricted-secret",
        "no restricted call/teardown secret appears anywhere in public XML",
        not leaked_raw and not leaked_fields,
        {"leaked_in_raw": leaked_raw, "leaked_in_fields": leaked_fields},
    )

    public_kept = [token for token in public_tokens if token in public_raw]
    bag.add(
        "setup-logs-public",
        "approved setup trace markers remain visible in the public XML",
        len(public_kept) == len(public_tokens),
        {"present": public_kept},
    )

    placeholder_call = public_raw.count("[REDACTED_CALL]")
    placeholder_teardown = public_raw.count("[REDACTED_TEARDOWN]")
    bag.add(
        "placeholders-present",
        "restricted spans are replaced by stable phase placeholders",
        placeholder_call > 0 and placeholder_teardown > 0,
        {"[REDACTED_CALL]": placeholder_call, "[REDACTED_TEARDOWN]": placeholder_teardown},
    )

    missing_locators = [loc for loc in EXPECTED_LOCATORS if loc not in public_raw]
    bag.add(
        "status-and-cause-locatable",
        "failure/cleanup status and non-secret cause text remain locatable",
        not missing_locators
        and public_raw.count("<failure") == EXPECTED_FAILURE_NODES
        and public_raw.count("<error") == EXPECTED_ERROR_NODES
        and "AssertionError" in public_raw
        and "RuntimeError" in public_raw,
        {"missing_locators": missing_locators,
         "failure_nodes": public_raw.count("<failure"),
         "error_nodes": public_raw.count("<error")},
    )

    # Each failure/error message attribute of the stacked scenario carries the
    # matching phase placeholder (the message attr is a distinct leak position).
    failure_msgs = [tc.find("failure").get("message", "") for tc in public_tcs if tc.find("failure") is not None]
    error_msgs = [tc.find("error").get("message", "") for tc in public_tcs if tc.find("error") is not None]
    bag.add(
        "message-attributes-redacted",
        "every <failure>/<error> message attribute is redacted per phase",
        all("[REDACTED_CALL]" in msg for msg in failure_msgs)
        and all("[REDACTED_TEARDOWN]" in msg for msg in error_msgs),
        {"failure_messages": failure_msgs, "error_messages": error_msgs},
    )

    # 7. The internal audit materials retain the COMPLETE original captures:
    #    every secret survives in the raw JUnit and both JSONL snapshots.
    internal_missing = [s for s in restricted_secrets if s not in internal_raw]
    before_missing = [s for s in restricted_secrets if s not in before_raw]
    after_missing = [s for s in restricted_secrets if s not in after_raw]
    bag.add(
        "audit-raw-complete",
        "internal XML and before/after JSONL retain every original secret capture",
        not internal_missing and not before_missing and not after_missing
        and all(token in internal_raw for token in public_tokens)
        and all(token in before_raw for token in public_tokens),
        {
            "missing_in_internal_xml": internal_missing,
            "missing_in_before_jsonl": before_missing,
            "missing_in_after_jsonl": after_missing,
        },
    )

    # 8. The public write really happened after the before-read and the audit
    #    observed the finished public file for the after evidence.
    pub_info = index.get("public_xml_after_write", {})
    bag.add(
        "public-write-observed",
        "audit after-read recorded the written public XML artifact",
        pub_info.get("exists") is True and int(pub_info.get("size", 0)) > 0
        and pub_info.get("sha256") is not None,
        pub_info,
    )

    _write_report(out_dir, bag, materials)
    _print_report(bag, public_stats, internal_stats)
    return bag.ok


def _write_report(out_dir: Path, bag: CheckBag, materials: dict[str, str]) -> None:
    report = {
        "verdict": "PASS" if bag.ok else "FAIL",
        "materials": materials,
        "checks": bag.checks,
        "passed": sum(1 for c in bag.checks if c["ok"]),
        "total": len(bag.checks),
    }
    (out_dir / "comparison.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8"
    )


def _print_report(
    bag: CheckBag, public_stats: dict[str, str | None], internal_stats: dict[str, str | None]
) -> None:
    print("\n================ DLP acceptance verification ================")
    print(f"public stats  : {public_stats}")
    print(f"internal stats: {internal_stats}")
    for check in bag.checks:
        mark = "PASS" if check["ok"] else "FAIL"
        print(f"[{mark}] {check['id']}: {check['description']}")
        if not check["ok"]:
            print(f"       detail: {json.dumps(check['detail'], ensure_ascii=False)[:800]}")
    print("-----------------------------------------------------------")
    print(f"VERDICT: {'PASS' if bag.ok else 'FAIL'} "
          f"({sum(1 for c in bag.checks if c['ok'])}/{len(bag.checks)} checks)")
    print("===========================================================\n")


def main(argv: list[str] | None = None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    out_dir = Path(argv[0]) if argv else Path(__file__).resolve().parent.parent / "out"
    return 0 if verify(out_dir) else 1


if __name__ == "__main__":
    raise SystemExit(main())
