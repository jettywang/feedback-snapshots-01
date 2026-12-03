#!/usr/bin/env python3
"""
End-to-end verification of public input labels for check-jsonschema.

Implements the acceptance scenario from the task:

  * two files with the same basename ``config.json`` come from different
    approval objects (``approval-alpha`` / ``approval-beta``);
  * the alpha file has a plain syntax error;
  * a third configuration is piped in on standard input;
  * all three run in one check plan with public labels;
  * text and JSON reports are read back and cross-checked;
  * the input order is changed and the run is repeated;
  * public associations must not cross and no absolute build directory may
    appear in the public output;
  * ``--show-source`` retains the real origin for internal on-call use.

Run with the project virtualenv (or any Python with check-jsonschema
installed):

    .venv/bin/python scripts/verify_public_labels.py

Exit code 0 means every invariant held.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC = REPO_ROOT / "src"

SCHEMA = {
    "$schema": "http://json-schema.org/draft-07/schema#",
    "type": "object",
    "required": ["approval", "count"],
    "properties": {
        "approval": {"type": "string"},
        "count": {"type": "integer"},
    },
}

ALPHA_BAD_SYNTAX = '{\n  "approval": "approval-alpha",\n  "count": 3,\n'
BETA_SCHEMA_VIOLATION = '{\n  "approval": "approval-beta",\n  "count": "seven"\n}\n'
PIPE_PAYLOAD = '{"approval": "pipeline-feed", "count": "pipe-x"}'

ALPHA_LABEL = "approval-alpha-config"
BETA_LABEL = "approval-beta-config"
PIPE_LABEL = "pipeline-feed-config"


class CheckFailed(RuntimeError):
    pass


def run_cli(args: list[str], *, stdin: str | None = None) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(SRC) + (
        os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else ""
    )
    return subprocess.run(
        [sys.executable, "-m", "check_jsonschema", *args],
        input=stdin,
        text=True,
        capture_output=True,
        env=env,
        cwd=str(REPO_ROOT),
        check=False,
    )


def check(condition: bool, message: str) -> None:
    if not condition:
        raise CheckFailed(message)
    print(f"  PASS: {message}")


def label_args(alpha: Path, beta: Path) -> list[str]:
    return [
        "--label",
        f"{alpha}={ALPHA_LABEL}",
        "--label",
        f"{beta}={BETA_LABEL}",
        "--label",
        f"-={PIPE_LABEL}",
    ]


def assert_public_clean(output: str, root: Path, alpha: Path, beta: Path) -> None:
    check(str(root) not in output, "public output contains no scenario root path")
    check(str(alpha) not in output, "public output contains no alpha absolute path")
    check(str(beta) not in output, "public output contains no beta absolute path")
    check(
        "build-host-4248" not in output,
        "public output contains no build-host directory name",
    )


def verify_json_order(
    title: str,
    order: list[str],
    alpha: Path,
    beta: Path,
    root: Path,
    *,
    show_source: bool = False,
) -> dict:
    print(f"\n== JSON: {title} ==")
    args = [
        "--schemafile",
        str(root / "config-schema.json"),
        "-o",
        "json",
        *label_args(alpha, beta),
    ]
    if show_source:
        args.append("--show-source")
    args.extend(order)
    proc = run_cli(args, stdin=PIPE_PAYLOAD)
    check(proc.returncode == 1, f"CLI exits 1 on failures (got {proc.returncode})")
    if proc.stderr.strip():
        print("  stderr:", proc.stderr.strip())
    report = json.loads(proc.stdout)
    check(report["status"] == "fail", "JSON status is fail")

    parse_items = report["parse_errors"]
    check(len(parse_items) == 1, "exactly one parse error (the malformed alpha file)")
    parse_item = parse_items[0]
    check(parse_item["filename"] == ALPHA_LABEL, "parse error is bound to alpha label")
    check(
        f"Failed to parse {ALPHA_LABEL}" in parse_item["message"],
        "parse error message uses the label, not the path",
    )

    errors_by_label = {item["filename"]: item for item in report["errors"]}
    check(
        set(errors_by_label) == {BETA_LABEL, PIPE_LABEL},
        "validation errors are bound to beta and pipe labels",
    )
    beta_error = errors_by_label[BETA_LABEL]
    check(beta_error["path"] == "$.count", "beta error points at $.count")
    check(
        "'seven' is not of type 'integer'" in beta_error["message"],
        "beta diagnostic content matches the beta file",
    )
    pipe_error = errors_by_label[PIPE_LABEL]
    check(pipe_error["path"] == "$.count", "pipe error points at $.count")
    check(
        "'pipe-x' is not of type 'integer'" in pipe_error["message"],
        "pipe diagnostic content matches the piped config",
    )

    if show_source:
        # The internal view intentionally carries real origins in ``source``
        # fields, but the public identity (``filename``) stays the label.
        check(
            parse_item["filename"] == ALPHA_LABEL,
            "show-source keeps the alpha label as filename",
        )
        check(
            beta_error["filename"] == BETA_LABEL,
            "show-source keeps the beta label as filename",
        )
        check(
            pipe_error["filename"] == PIPE_LABEL,
            "show-source keeps the pipe label as filename",
        )
        check(
            parse_item.get("source") == str(alpha),
            "--show-source restores alpha real path",
        )
        check(
            beta_error.get("source") == str(beta),
            "--show-source restores beta real path",
        )
        check("source" not in pipe_error, "stdin label has no physical source field")
    else:
        assert_public_clean(proc.stdout, root, alpha, beta)
        check("source" not in parse_item, "default JSON parse item has no source field")
        check("source" not in beta_error, "default JSON error item has no source field")

    print("  JSON readback:", json.dumps(report, ensure_ascii=False))
    return report


def verify_text_order(
    title: str,
    order: list[str],
    alpha: Path,
    beta: Path,
    root: Path,
) -> None:
    print(f"\n== TEXT: {title} ==")
    args = [
        "--schemafile",
        str(root / "config-schema.json"),
        "--color",
        "never",
        *label_args(alpha, beta),
    ]
    args.extend(order)
    proc = run_cli(args, stdin=PIPE_PAYLOAD)
    check(proc.returncode == 1, f"CLI exits 1 on failures (got {proc.returncode})")
    out = proc.stdout
    check(f"Failed to parse {ALPHA_LABEL}" in out, "text parse block uses alpha label")
    check(
        f"{BETA_LABEL}::$.count: 'seven' is not of type 'integer'" in out,
        "text beta location carries the beta label and correct diagnostic",
    )
    check(
        f"{PIPE_LABEL}::$.count: 'pipe-x' is not of type 'integer'" in out,
        "text stdin location carries the pipe label and correct diagnostic",
    )
    assert_public_clean(out, root, alpha, beta)
    check(proc.stderr == "", "no stderr output for reported diagnostics")
    print(out)


def main() -> int:
    scenario_dir = Path(
        tempfile.mkdtemp(
            prefix="cjs-public-labels-", dir=os.environ.get("TMPDIR") or None
        )
    )
    root = scenario_dir / "build-host-4248"
    alpha_dir = root / "approval-alpha"
    beta_dir = root / "approval-beta"
    alpha_dir.mkdir(parents=True)
    beta_dir.mkdir(parents=True)
    alpha = alpha_dir / "config.json"
    beta = beta_dir / "config.json"
    (root / "config-schema.json").write_text(json.dumps(SCHEMA), encoding="utf-8")
    alpha.write_text(ALPHA_BAD_SYNTAX, encoding="utf-8")
    beta.write_text(BETA_SCHEMA_VIOLATION, encoding="utf-8")

    print(f"Scenario workspace: {root}")

    order_original = [str(alpha), str(beta), "-"]
    order_reordered = ["-", str(beta), str(alpha)]

    try:
        verify_json_order(
            "original order (alpha, beta, stdin)", order_original, alpha, beta, root
        )
        verify_text_order(
            "original order (alpha, beta, stdin)", order_original, alpha, beta, root
        )
        verify_json_order(
            "reordered (stdin, beta, alpha) - association must hold",
            order_reordered,
            alpha,
            beta,
            root,
        )
        verify_text_order(
            "reordered (stdin, beta, alpha)", order_reordered, alpha, beta, root
        )
        verify_json_order(
            "internal view with --show-source",
            order_original,
            alpha,
            beta,
            root,
            show_source=True,
        )
    except CheckFailed as exc:
        print(f"\nVERIFICATION FAILED: {exc}", file=sys.stderr)
        print(f"Scenario artifacts retained at: {root}", file=sys.stderr)
        return 1

    print("\nALL PUBLIC-LABEL INVARIANTS HELD")
    print(f"Scenario artifacts retained at: {root}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
