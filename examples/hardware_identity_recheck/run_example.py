#!/usr/bin/env python3
"""Runnable example: post-recovery public-key identity recheck.

Runs the three fake hardware states through an in-memory PKCS#11 service
model that drives the **unmodified** ``securesystemslib`` HSMSigner code
(ordinary signing still goes through ``Signer.sign``), writes structured
stage records to ``records/`` and prints the three conclusions:

1. 恢复原键        -> RECOVERED_ORIGINAL_KEY
2. 明确轮换        -> EXPLICIT_ROTATION_CONFIRMED
3. 无法确认当前身份 -> IDENTITY_UNCONFIRMED_PENDING
plus a short transient-outage -> PENDING -> recovered demonstration.

Usage (from the repository root)::

    .venv/bin/python examples/hardware_identity_recheck/run_example.py

Options::

    --outdir DIR   write records here (default: examples/.../records)
    --quiet        only print the final conclusion summary
"""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

EXAMPLE_DIR = Path(__file__).resolve().parent
REPO_ROOT = EXAMPLE_DIR.parents[1]
for path in (str(EXAMPLE_DIR), str(REPO_ROOT)):
    if path not in sys.path:
        sys.path.insert(0, path)

# Install the in-memory pkcs11 shim BEFORE importing securesystemslib.signer
# so the real _hsm_signer module binds the model instead of the missing
# python-pkcs11 package.
from hw_recheck.memory_pkcs11 import install_pkcs11_shim  # noqa: E402

install_pkcs11_shim()

from hw_recheck.scenarios import write_evidence  # noqa: E402


def configure_logging(quiet: bool) -> None:
    level = logging.WARNING if quiet else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(message)s",
        stream=sys.stdout,
    )


def print_console_report(summary: dict) -> None:
    line = "=" * 78
    outdir = Path(summary.get("outdir", "records"))
    print("\n" + line)
    print("内存服务模型验证：硬件句柄恢复后，发布者如何确认消费的是已批准公钥")
    print(line)
    for item in summary["scenarios"]:
        marker = "✅" if item["as_expected"] else "❌"
        print(f"\n{marker} {item['title_zh']}")
        print(f"   state      : {item['state_id']}")
        print(f"   结论代码   : {item['conclusion_code']}")
        print(f"   中文结论   : {item['conclusion_zh']}")
        if item.get("stage_status"):
            status_text = "  ".join(
                f"{stage}={status}"
                for stage, status in item["stage_status"].items()
            )
            print(f"   阶段核对   : {status_text}")
        print(f"   记录文件   : {outdir / item['record_file']}")

    print("\n" + "-" * 78)
    print(f"产物：{outdir / 'check_records.jsonl'}（全部阶段核对记录，每行一条）")
    print(f"      {outdir / 'run_summary.json'}（汇总与三结论判定）")
    print(line)
    if summary["all_expected_conclusions"]:
        print("全部三种假硬件状态均得到预期结论。")
    else:
        print(f"警告：部分场景结论与预期不符，请检查 {outdir} 下的记录。")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify approved-public-key consumption after HSM handle recovery "
        "using an in-memory service model."
    )
    parser.add_argument(
        "--outdir",
        default=str(EXAMPLE_DIR / "records"),
        help="directory for generated JSON/JSONL evidence records",
    )
    parser.add_argument(
        "--quiet", action="store_true", help="suppress per-record log lines"
    )
    args = parser.parse_args(argv)

    configure_logging(args.quiet)
    summary = write_evidence(Path(args.outdir))
    print_console_report(summary)
    return 0 if summary["all_expected_conclusions"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
