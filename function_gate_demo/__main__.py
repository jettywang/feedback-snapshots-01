from __future__ import annotations

import os

from .demo_setup import build_gateway, build_ledger, open_temp_database
from .report import render_report
from .workflow import run_workflow


def main() -> str:
    conn, path = open_temp_database()
    try:
        ledger = build_ledger()
        gateway = build_gateway(conn, ledger)
        result = run_workflow(gateway, ledger)
        report = render_report(result)
    finally:
        conn.close()
        os.unlink(path)
    print(report)
    return report


if __name__ == "__main__":
    main()
