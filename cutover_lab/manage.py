"""Housekeeping CLI: list/delete the T10 drill topology on both brokers."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from cutover_lab.admin import BrokerAdmin  # noqa: E402
from cutover_lab.config import load_config  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="T10 lab topology housekeeping")
    parser.add_argument("action", choices=["cleanup", "snapshot"])
    parser.add_argument("--prefix", default="t10-")
    args = parser.parse_args(argv)
    config = load_config()
    for endpoint in (config.old, config.new):
        admin = BrokerAdmin(endpoint)
        if args.action == "cleanup":
            result = admin.reset_prefix(args.prefix)
            print(f"[{endpoint.label}] deleted {result} with prefix {args.prefix!r}")
        else:
            queues = [q["name"] for q in admin.list_queues() if q["name"].startswith(args.prefix)]
            exchanges = [e["name"] for e in admin.list_exchanges() if e["name"].startswith(args.prefix)]
            print(f"[{endpoint.label}] queues={queues}")
            print(f"[{endpoint.label}] exchanges={exchanges}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
