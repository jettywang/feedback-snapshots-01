"""Run the SSE subscription unit/race checks without pytest plugins/conftest.

Loads ``tests/unit/test_response/test_sse_subscriptions.py`` by path and
executes every ``test_*`` callable (sync or async) with a per-test timeout.
Used for fast local feedback in the minimal task venv; the same file is a
normal pytest module for full development environments and the Linux lab.
"""

from __future__ import annotations

import asyncio
import importlib.util
import sys
import traceback
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))

TEST_FILE = REPO_ROOT / "tests" / "unit" / "test_response" / "test_sse_subscriptions.py"


def load_module():
    spec = importlib.util.spec_from_file_location("sse_subscription_checks", TEST_FILE)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


async def run_one(fn) -> None:
    result = fn()
    if asyncio.iscoroutine(result):
        await asyncio.wait_for(result, timeout=20)


def main() -> int:
    module = load_module()
    names = sorted(name for name in dir(module) if name.startswith("test_"))
    failures = 0
    for name in names:
        fn = getattr(module, name)
        if not callable(fn):
            continue
        try:
            asyncio.run(run_one(fn))
        except Exception:  # noqa: BLE001 - report and continue
            failures += 1
            print(f"FAIL {name}")
            traceback.print_exc()
        else:
            print(f"PASS {name}")
    print(f"\n{len(names) - failures}/{len(names)} checks passed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
