"""Focused health-P99 benchmark for the R074 site.

Starts the delivered site under uvicorn and runs the same paired
quiet-vs-incident measurement used by ``check_r074.py``, plus a bare Falcon
reference.  Useful as a standalone performance receipt::

    python -m experiments.r074_media_fallback.bench_p99 [--samples 1200] [--rounds 3]
"""

from __future__ import annotations

import argparse
import asyncio
import json
from pathlib import Path

import httpx

try:
    from .check_r074 import measure_bare_reference
    from .check_r074 import measure_p99
    from .check_r074 import ServerHandle
    from .r074_pipeline import SiteState
except ImportError:  # pragma: no cover
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from check_r074 import measure_bare_reference  # type: ignore
    from check_r074 import measure_p99  # type: ignore
    from check_r074 import ServerHandle  # type: ignore
    from r074_pipeline import SiteState  # type: ignore


async def run(samples: int, rounds: int) -> dict:
    state = SiteState()
    server = await ServerHandle(state).start()
    try:
        async with httpx.AsyncClient(
            base_url=server.base_url, timeout=20.0, trust_env=False
        ) as client:
            p99 = await measure_p99(client, state, samples=samples, rounds=rounds)
        bare = await measure_bare_reference(samples=samples)
    finally:
        await server.stop()
    result = {'scenario_p99': p99, 'bare_reference': bare}
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description='R074 health P99 benchmark')
    parser.add_argument('--samples', type=int, default=1200)
    parser.add_argument('--rounds', type=int, default=3)
    args = parser.parse_args()
    result = asyncio.run(run(args.samples, args.rounds))
    ratio = result['scenario_p99']['median_round_ratio']
    return 0 if ratio < 1.20 else 1


if __name__ == '__main__':
    raise SystemExit(main())
