"""Terminal dashboard and one-shot text reports.

The render keeps the three observable quantities visually separate:

* ``src`` -- source-side supply rate and cumulative bytes;
* ``del`` -- bytes actually read by the client;
* ``buf`` -- queued data, plus explicit ``PAUSED`` and ``THROTTLED`` marks.
"""

from __future__ import annotations

import json
import urllib.request

_RESET = "\033[0m"
_DIM = "\033[2m"
_GREEN = "\033[32m"
_YELLOW = "\033[33m"
_RED = "\033[31m"
_CYAN = "\033[36m"
_CLEAR = "\033[2J\033[H"

_PHASE_COLOR = {
    "streaming": _GREEN,
    "paused": _RED,
    "throttled": _YELLOW,
    "connecting": _CYAN,
    "done": _DIM,
    "aborted": _RED,
    "error": _RED,
}


def fetch_metrics(metrics_url: str) -> dict:
    with urllib.request.urlopen(metrics_url, timeout=5) as response:
        return json.loads(response.read().decode())


def _human_bytes(value: int | None) -> str:
    if value is None:
        return "-"
    size = float(value)
    for unit in ("B", "KiB", "MiB", "GiB"):
        if size < 1024 or unit == "GiB":
            return f"{size:7.1f}{unit}"
        size /= 1024
    return f"{size:7.1f}GiB"


def render_text(payload: dict) -> str:
    lines: list[str] = []
    live = payload.get("live", [])
    lines.append(f"live streams: {len(live)}    finished: {len(payload.get('finished', []))}")
    header = (
        f"{'stream':<13} {'route':<10} {'phase':<10} "
        f"{'src':>9} {'del':>9} {'buf':>9}  "
        f"{'src/s':>8} {'del/s':>8}  {'active':>6} {'pause':>6} {'throt':>6}  eta"
    )
    lines.append(header)
    lines.append("-" * len(header))
    for item in live:
        flags = item["phase"]
        if item.get("paused"):
            flags = "PAUSED"
        color = _PHASE_COLOR.get(item["phase"], "")
        phase_cell = f"{color}{flags:<10}{_RESET}"
        lines.append(
            f"{item['stream_id']:<13} {item['route']:<10} {phase_cell} "
            f"{_human_bytes(item['source_bytes']):>9} "
            f"{_human_bytes(item['delivered_bytes']):>9} "
            f"{_human_bytes(item['buffered_bytes']):>9}  "
            f"{_human_bytes(item['source_rate_bps']):>8} "
            f"{_human_bytes(item['delivery_rate_bps']):>8}  "
            f"{item['active_seconds']:>6.2f} {item['paused_seconds']:>6.2f} "
            f"{item['throttled_seconds']:>6.2f}  "
            f"{item['eta_active_seconds'] if item['eta_active_seconds'] is not None else '-'}"
        )
        for event in _recent_events(item):
            lines.append(
                f"    {_DIM}{event['t']:>7.3f}s  "
                f"{event['kind']} {event['detail']}{_RESET}"
            )
    return "\n".join(lines)


def _recent_events(item: dict) -> list[dict]:
    return item.get("events", [])[-4:]


def render_dashboard(payload: dict) -> str:
    header = "delivery proxy — live view (src=origin supply, del=client reads)\n"
    return _CLEAR + header + render_text(payload) + "\n"


def print_once(metrics_url: str) -> None:
    print(render_text(fetch_metrics(metrics_url)))


async def watch(metrics_url: str, interval: float = 0.5) -> None:
    import asyncio

    while True:
        try:
            payload = await asyncio.to_thread(fetch_metrics, metrics_url)
            print(render_dashboard(payload))
        except Exception as exc:  # network blip while refreshing
            print(f"metrics unavailable: {exc}")
        await asyncio.sleep(interval)
