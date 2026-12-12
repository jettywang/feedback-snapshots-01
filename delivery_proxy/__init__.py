"""Back-pressure-aware Tornado forwarding proxy.

The package estimates long-request deadlines from real client delivery
speed, keeps origin supply bounded when clients pause or a route is
throttled, and exposes per-stream progress and ops work orders.
"""

from .metrics import DEFAULT_BUFFER_CAP, StreamMetrics, StreamPhase

__all__ = ["DEFAULT_BUFFER_CAP", "StreamMetrics", "StreamPhase"]
