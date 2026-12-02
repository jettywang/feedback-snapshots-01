"""Demo project conftest: make the standalone plugin importable and activate it.

The orchestrator (``demo/run_demo.py``) also exports ``PYTHONPATH``; this
bootstrap lets the demo run directly with ``pytest`` from this directory too.
The two-process synchronization tests self-skip unless
``RETENTION_DEMO_ROLE`` is set by the orchestrator.
"""

import sys
from pathlib import Path

_SRC = Path(__file__).resolve().parents[1] / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

pytest_plugins = ["pytest_retention.plugin"]
