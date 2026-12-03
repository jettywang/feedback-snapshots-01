"""cibuildwheel repair-stage lineage investigation toolkit.

This package is a *reproducible forensic replay* of cibuildwheel's real
build -> repair -> select -> move stages. It uses only locally synthesized
wheels and an action-recording repair double; it never downloads or builds
real packages and never invokes cibuildwheel's build pipeline.
"""

from __future__ import annotations

__version__ = "1.0.0"
