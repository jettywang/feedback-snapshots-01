"""Explicit evidence-retention scheme for pytest regression jobs on shared hosts.

Modules:
    core:     retention root layout, ownership/activity classification, cap prune
    sync:     marker-driven file barriers between local pytest collection processes
    plugin:   pytest plugin wiring phase reports, the ``evidence_dir`` fixture and
              session-exit finalization
"""

__version__ = "1.0.0"
