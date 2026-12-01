"""Minimal process double standing in for the Safety scanner.

This package is injected on ``PYTHONPATH`` so that the real Pipenv entry
(``python -m pipenv check --scan``) launches ``python -m safety`` and finds
this double instead of the real Safety distribution.  It is stdlib-only and
offline; its behaviour is selected by the ``SCAN_DOUBLE_SCENARIO`` environment
variable and every invocation is recorded as a JSON line in
``SCAN_DOUBLE_LOG``.
"""

__version__ = "3.9.0-double"
