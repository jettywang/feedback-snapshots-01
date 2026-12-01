"""Rerunnable CI ``pipenv sync`` attribution diagnostic.

Drives the real pipenv project / venv-location / sync call chain from the
repository checkout, replacing only the final pip subprocess boundary with a
recording fake.  No real package is ever downloaded or installed.

Public entry point: ``python -m ci_sync_diag.cli`` (see ``run_diagnostic.sh``).
"""

__version__ = "1.0.0"
