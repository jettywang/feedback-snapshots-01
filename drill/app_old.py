"""Celery app bound to the legacy broker (via the fault proxy)."""
from .celery_app import build_app

app = build_app("old")
