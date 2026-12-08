"""Celery app bound to the new broker (direct)."""
from .celery_app import build_app

app = build_app("new")
