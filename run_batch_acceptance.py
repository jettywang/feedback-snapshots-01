#!/usr/bin/env python3
"""Standalone entry point for the batch launch-chain acceptance matrix.

Runs the exact scenario requested for job 58385 on both asyncio and Trio:
cancellation before confirmation, cancellation after confirmation but before
the consumer claims, immediate restart in each case, plus permission-failure
restart and the plain ``start_soon`` path.

Usage:
    .venv/bin/python run_batch_acceptance.py
"""

from __future__ import annotations

from batch_service.demo import main

if __name__ == "__main__":
    raise SystemExit(main())
