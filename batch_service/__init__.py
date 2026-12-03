"""Generation-bound gated startup integration for AnyIO batch services.

Public entry points:

* :class:`BatchLauncher` — runs the control-task → resource → confirmation →
  consumer chain with per-generation cancellation and restart isolation.
* :class:`Generation`, :class:`GenerationRegistry`, :class:`ResourceLease`,
  :class:`ConsumptionResource`, :class:`ResourceBroker` — the generation binding
  and exactly-once resource accounting.
* :class:`LaunchSignals`, :class:`LaunchOptions`, :class:`PermissionConfig` —
  synchronization points and configuration.
* :func:`run_matrix` / :func:`render_text_with_journals` — the executable
  asyncio + Trio acceptance matrix and its report.

Ordinary tasks that do not need a confirmation keep using
``TaskGroup.start_soon`` directly; see ``batch_service.acceptance`` case
``plain-start-soon-coexistence`` for a runnable demonstration.
"""

from __future__ import annotations

from .acceptance import (
    AcceptanceReport,
    BackendReport,
    CaseReport,
    Environment,
    render_text_with_journals,
    run_backend,
    run_backend_with_journal,
    run_matrix,
    run_matrix_with_journals,
)
from .journal import Journal, Record
from .launch import (
    BatchLauncher,
    Generation,
    GenerationHandle,
    GenerationRegistry,
    LaunchOptions,
    LaunchSignals,
    PermissionConfig,
    PermissionDeniedError,
    ResourceLease,
    StaleGenerationError,
    consumer_task,
    control_task,
)
from .resources import ConsumptionResource, ResourceBroker

__all__ = [
    "AcceptanceReport",
    "BackendReport",
    "BatchLauncher",
    "CaseReport",
    "ConsumptionResource",
    "Environment",
    "Generation",
    "GenerationHandle",
    "GenerationRegistry",
    "Journal",
    "LaunchOptions",
    "LaunchSignals",
    "PermissionConfig",
    "PermissionDeniedError",
    "Record",
    "ResourceBroker",
    "ResourceLease",
    "StaleGenerationError",
    "consumer_task",
    "control_task",
    "render_text_with_journals",
    "run_backend",
    "run_backend_with_journal",
    "run_matrix",
    "run_matrix_with_journals",
]

__version__ = "1.0.0"
