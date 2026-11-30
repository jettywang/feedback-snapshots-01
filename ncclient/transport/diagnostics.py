# Copyright (c) 2026 ncclient contributors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Connection stage diagnostics shared by the transport implementations.

A connection attempt moves through four ordered stages::

    preflight -> remote_verification -> transport_established
              -> device_capabilities

``preflight`` covers local argument validation. ``remote_verification``
covers the transport-specific trust decision (TLS certificate/hostname
verification or SSH host-key verification). ``transport_established`` covers
the authenticated channel. ``device_capabilities`` means the NETCONF
``<hello>`` was received and its capabilities were parsed.

The trace intentionally records the *last confirmed* stage rather than
inferring a stage from the exception type.  This keeps evidence useful when
one transport fails before another one even starts, which is common after a
device certificate rotation.
"""

from collections import namedtuple

PREFLIGHT = "preflight"
REMOTE_VERIFICATION = "remote_verification"
TRANSPORT_ESTABLISHED = "transport_established"
DEVICE_CAPABILITIES = "device_capabilities"

STAGES = (
    PREFLIGHT,
    REMOTE_VERIFICATION,
    TRANSPORT_ESTABLISHED,
    DEVICE_CAPABILITIES,
)

SUCCEEDED = "succeeded"


class ConnectionTrace:

    """Mutable, per-attempt record of the last confirmed connection stage."""

    def __init__(self, transport):
        self.transport = transport
        self.begin_attempt()

    def begin_attempt(self):
        """Reset the record at the start of a new connection attempt."""
        self.last_confirmed = None
        self.failed_stage = None
        self.skipped_stages = []
        self.detail = None
        self.evidence = {}
        self.history = []
        return self

    def _record(self, stage, outcome, detail, evidence):
        self.history.append({
            "stage": stage,
            "outcome": outcome,
            "detail": detail,
            "evidence": dict(evidence),
        })
        self.evidence.update(evidence)

    def confirm(self, stage, detail=None, **evidence):
        """Record that ``stage`` completed, with optional supporting facts."""
        self.last_confirmed = stage
        self.failed_stage = None
        self.detail = detail
        self._record(stage, "confirmed", detail, evidence)
        return self

    def skip(self, stage, detail, **evidence):
        """Record a stage that was intentionally not performed."""
        self.skipped_stages.append(stage)
        self.detail = detail
        self._record(stage, "skipped", detail, evidence)
        return self

    def fail(self, stage, detail, **evidence):
        """Record the stage that failed and the last stage that succeeded."""
        self.failed_stage = stage
        self.detail = detail
        self._record(stage, "failed", detail, evidence)
        return self

    @property
    def succeeded(self):
        return (
            self.last_confirmed == DEVICE_CAPABILITIES
            and self.failed_stage is None
        )

    def as_dict(self):
        return {
            "transport": self.transport,
            "last_confirmed": self.last_confirmed,
            "failed_stage": self.failed_stage,
            "skipped_stages": list(self.skipped_stages),
            "detail": self.detail,
            "evidence": dict(self.evidence),
            "history": list(self.history),
            "succeeded": self.succeeded,
        }

    def snapshot(self):
        """Return an immutable copy suitable for attaching to an exception."""
        return TraceSnapshot(
            self.transport, self.last_confirmed, self.failed_stage,
            tuple(self.skipped_stages), self.detail, dict(self.evidence),
            tuple(dict(entry) for entry in self.history))

    def __repr__(self):
        outcome = SUCCEEDED if self.succeeded else "failed at %s" % (
            self.failed_stage or "unknown")
        return "<ConnectionTrace %s: last_confirmed=%r, %s>" % (
            self.transport, self.last_confirmed, outcome)


class TraceSnapshot(namedtuple(
        "TraceSnapshot",
        "transport last_confirmed failed_stage skipped_stages detail evidence "
        "history")):

    """Immutable view of a :class:`ConnectionTrace` at failure time."""

    @property
    def succeeded(self):
        return (self.last_confirmed == DEVICE_CAPABILITIES
                and self.failed_stage is None)

    def as_dict(self):
        return {
            "transport": self.transport,
            "last_confirmed": self.last_confirmed,
            "failed_stage": self.failed_stage,
            "skipped_stages": list(self.skipped_stages),
            "detail": self.detail,
            "evidence": dict(self.evidence),
            "history": list(self.history),
            "succeeded": self.succeeded,
        }

    def __repr__(self):
        outcome = SUCCEEDED if self.succeeded else "failed at %s" % (
            self.failed_stage or "unknown")
        return "<TraceSnapshot %s: last_confirmed=%r, %s>" % (
            self.transport, self.last_confirmed, outcome)


def annotate_error(error, trace):
    """Attach a snapshot of ``trace`` to ``error``.

    A snapshot is used because transport threads may continue to update the
    shared trace after the error is raised.
    """
    try:
        error.trace = trace.snapshot()
    except AttributeError:  # pragma: no cover - exotic exception objects
        pass
    return error

