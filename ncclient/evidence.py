# Copyright 2009 Shikhar Bhushan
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

"""
Offline evidence collection.

This module provides an *optional* audit trail that ties a conclusion about a
NETCONF operation back to the exact messages and device session that support
it. An :class:`EvidenceRecorder` is registered as an ordinary
:class:`~ncclient.transport.SessionListener`, so it observes the same raw
documents the rest of the library does, without changing how requests are sent
or replies are delivered.

Three kinds of wire evidence are kept strictly separate:

* :data:`EvidenceKind.NOTIFICATION` -- a server-initiated *notification*;
* :data:`EvidenceKind.RPC_REPLY`   -- an *rpc-reply* document from the device;
* :data:`EvidenceKind.RPC_REQUEST` -- the *rpc* document the client sent.

On top of the wire evidence the recorder also keeps *conclusions*:

* :data:`EvidenceKind.OPERATION_RESULT` -- what the library concluded about an
  RPC (success / rpc-error / transport error / no confirmation), each pointing
  at the concrete evidence that backs it.

A conclusion never stands on its own. Every result record carries a
``basis`` referencing the request and, where one exists, the reply or error
record. A result with no confirmation is explicitly marked so that a reader
after a receive failure can tell which findings are grounded and which are
only "no answer received".

Full business configuration is not persisted by default. Raw payloads are
truncated to :attr:`EvidenceRecorder.max_payload` characters so a
``get-config`` cannot dump an entire running configuration into the evidence
store. Pass ``max_payload=None`` to keep complete payloads.
"""

import json
import time
from itertools import count
from threading import Lock

from ncclient.transport.session import SessionListener
from ncclient.xml_ import (
    NETCONF_NOTIFICATION_NS,
    qualify,
    to_ele,
)


class EvidenceKind:
    """The categories an :class:`EvidenceRecord` can belong to.

    The wire-level kinds (``RPC_REQUEST``, ``RPC_REPLY``, ``NOTIFICATION``) are
    observations of actual documents. ``TRANSPORT_ERROR`` records a failure to
    receive, and ``OPERATION_RESULT`` is a derived conclusion rather than a
    message.
    """

    RPC_REQUEST = "rpc_request"
    RPC_REPLY = "rpc_reply"
    NOTIFICATION = "notification"
    TRANSPORT_ERROR = "transport_error"
    OPERATION_RESULT = "operation_result"

    #: Kinds that represent a document actually observed on the wire.
    WIRE_KINDS = (RPC_REQUEST, RPC_REPLY, NOTIFICATION)


class EvidenceRecord:
    """A single, immutable-ish piece of evidence.

    Attributes:
        seq: Monotonic 1-based sequence number, reflecting observation order.
        timestamp: ``time.time()`` at the moment the evidence was captured.
        kind: One of the constants in :class:`EvidenceKind`.
        session_id: NETCONF *session-id* of the device session, or ``None`` if
            the session had not completed its hello exchange yet.
        message_id: *message-id* for RPC requests/replies, otherwise ``None``.
        payload: The raw XML document (possibly truncated), or a textual
            description for errors/results.
        truncated: ``True`` if ``payload`` was cut to the size limit.
        operation: NETCONF operation name (e.g. ``commit``), when known.
        status: For result records, one of ``success``, ``rpc_error``,
            ``transport_error``, ``no_confirmation``.
        basis: For result records, a dict of ``seq`` references to the evidence
            the conclusion rests on.
    """

    __slots__ = (
        "seq",
        "timestamp",
        "kind",
        "session_id",
        "message_id",
        "payload",
        "truncated",
        "operation",
        "status",
        "basis",
    )

    def __init__(self, seq, timestamp, kind, session_id, message_id=None,
                 payload=None, truncated=False, operation=None,
                 status=None, basis=None):
        self.seq = seq
        self.timestamp = timestamp
        self.kind = kind
        self.session_id = session_id
        self.message_id = message_id
        self.payload = payload
        self.truncated = truncated
        self.operation = operation
        self.status = status
        self.basis = basis

    def to_dict(self):
        return {
            "seq": self.seq,
            "timestamp": self.timestamp,
            "kind": self.kind,
            "session_id": self.session_id,
            "message_id": self.message_id,
            "payload": self.payload,
            "truncated": self.truncated,
            "operation": self.operation,
            "status": self.status,
            "basis": self.basis,
        }

    @classmethod
    def from_dict(cls, data):
        return cls(
            seq=data["seq"],
            timestamp=data["timestamp"],
            kind=data["kind"],
            session_id=data.get("session_id"),
            message_id=data.get("message_id"),
            payload=data.get("payload"),
            truncated=data.get("truncated", False),
            operation=data.get("operation"),
            status=data.get("status"),
            basis=data.get("basis"),
        )

    def __repr__(self):
        return (
            "EvidenceRecord(seq=%r, kind=%r, session_id=%r, "
            "message_id=%r, status=%r)"
            % (self.seq, self.kind, self.session_id,
               self.message_id, self.status)
        )


class EvidenceRecorder(SessionListener):
    """Collects offline evidence for the messages exchanged on a session.

    Attach one with :meth:`attach` (or simply construct it with a session) and
    later inspect the findings through :meth:`records`, :meth:`for_message` or
    :meth:`result_for_message`, or persist them with :meth:`save`. Recorders
    are opt-in: a :class:`~ncclient.manager.Manager` without one behaves
    exactly as before.

    Args:
        session: The :class:`~ncclient.transport.Session` to observe. May be
            ``None`` when the recorder is attached later via :meth:`attach`.
        max_payload: Maximum number of characters kept per raw payload. Longer
            payloads are truncated and flagged. ``None`` keeps full payloads.
    """

    #: Default cap (characters) applied to each raw payload.
    DEFAULT_MAX_PAYLOAD = 4096

    def __init__(self, session=None, max_payload=DEFAULT_MAX_PAYLOAD):
        self._lock = Lock()
        self._counter = count(1)
        self._records = []
        self._seen_errors = set()
        self.max_payload = max_payload
        self._session = None
        if session is not None:
            self.attach(session)

    # -- wiring ---------------------------------------------------------

    def attach(self, session):
        """Start observing *session* and remember it as the evidence source."""
        self._session = session
        session._evidence_recorder = self
        session.add_listener(self)
        return self

    def detach(self):
        """Stop observing the currently attached session, if any."""
        session = self._session
        if session is None:
            return
        with self._lock:
            if getattr(session, "_evidence_recorder", None) is self:
                try:
                    del session._evidence_recorder
                except AttributeError:
                    pass
        session.remove_listener(self)
        self._session = None

    @property
    def session(self):
        "The session currently under observation (or ``None``)."
        return self._session

    # -- SessionListener interface -------------------------------------

    def callback(self, root, raw):
        tag, attrs = root
        if tag == qualify("notification", NETCONF_NOTIFICATION_NS):
            self._record(
                EvidenceKind.NOTIFICATION,
                payload=raw,
                message_id=None,
                operation=self._notification_event(raw),
            )
        elif tag == qualify("rpc-reply"):
            # Recording here keeps unsolicited/unmatched replies as evidence
            # even when no in-flight RPC claims them. record_reply() is
            # idempotent, so the RPC delivery path never double-records.
            self.record_reply(attrs.get("message-id"), raw)
        # hello and any other non-NETCONF documents are not evidence of an
        # operation outcome and are deliberately ignored.

    def errback(self, ex):
        # The same exception reaches us both as a session errback and through
        # RPC.deliver_error; de-duplicate on the exception object so a single
        # failure produces a single transport-error record.
        key = id(ex)
        with self._lock:
            if key in self._seen_errors:
                return
            self._seen_errors.add(key)
        self._record(
            EvidenceKind.TRANSPORT_ERROR,
            payload="%s: %s" % (type(ex).__name__, ex),
        )

    def record_reply(self, message_id, raw):
        "Record an incoming *rpc-reply*. Called by :class:`~ncclient.operations.rpc.RPC`."
        stored, truncated = self._store_payload(raw)
        with self._lock:
            for record in self._records:
                if (record.kind == EvidenceKind.RPC_REPLY
                        and record.message_id == message_id):
                    return record
            record = EvidenceRecord(
                seq=next(self._counter),
                timestamp=time.time(),
                kind=EvidenceKind.RPC_REPLY,
                session_id=self._session_id(),
                message_id=message_id,
                payload=stored,
                truncated=truncated,
            )
            self._records.append(record)
        return record

    # -- hooks used by the RPC layer -----------------------------------

    def record_request(self, message_id, raw, operation=None):
        "Record an outgoing *rpc* request. Called by :class:`~ncclient.operations.rpc.RPC`."
        if operation is None:
            operation = self._operation_name(raw)
        return self._record(
            EvidenceKind.RPC_REQUEST,
            payload=raw,
            message_id=message_id,
            operation=operation,
        )

    def record_result(self, message_id, status, operation=None, detail=None):
        """Record a conclusion about an RPC, linking it to its basis.

        The returned record always references the request. A received reply or
        a transport error is linked as additional evidence when present; a
        ``no_confirmation`` result intentionally has no reply basis.
        """
        basis = {}
        request = self._latest(EvidenceKind.RPC_REQUEST, message_id)
        if request is not None:
            basis["request"] = request.seq
        if status == "rpc_error" or status == "success":
            reply = self._latest(EvidenceKind.RPC_REPLY, message_id)
            if reply is not None:
                basis["reply"] = reply.seq
        elif status == "transport_error":
            error = self._latest(EvidenceKind.TRANSPORT_ERROR)
            if error is not None:
                basis["error"] = error.seq
        # "no_confirmation": request basis only, by design.
        return self._record(
            EvidenceKind.OPERATION_RESULT,
            payload=detail,
            message_id=message_id,
            operation=operation,
            status=status,
            basis=basis,
        )

    # -- querying -------------------------------------------------------

    def records(self, kind=None):
        """Return evidence records, oldest first.

        With *kind* given, only that category is returned. The returned list is
        a snapshot; callers may iterate it without holding any lock.
        """
        with self._lock:
            if kind is None:
                return list(self._records)
            return [r for r in self._records if r.kind == kind]

    def for_message(self, message_id):
        """All records tied to *message_id* (request, reply and results)."""
        with self._lock:
            return [r for r in self._records
                    if r.message_id == message_id]

    def result_for_message(self, message_id):
        """The latest :class:`EvidenceRecord` conclusion for *message_id*."""
        with self._lock:
            for record in reversed(self._records):
                if (record.kind == EvidenceKind.OPERATION_RESULT
                        and record.message_id == message_id):
                    return record
        return None

    def notifications(self):
        "All notification records, in observation order."
        return self.records(EvidenceKind.NOTIFICATION)

    def basis_for(self, record):
        """Resolve the ``basis`` references of *record* to concrete records.

        Returns a dict mapping each basis role (``request``, ``reply``,
        ``error``) to the referenced :class:`EvidenceRecord`. Missing or
        dangling references are simply omitted, which makes it obvious when a
        conclusion is not backed by a particular piece of evidence.
        """
        if not record or not record.basis:
            return {}
        with self._lock:
            by_seq = {r.seq: r for r in self._records}
        return {role: by_seq[seq]
                for role, seq in record.basis.items()
                if seq in by_seq}

    def __len__(self):
        with self._lock:
            return len(self._records)

    def __iter__(self):
        return iter(self.records())

    # -- persistence ----------------------------------------------------

    def to_dict(self):
        with self._lock:
            return {
                "max_payload": self.max_payload,
                "session_id": self._session_id(),
                "records": [r.to_dict() for r in self._records],
            }

    def save(self, path):
        """Write the full evidence trail to *path* as JSON.

        Returns the number of records written. The file is rewritten
        atomically-ish (written in one ``json.dump`` call) and contains only
        truncated payloads, never an unredacted full configuration.
        """
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(self.to_dict(), handle, indent=2, sort_keys=True)
        return len(self)

    @classmethod
    def from_dict(cls, data):
        """Rebuild a recorder from :meth:`to_dict` output.

        The rebuilt object supports all read/query methods but is not attached
        to a live session, so it is a safe way to inspect an offline file.
        """
        recorder = cls(max_payload=data.get("max_payload"))
        with recorder._lock:
            recorder._records = [
                EvidenceRecord.from_dict(item)
                for item in data.get("records", [])
            ]
            if recorder._records:
                recorder._counter = count(
                    max(r.seq for r in recorder._records) + 1)
        return recorder

    @classmethod
    def load(cls, path):
        "Reconstruct a recorder from a file previously written by :meth:`save`."
        with open(path, "r", encoding="utf-8") as handle:
            return cls.from_dict(json.load(handle))

    # -- internals ------------------------------------------------------

    def _record(self, kind, payload=None, message_id=None, operation=None,
                status=None, basis=None):
        stored, truncated = self._store_payload(payload)
        with self._lock:
            record = EvidenceRecord(
                seq=next(self._counter),
                timestamp=time.time(),
                kind=kind,
                session_id=self._session_id(),
                message_id=message_id,
                payload=stored,
                truncated=truncated,
                operation=operation,
                status=status,
                basis=basis,
            )
            self._records.append(record)
        return record

    def _store_payload(self, payload):
        if payload is None or self.max_payload is None:
            return payload, False
        text = str(payload)
        if len(text) <= self.max_payload:
            return text, False
        marker = "...[truncated %d chars]" % (
            len(text) - self.max_payload)
        keep = max(0, self.max_payload - len(marker))
        return text[:keep] + marker, True

    def _session_id(self):
        session = self._session
        if session is None:
            return None
        return getattr(session, "id", None)

    def _latest(self, kind, message_id=None):
        with self._lock:
            for record in reversed(self._records):
                if record.kind != kind:
                    continue
                if message_id is not None and record.message_id != message_id:
                    continue
                return record
        return None

    @staticmethod
    def _operation_name(raw):
        try:
            root = to_ele(raw)
        except Exception:
            return None
        # The first child of <rpc> is the operation element.
        child = None
        try:
            child = next(iter(root), None)
        except TypeError:
            child = root[0] if len(root) else None
        if child is None:
            return None
        return child.tag.split("}", 1)[-1]

    @staticmethod
    def _notification_event(raw):
        try:
            root = to_ele(raw)
        except Exception:
            return None
        # Per RFC 5277 the event-specific data is a direct child of
        # <notification>, alongside <eventTime>.
        event_time = qualify("eventTime", NETCONF_NOTIFICATION_NS)
        for child in root:
            if child.tag == event_time:
                continue
            return child.tag.split("}", 1)[-1]
        return None


def get_recorder(session):
    """Return the :class:`EvidenceRecorder` observing *session*, or ``None``."""
    return getattr(session, "_evidence_recorder", None)
