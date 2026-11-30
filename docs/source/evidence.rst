:mod:`~ncclient.evidence` -- Offline evidence collection
=========================================================

.. module:: ncclient.evidence
    :synopsis: Optional audit trail tying conclusions to messages and sessions

Incident reviews often start with nothing more than a NETCONF notification and
a handful of RPC results. The :class:`EvidenceRecorder` gives those findings a
verifiable paper trail: it observes the same raw messages as the rest of the
library and records, for each operation, *which* device session and *which*
messages support the conclusion.

The feature is opt-in. A :class:`~ncclient.manager.Manager` created without it
behaves exactly as before and stores nothing.

Enabling evidence collection
----------------------------

Pass ``evidence`` through ``manager_params`` when connecting::

    from ncclient import manager

    with manager.connect(
        host="router",
        username="netconf",
        manager_params={"evidence": True},
    ) as m:
        m.commit()
        m.save_evidence("incident.json")

A dict is forwarded as keyword arguments, so the payload size cap can be
adjusted (or disabled with ``max_payload=None``)::

    manager_params={"evidence": {"max_payload": 1024}}

What is recorded
----------------

Wire messages and derived conclusions are kept in separate categories so a
notification can never be mistaken for an RPC reply:

* ``notification``   -- a server-initiated *notification*;
* ``rpc_request``    -- the *rpc* document the client sent;
* ``rpc_reply``      -- an *rpc-reply* document from the device;
* ``transport_error``-- a failure that prevented delivery;
* ``operation_result``-- the library's conclusion about an RPC.

Each result carries a ``basis`` referencing the concrete records it rests on.
A confirmed success or *rpc-error* points at both its request and reply; a
transport error points at the request and the error; and a request that never
received a confirmation is recorded as ``no_confirmation`` with a request
basis only. After a receive failure it is therefore always visible which
findings have hard evidence and which merely lack an answer.

Full business configuration is not persisted. Raw payloads are truncated to
``max_payload`` characters (default 4096) and flagged with ``truncated``, so a
``get-config`` cannot dump an entire running configuration into the evidence
store.

Tracing a conclusion
--------------------

Recorders can be queried directly, or rebuilt from a saved file for offline
analysis::

    from ncclient.evidence import EvidenceRecorder, EvidenceKind

    recorder = EvidenceRecorder.load("incident.json")

    for result in recorder.records(EvidenceKind.OPERATION_RESULT):
        print(result.message_id, result.status, result.session_id)
        for role, record in recorder.basis_for(result).items():
            print(" ", role, record.kind, record.seq)

API
---

.. autoclass:: EvidenceKind
    :members:

.. autoclass:: EvidenceRecord
    :members:

.. autoclass:: EvidenceRecorder
    :members: attach, detach, records, for_message, result_for_message,
        notifications, basis_for, save, load, from_dict, to_dict,
        record_request, record_reply, record_result, session

.. autofunction:: get_recorder
