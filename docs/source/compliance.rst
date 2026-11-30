:mod:`~ncclient.compliance` -- Offline baseline preview
========================================================

.. module:: ncclient.compliance
    :synopsis: Read-only preview of a security baseline

This module previews a security baseline against configuration data that was
already captured.  It never opens a session and never sends an RPC.  The
existing ``get`` / ``get_config`` request path is unchanged: callers still use
the same ``with_defaults`` modes, and snapshots are compared offline.

Why the read mode matters
-------------------------

RFC 6243 defines several ways a server may report default values:

``explicit``
    Only explicitly configured values are returned.  A missing element does
    **not** prove that the device default is absent; the secure default may be
    in effect but hidden.

``report-all``
    All values are returned, including defaults, but they are not tagged.  A
    single ``report-all`` read cannot tell an explicit value from a default.

``report-all-tagged``
    All values are returned and device defaults carry
    ``with-defaults:default="true"``.  One read is enough to separate explicit
    values from defaults.

``trim``
    Values equal to the default are omitted.  This is not reliable evidence for
    a security comparison because absence is ambiguous.

The preview follows what the device actually advertises.  In particular, a
device that advertises ``explicit`` + ``report-all`` gets a two-read plan on the
same datastore; values present in ``report-all`` but absent from the paired
``explicit`` read are classified as device defaults.  If only one of the two
reads is supplied, the observed value is visible but is reported as
``unknown``/``needs_evidence`` rather than guessed to be a default.

Three classifications and three decisions
-----------------------------------------

Each rule result carries a ``classification`` and a ``decision``:

* ``explicit`` -- found in an explicit (or untagged) read.
* ``device_default`` -- only supplied by the device; no explicit override.
* ``absent`` -- a defaults-inclusive read proves the element is missing.
* ``unknown`` -- provenance or evidence is insufficient.

* ``no_change`` -- compliant as observed, or accepted absence.
* ``propose_change`` -- a justified edit, with a target datastore and reason.
* ``needs_evidence`` -- do not change yet; obtain the missing read or confirm
  whether absence is acceptable.

``needs_evidence`` never carries a proposal.  A change is only proposed when a
writable datastore is advertised or the caller selected one explicitly.

Reading and writing datastores
------------------------------

Reads compare the ``source`` datastore (``running`` by default).  The change
target is chosen from the device's advertised capabilities:

* ``candidate`` -- stage and validate the edit before commit.
* ``writable-running`` -- edit ``running`` directly when candidate is absent.
* ``startup`` -- persist to ``startup`` when that is the only writable store.

If none is advertised, a change cannot be justified offline; the result is
``needs_evidence`` even when the observed value already fails.

Example
-------

.. code-block:: python

    from ncclient.compliance import Snapshot, BaselineRule, preview_baseline

    # Existing, unchanged reads:
    #   m.get_config(source="running", with_defaults="explicit")
    #   m.get_config(source="running", with_defaults="report-all")
    snapshots = [
        Snapshot.from_reply(explicit_reply, "running", "explicit"),
        Snapshot.from_reply(report_all_reply, "running", "report-all"),
    ]

    preview = preview_baseline(
        [
            BaselineRule("system/ssh/enabled", "true"),
            BaselineRule("system/ssh/max-sessions", "2"),
        ],
        m.server_capabilities,
        snapshots,
    )

    print(preview.summary)
    for result in preview.results:
        print(result.rule.path, result.classification, result.decision)
        print("  read:", result.read_reason)
        if result.proposal:
            print("  propose", result.proposal.target, result.proposal.path)

``examples/base/nc12.py`` shows three offline cases: a tagged-capability
device, a paired explicit + report-all device, and a device with insufficient
evidence.

API
---

.. autoclass:: Snapshot
    :members: from_reply

.. autoclass:: BaselineRule

.. autoclass:: ReadStep

.. autoclass:: ProposedChange

.. autoclass:: RuleResult
    :members: to_dict

.. autoclass:: CompliancePreview
    :members: summary, missing_reads, to_dict

.. autofunction:: build_read_plan

.. autofunction:: choose_change_datastore

.. autofunction:: preview_baseline
