##########################
 Lock ownership baseline
##########################

Deployment baseline reviews often ask a single question about a lock in a shared directory: **does the marker
belong to this node right now?** Investigating with the normal lock API is unsafe for that question: constructing
and acquiring a :class:`~filelock.MarkerSoftFileLock` can create the marker, wait on a live holder, and its
stale-recovery path can exchange or remove a marker it considers abandoned. A diagnostic meant to read the field
state must not change it.

``filelock.diagnose`` is the small, read-only entry point for that report. It performs only ``lstat`` and read-only
opens (``O_RDONLY | O_NOFOLLOW | O_NONBLOCK``) of marker files, parses the same protocol records as the lock
backends, and evaluates the host and process identity the operating system provides. It never imports an acquire or
recovery path, never opens a marker for writing, and never creates, renames or removes a file.

Command line
============

Installing the package also provides the ``filelock-diagnose`` console script; ``python -m filelock.diagnose``
works from a source checkout. Inspect one or more marker paths (or a shared directory):

.. code-block:: bash

    filelock-diagnose /srv/shared/jobs/worker.lock
    python -m filelock.diagnose /srv/shared/jobs/worker.lock
    python -m filelock.diagnose --json --recursive /srv/shared/locks > baseline.json

The text output is a stable, scan-friendly baseline; ``--json`` emits the full machine-readable report with every
piece of evidence. The process exits ``0`` after a successful inspection (findings that need review are reported,
not treated as command failures); argument errors exit with code ``2``.

Verdicts
========

Each finding carries one stable verdict token and an explicit list of reasons:

.. list-table::
    :header-rows: 1
    :widths: 32 12 56

    * - Verdict
      - Review
      - Meaning
    * - ``confirmed_local_holder``
      - no
      - The record names this node's host identity, the PID is alive, and its process start token matches the
        recorded generation. Host, liveness and generation evidence agree.
    * - ``foreign_node_owner``
      - no
      - The recorded host (including a Linux PID-namespace suffix) differs from this node. A PID number that happens
        to exist locally is not evidence of the same owner across hosts or namespaces. The remote hold itself cannot
        be verified from here.
    * - ``local_generation_unconfirmed``
      - yes
      - The host matches and the PID is alive, but the marker records no process start token. The PID may be the same
        process or a later process that inherited the number after a restart; the record cannot be confirmed.
    * - ``pid_generation_mismatch``
      - yes
      - The host matches but the current process start token differs from the recorded one. The PID has likely been
        reallocated to a different generation.
    * - ``local_owner_not_running``
      - yes
      - The recorded PID is not alive on this node. The marker is a stale candidate; the diagnostic leaves it in place
        for review or the regular recovery path.
    * - ``identity_probe_inconclusive``
      - yes
      - The system identity probe failed or could not read a generation token, so ownership cannot be established.
    * - ``unrecognized_record``
      - yes
      - The file is readable but is neither a ``filelock/2`` owner record nor a legacy ``pid\nhost[\nstart]`` marker
        (truncated write, binary content or an unknown producer).
    * - ``unreadable``
      - yes
      - Covers permission errors, non-regular nodes (symlinks, FIFOs, sockets, directories), oversized or undecodable
        content. A path that does not exist is ``absent`` instead.
    * - ``absent``
      - no
      - No marker exists at the path; nothing records a lock there.

The conservative rule is deliberate: a PID is only unique while that process lives, and PID numbers are reused after
restarts. Whenever the available host, liveness or generation evidence is insufficient, the finding stays in a
review state with an explanation instead of being asserted as held or discarded as stale.

Python API
==========

.. automodule:: filelock.diagnose
    :members: inspect_path, build_report, render_text, system_probe, ProcessProbe, OwnershipFinding, BaselineReport

The ``probe`` parameter of :func:`~filelock.diagnose.inspect_path` accepts any
``Callable[[int], ProcessProbe]``, which lets a baseline drill or test simulate a controlled probe that cannot
confirm identity without mocking the operating system layer.

Reproducible evidence drill
===========================

``tasks/lock_ownership_baseline.py`` builds the acceptance materials locally and proves the contract end to end:

- two material groups record the same PID but different attribution (a live holder on this node versus a foreign
  host record);
- a controlled probe returns an inconclusive identity result, and a generation-less marker exercises the real
  PID-reuse evidence gap;
- SHA-256/stat manifests of the material tree are compared before and after the diagnostic reads, proving the markers
  are unchanged;
- the existing acquire path is run against a live holder (it times out) and against a copy of a dead-owner marker
  (its recovery takes over and rewrites the marker), showing why the read-only entry is needed.

Run it with the project virtualenv:

.. code-block:: bash

    .venv/bin/python tasks/lock_ownership_baseline.py

The Chinese Markdown summary, JSON reports and before/after manifests are written to ``baseline-evidence/``.
