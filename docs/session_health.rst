Session storage health
======================

A read-only check answers "can the store serve reads?".  Before promoting a
deployment you also want evidence that *this application* can save and clear a
session, because that is the path that will fail under traffic.

:class:`flask_session.health.SessionStorageHealth` collects that evidence.  It:

* uses its own short-lived, random session identity, so it never depends on or
  disturbs real user sessions;
* drives a real Flask test client through ``open_session`` / ``save_session``,
  so the application's configured interface and cookie handling are exercised;
* reports the stage at which any failure happened (``read``, ``write``,
  ``verify``, ``clear``, ``cleanup``);
* removes the record it created, and reports the leftover store key if the
  store refuses to delete it; and
* can be rerun as a recovery observation to confirm the client is writable
  again after a fault is fixed.

Running the check
-----------------

.. code-block:: python

    from flask_session.health import SessionStorageHealth

    report = SessionStorageHealth(app).check()
    report.raise_for_status()

The report is a plain ``HealthReport``; ``report.as_dict()`` is JSON-ready for
logging or a deployment gate.  ``check_read_only()`` keeps the non-mutating
read path, ``check_recovery()`` labels a run as post-recovery evidence, and
``cleanup(report)`` removes a record left behind by an earlier failed run.

The ``flask session_health`` command is available after registering it:

.. code-block:: python

    from flask_session.health import register_health_command

    register_health_command(app)

.. code-block:: shell

    $ flask session_health
    $ flask session_health --read-only

The command prints the JSON report and exits non-zero when the evidence is not
healthy.

Rehearsing the failure states locally
-------------------------------------

``drill/session_storage_drill.py`` runs the probe against an in-memory cache
double with switchable faults, so the failure ordering can be rehearsed without
any external service:

.. code-block:: shell

    $ python drill/session_storage_drill.py
    $ python drill/session_storage_drill.py --json

The drill covers read available with writes unavailable, writes available with
clears failing, recovery of the clear path, and a final inventory proving no
probe records remain.
