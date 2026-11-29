Sharing a session store between apps
====================================

The storage key is built as ``SESSION_KEY_PREFIX + sid``. The cookie only
carries the ``sid`` (signing adds a signature but does not change the key).
Two apps can therefore share a session only when they agree on the prefix and
on how the cookie is verified.

Decision table
--------------

.. list-table::
   :header-rows: 1
   :align: left

   * - App configuration
     - Result
     - Key seen in storage
   * - Same ``SESSION_KEY_PREFIX``, ``SESSION_USE_SIGNER`` off
     - Shared identity
     - ``<prefix><sid>``
   * - Same prefix, ``SESSION_USE_SIGNER`` on and same ``SECRET_KEY``
     - Shared identity
     - ``<prefix><sid>``
   * - Same prefix, different ``SECRET_KEY`` while signing
     - Conflict: ``BadSignature`` at cookie verification, no storage read
     - App writes under its own new sid
   * - Same prefix, ``SESSION_USE_SIGNER`` differs per app
     - Conflict: signed app rejects the unsigned cookie
     - Each app keeps its own entry
   * - Different ``SESSION_KEY_PREFIX``
     - Isolated by design
     - ``<own-prefix><sid>`` (miss on the other prefix)
   * - Different ``SESSION_COOKIE_NAME``
     - Isolated because the cookie is never presented to the other app
     - ``<prefix><sid>`` per app

``SESSION_SERIALIZATION_FORMAT`` is not a sharing boundary: ``json`` and
``msgpack`` sessions can be read by either reader, so a planned share may mix
the two during a migration.

Reviewing a configuration
-------------------------

Run the local check from the repository root; it prints the loaded prefix and
signer flag, the key each request actually touches, and the request result::

    .venv/bin/python .feedback/verify_shared_sessions.py

The acceptance tests cover the same matrix::

    .venv/bin/python -m pytest -q -o addopts= \
        tests/test_basic.py tests/test_cachelib.py tests/test_shared_store.py
