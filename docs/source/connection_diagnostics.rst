Connection diagnostics
======================

.. module:: ncclient.transport.diagnostics
    :synopsis: Connection stage diagnostics shared by transports

After a device certificate rotation, failures at different layers can look
alike from the caller's perspective: every one raises a transport error.  A
connection trace makes the last *confirmed* fact explicit, independently of
the exception class.

Stages
------

An attempt moves through these stages in order:

``preflight``
    Local arguments are present (host/socket, certificate, protocol, etc.).

``remote_verification``
    The transport's trust decision succeeded.  For TLS this is certificate,
    CA, and hostname verification during the handshake.  For SSH this is
    host-key verification against ``known_hosts``, ``hostkey_b64``, or an
    ``unknown_host_cb`` decision.  If verification is deliberately disabled,
    the stage is recorded as *skipped*, not confirmed.

``transport_established``
    The connection and authenticated channel exist.  For TLS this means TCP
    connect plus handshake.  For SSH this means socket, SSH negotiation,
    authentication, and NETCONF subsystem.

``device_capabilities``
    The NETCONF ``<hello>`` was received and its capabilities parsed.

Reading a failure
-----------------

A failed ``connect`` raises :class:`~ncclient.transport.errors.TransportError`
(or a subclass).  The error carries an immutable snapshot::

    from ncclient import manager
    from ncclient.transport.errors import TransportError

    try:
        m = manager.connect_tls(host=..., certfile=..., protocol=...)
    except TransportError as exc:
        print(exc.trace.last_confirmed)   # last fact that was true
        print(exc.trace.failed_stage)     # stage that broke
        print(exc.trace.detail)           # human-readable reason
        print(exc.trace.evidence)         # identifiers for handoff

Evidence intentionally includes stable identifiers, not just prose:

* TLS: ``certfile``, ``certificate_sha256`` (file fingerprint), and on
  handshake failure ``verify_code``/``verify_message``.
* SSH: ``host_key_type`` and ``host_key_fingerprint`` for the presented
  server key, plus host/port/user.
* Successful sessions: ``session_id`` and ``capability_count`` from the
  device's hello.

A successful ``Manager`` exposes the same record as
:attr:`~ncclient.manager.Manager.connection_trace`; ``last_confirmed`` is
``device_capabilities`` and ``succeeded`` is ``True``.  This lets a working
session serve as a control when another device or profile fails.

Fault matrix
------------

The matrix below is exercised by
``test/unit/transport/test_diagnostics.py`` using only local doubles.  The
"last confirmed" column is the fact an operator can rely on when escalating.

.. list-table::
   :header-rows: 1

   * - Transport / fault
     - Last confirmed
     - Failed stage
     - Evidence that matters
   * - TLS: host or certfile omitted
     - *none*
     - ``preflight``
     - missing parameter name
   * - TLS: certificate/key pair unusable
     - ``preflight``
     - ``remote_verification``
     - ``certfile``, ``certificate_sha256``
   * - TLS: server rejects client certificate or hostname
     - ``preflight``
     - ``remote_verification``
     - ``verify_code``, ``verify_message``, cert fingerprint
   * - TLS: TCP connect fails
     - ``preflight``
     - ``transport_established``
     - host, port
   * - TLS: hello timeout or malformed hello
     - ``transport_established``
     - ``device_capabilities``
     - timeout or hello error type
   * - SSH: host or socket omitted
     - *none*
     - ``preflight``
     - missing parameter name
   * - SSH: host key unknown/mismatched
     - ``preflight``
     - ``remote_verification``
     - ``host_key_type``, ``host_key_fingerprint``
   * - SSH: authentication rejected
     - ``preflight``
     - ``transport_established``
     - host, port, username
   * - SSH: socket/negotiation/subsystem fails
     - ``preflight`` or ``remote_verification``
     - ``transport_established``
     - host, port
   * - SSH: hello timeout or malformed hello
     - ``transport_established``
     - ``device_capabilities``
     - timeout or hello error type
   * - Control: any transport, capabilities acquired
     - ``device_capabilities``
     - *none*
     - ``session_id``, ``capability_count``

Why two failed managers can need different owners
-------------------------------------------------

Do not route both failures to the same person just because both used
``manager``.  The trace distinguishes the trust boundary from the device
boundary:

* A TLS failure whose last confirmed fact is ``preflight`` and whose failed
  stage is ``remote_verification`` is a certificate/CA/hostname problem.
  Hand it to whoever controls the certificate material and the device's TLS
  trust configuration.  The ``certificate_sha256`` identifies the exact
  client certificate that was attempted, including a temporary one.
* A TLS failure whose last confirmed fact is ``transport_established`` and
  whose failed stage is ``device_capabilities`` means trust and the socket
  were already fine; the device did not deliver a valid NETCONF hello.  Hand
  it to the NETCONF/device configuration owner, not the PKI owner.
* An SSH failure at ``remote_verification`` is a host-key/known-hosts
  problem for the SSH trust owner; an SSH failure at ``transport_established``
  after ``preflight`` is authentication or subsystem/network configuration.
  An SSH failure at ``device_capabilities`` again belongs to NETCONF
  configuration.

When one manager is stopped at ``remote_verification`` and another at
``device_capabilities``, the second has already proven the trust decision
and transport.  That is positive evidence that the certificate change is
not the remaining cause for the second session; only the device capability
exchange is.  Escalating both to the certificate team would discard that
distinction and slow down the device-side fix.

A working session as control
----------------------------

A session that reached ``device_capabilities`` is a control: it proves the
client certificate, trust chain, and transport are accepted by that device
profile.  Comparing its ``connection_trace.evidence`` with a failing
session's evidence isolates what changed.  In particular, comparing
``certificate_sha256`` values distinguishes "old temporary certificate"
from "the replacement certificate" without relying on file timestamps.

Local evidence
--------------

The focused tests use local connection doubles and existing repository
certificates, so they need no device or network::

    .venv/bin/python -m pytest -q -o addopts= test/unit/transport/test_diagnostics.py
    .venv/bin/python -m pytest -q -o addopts= test/unit/transport

To print the same matrix directly from the local doubles::

    .venv/bin/python -m test.unit.transport.connection_evidence

Current output (2026-12-01, local macOS, repository test certificates)::

    #    scenario                                                   last_confirmed         failed_stage           outcome
    1    tls_preflight_failure_has_no_confirmed_stage               none                   preflight              failure
    2    tls_bad_certificate_pair_is_remote_verification            preflight              remote_verification    failure
    3    tls_connect_failure_is_transport_established               preflight              transport_established  failure
    4    tls_handshake_failure_is_remote_verification                preflight              remote_verification    failure
    5    tls_capability_timeout_records_established_transport       transport_established  device_capabilities    failure
    6    tls_capabilities_acquired_control_session                  device_capabilities    none                   success
    7    ssh_preflight_failure                                      none                   preflight              failure
    8    ssh_unknown_host_key_is_remote_verification                preflight              remote_verification    failure
    9    ssh_auth_failure_is_transport_established                  preflight              transport_established  failure
    10   ssh_capability_timeout                                     transport_established  device_capabilities    failure
    11   ssh_capabilities_acquired_control_session                  device_capabilities    none                   success

The two ``success`` rows are the control sessions: each reached
``device_capabilities`` and parsed the local hello.  The temporary
certificate identifier is visible on TLS failures as
``evidence['certificate_sha256']``.  No credentials or live endpoints are
involved.
