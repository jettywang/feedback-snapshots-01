:mod:`~ncclient.transport` -- Transport / Session layer
=======================================================

.. module:: ncclient.transport
    :synopsis: Transport / Session layer

Base types
-----------

.. autoclass:: Session
    :members: add_listener, remove_listener, get_listener_instance, client_capabilities, server_capabilities, connected, id

.. autoclass:: SessionListener
    :members: callback, errback

SSH session implementation
--------------------------

.. autofunction:: ncclient.transport.ssh.default_unknown_host_cb

.. autoclass:: ncclient.transport.ssh.SSHSession
    :show-inheritance:
    :members: load_known_hosts, close, transport

    .. automethod:: connect(host[, port=830, timeout=None, unknown_host_cb=default_unknown_host_cb, username=None, password=None, key_filename=None, allow_agent=True, hostkey_verify=True, hostkey=None, look_for_keys=True, ssh_config=None, bind_addr=None])

Errors
------

.. autoexception:: TransportError
    :show-inheritance:

.. autoexception:: SessionCloseError
    :show-inheritance:

.. autoexception:: SSHError
    :show-inheritance:

.. autoexception:: AuthenticationError
    :show-inheritance:

.. autoexception:: SSHUnknownHostError
    :show-inheritance:

Connection scope admission
--------------------------

A device management entry point can be reached over a local socket, a TLS or
SSH session on the dedicated (private) network, or a plain remote endpoint.
The admission layer lets a caller declare the scope it expects and verifies
that the channel actually selected, together with the device identity, is
admitted under one policy. The legacy ``transport`` keyword keeps its original
meaning and never drives an admission decision.

.. autoclass:: ncclient.transport.policy.ConnectionScope
    :members:

.. autoclass:: ncclient.transport.policy.TransportKind
    :members:

.. autoclass:: ncclient.transport.policy.DeviceIdentity
    :members:

.. autoclass:: ncclient.transport.policy.AdmissionDecision
    :members:

.. autoclass:: ncclient.transport.policy.ConnectionPolicy
    :members:

.. autoclass:: ncclient.transport.policy.ConnectionDouble
    :members:

.. autofunction:: ncclient.transport.policy.classify_host

.. autofunction:: ncclient.transport.policy.transport_scope

.. autoexception:: ConnectionScopeError
    :show-inheritance:
