:mod:`~ncclient.operations` -- Everything RPC
=============================================

.. module:: ncclient.operations
    :synopsis: Everything RPC

.. autoclass:: RaiseMode
    :members: NONE, ERRORS, ALL

Base classes
------------

.. autoclass:: RPC
    :members: DEPENDS, REPLY_CLS, _assert, _request, request, event, error, reply, raise_mode, is_async, timeout, huge_tree

.. autoclass:: RPCReply
    :members: xml, ok, error, errors, _parsing_hook

.. autoexception:: RPCError
    :show-inheritance:
    :members: type, severity, tag, path, message, info

Operations
----------

Retrieval
..........

.. autoclass:: Get
    :members: request
    :show-inheritance:

    .. autoattribute:: REPLY_CLS

.. autoclass:: GetConfig
    :members: request
    :show-inheritance:

    .. autoattribute:: REPLY_CLS

.. autoclass:: GetReply
    :show-inheritance:
    :members: data, data_ele, data_xml

.. autoclass:: Dispatch
    :members: request
    :show-inheritance:

    .. autoattribute:: REPLY_CLS

.. autoclass:: GetSchema
    :members: request
    :show-inheritance:

    .. autoattribute:: REPLY_CLS

Editing
........

.. autoclass:: EditConfig
    :members: request
    :show-inheritance:

.. autoclass:: DeleteConfig
    :members: request
    :show-inheritance:

.. autoclass:: CopyConfig
    :members: request
    :show-inheritance:

.. autoclass:: Validate
    :members: request
    :show-inheritance:

.. autoclass:: Commit
    :members: request
    :show-inheritance:

.. autoclass:: DiscardChanges
    :members: request
    :show-inheritance:

.. autoclass:: CancelCommit
    :members: request
    :show-inheritance:

Flowmon
........

.. autoclass:: PoweroffMachine
    :members: request
    :show-inheritance:

.. autoclass:: RebootMachine
    :members: request
    :show-inheritance:

Locking
........

.. autoclass:: Lock
    :members: request
    :show-inheritance:

.. autoclass:: Unlock
    :members: request
    :show-inheritance:

Session
........

.. autoclass:: CloseSession
    :members: request
    :show-inheritance:

.. autoclass:: KillSession
    :members: request
    :show-inheritance:

Subscribing
............

.. autoclass:: CreateSubscription
    :members: request
    :show-inheritance:

Guarded publish
---------------

An optional pre-commit check for rolling an approved configuration out to a
fleet. Each device re-confirms the approval preconditions against its actual
effective datastore immediately before the change becomes effective. When the
preconditions no longer hold, the advertised capabilities are insufficient, or
the baseline changed while the change was queued, the device is *held* for
manual review and no ``commit`` RPC is sent.

Candidate modifications (staged but not yet effective) and effective
configuration are reported separately, and the receipt names the datastore
that was actually allowed for the change.

.. autoclass:: PublishGuard
    :members: publish

.. autoclass:: PublishReceipt
    :members:

.. autoclass:: Precondition
    :members: evaluate

.. autoclass:: PreconditionResult
    :members:

.. autofunction:: xpath_precondition

.. autofunction:: config_fingerprint

.. autofunction:: publish_fleet

Exceptions
----------

.. autoexception:: OperationError
    :show-inheritance:

.. autoexception:: MissingCapabilityError
    :show-inheritance:

.. autoexception:: TimeoutExpiredError
    :show-inheritance:

