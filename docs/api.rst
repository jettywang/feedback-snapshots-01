
API Reference
=============

.. module:: aiosqlite

Connection
----------

.. autofunction:: connect

.. autoclass:: Connection
    :special-members: __aenter__, __aexit__, __await__

Transaction boundaries
----------------------

A :class:`Connection` proxies a single ``sqlite3.Connection`` on one worker
thread.  The internal FIFO queue serializes individual calls, but the multiple
statements of one coroutine can interleave with those of another coroutine
sharing the same connection on SQLite's single transaction and savepoint
stack.  Use :meth:`Connection.transaction` to bound each task's durable unit
and :meth:`Connection.savepoint` for internal, retractable steps:

.. code-block:: python

    async with db.transaction():
        await db.execute("insert into jobs (id) values (?)", [job_id])
        async with db.savepoint("step") as sp:
            await db.execute("insert into steps (job_id) values (?)", [job_id])
            if failed:
                await sp.rollback()
        await db.commit()

The context holds a per-connection coordination guard for its lifetime, so
units from different coroutines never overlap.  The boundary is a uniquely
named savepoint; releasing the outermost savepoint commits the unit, while a
failed block rolls back only that unit.

.. autoclass:: Savepoint
    :members:

.. automethod:: Connection.transaction
.. automethod:: Connection.savepoint

Cursors
-------

.. autoclass:: aiosqlite.cursor.Cursor
    :special-members: __aiter__, __anext__, __aenter__, __aexit__

Errors
------

.. autoexception:: Warning
    :members:

.. autoexception:: Error
    :members:

.. autoexception:: DatabaseError
    :members:

.. autoexception:: IntegrityError
    :members:

.. autoexception:: ProgrammingError
    :members:

.. autoexception:: OperationalError
    :members:

.. autoexception:: NotSupportedError
    :members:

Advanced
--------

.. autofunction:: register_adapter

.. autofunction:: register_converter

