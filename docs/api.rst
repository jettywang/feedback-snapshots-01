API
---

Anything documented here is part of the public API that Flask-Session provides, unless otherwise indicated. Anything not documented here is considered internal or private and may change at any time.


.. module:: flask_session

.. autoclass:: Session
   :members: init_app

.. autoclass:: flask_session.base.ServerSideSession

.. autoclass:: flask_session.base.ServerSideSessionInterface
   :members: regenerate

.. autoclass:: flask_session.redis.RedisSessionInterface
.. autoclass:: flask_session.memcached.MemcachedSessionInterface
.. autoclass:: flask_session.filesystem.FileSystemSessionInterface
.. autoclass:: flask_session.cachelib.CacheLibSessionInterface
.. autoclass:: flask_session.mongodb.MongoDBSessionInterface
.. autoclass:: flask_session.sqlalchemy.SqlAlchemySessionInterface
.. autoclass:: flask_session.dynamodb.DynamoDBSessionInterface
.. autoclass:: flask_session.postgresql.PostgreSqlSessionInterface

Health evidence
---------------

These helpers add a writable proof on top of a read-only storage check.

.. autoclass:: flask_session.health.SessionStorageHealth
   :members: check, check_read_only, check_recovery, cleanup

.. autoclass:: flask_session.health.HealthReport
   :members: as_dict, raise_for_status, stage_ok, read_step_ok

.. autofunction:: flask_session.health.check_session_storage

.. autofunction:: flask_session.health.register_health_command
