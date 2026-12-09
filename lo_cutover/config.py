"""Connection configuration for the two independent PostgreSQL clusters.

The laboratory fixture (``.feedback/lab.py``) and the reviewer's local dual
cluster harness both expose the same environment contract:

* ``LAB_OLD_HOST`` / ``LAB_OLD_PORT`` -- the source (legacy) cluster;
* ``LAB_NEW_HOST`` / ``LAB_NEW_PORT`` -- the target (new authority) cluster;
* ``LAB_USER`` / ``LAB_PASSWORD`` / ``LAB_DB`` -- shared credentials.

Explicit ``LO_OLD_DSN`` / ``LO_NEW_DSN`` overrides are also honoured so the
service can be pointed at arbitrary clusters from probes.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import os
from typing import Any, Iterator, Mapping

import psycopg


@dataclass(frozen=True)
class ClusterConfig:
    """Coordinates of one PostgreSQL cluster."""

    role: str
    host: str = ""
    port: int = 5432
    dbname: str = "lab"
    user: str = "lab"
    password: str | None = "lab"
    connect_timeout: int = 8
    dsn: str | None = None

    def connect_kwargs(self) -> dict[str, Any]:
        if self.dsn:
            return {"dsn": self.dsn, "connect_timeout": self.connect_timeout}
        kwargs: dict[str, Any] = {
            "host": self.host,
            "port": self.port,
            "dbname": self.dbname,
            "user": self.user,
            "connect_timeout": self.connect_timeout,
            "autocommit": False,
        }
        if self.password:
            kwargs["password"] = self.password
        return kwargs

    @contextmanager
    def connection(self) -> Iterator[psycopg.Connection[Any]]:
        """Open a short-lived connection.

        Every unit of work gets its own connection so the service is safe to
        share across threads and independent processes; psycopg connections
        themselves are not meant to be shared between concurrent threads.
        """
        conn = psycopg.connect(**self.connect_kwargs())
        try:
            yield conn
        finally:
            conn.close()


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, "") or default)
    except ValueError:
        return default


def env_cluster(role: str) -> ClusterConfig:
    """Build a :class:`ClusterConfig` from the ``LAB_*`` environment."""
    role_upper = role.upper()
    dsn_override = os.environ.get(f"LO_{role_upper}_DSN")
    if dsn_override:
        return ClusterConfig(role=role, dsn=dsn_override)
    host = os.environ.get(f"LAB_{role_upper}_HOST")
    if not host:
        raise RuntimeError(
            f"LAB_{role_upper}_HOST is not set; run inside the laboratory "
            "fixture or provide LO_{role_upper}_DSN"
        )
    return ClusterConfig(
        role=role,
        host=host,
        port=_env_int(f"LAB_{role_upper}_PORT", 5432),
        dbname=os.environ.get("LAB_DB", "lab"),
        user=os.environ.get("LAB_USER", "lab"),
        password=os.environ.get("LAB_PASSWORD") or None,
    )


def env_configs() -> tuple[ClusterConfig, ClusterConfig]:
    return env_cluster("old"), env_cluster("new")


def coerce_config(role: str, spec: ClusterConfig | Mapping[str, Any] | str | None) -> ClusterConfig:
    """Normalise a constructor argument into a :class:`ClusterConfig`.

    Accepts ``None`` (read the environment), a :class:`ClusterConfig`, a
    mapping of ``psycopg.connect`` kwargs, or a DSN string.
    """
    if spec is None:
        return env_cluster(role)
    if isinstance(spec, ClusterConfig):
        return spec
    if isinstance(spec, str):
        return ClusterConfig(role=role, dsn=spec)
    if isinstance(spec, Mapping):
        data = dict(spec)
        dsn = data.pop("dsn", None)
        if dsn:
            return ClusterConfig(role=role, dsn=str(dsn), **{
                k: v for k, v in data.items()
                if k in ("connect_timeout",)
            })
        return ClusterConfig(
            role=role,
            host=str(data.get("host", "")),
            port=int(data.get("port", 5432)),
            dbname=str(data.get("dbname", data.get("db", "lab"))),
            user=str(data.get("user", "lab")),
            password=data.get("password") or None,
            connect_timeout=int(data.get("connect_timeout", 8)),
        )
    raise TypeError(f"unsupported cluster configuration for {role!r}: {type(spec)!r}")
