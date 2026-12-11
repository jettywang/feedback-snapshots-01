"""Litestar application exposing the dual-route archive gateway."""

from __future__ import annotations

import hashlib
import os
from typing import Any

import anyio
from litestar import Litestar, MediaType, Request, Response, get, post
from litestar.datastructures import State
from litestar.params import FromPath
from litestar.response import Stream

from archive_gateway.backend import (
    BackendDisabled,
    MemberNotFound,
    QuotaExhausted,
)
from archive_gateway.router import MODES, NoHealthyBackend, UnknownMode
from archive_gateway.state import GatewayState, build_state


def _json(status: int, payload: dict[str, Any]) -> Response:
    return Response(payload, status_code=status, media_type=MediaType.JSON)


def _error(message: str, status: int) -> Response:
    return _json(status, {"error": message, "status": status})


def _normalize_member(member: str) -> str:
    """Strip the leading slash that the ``:path`` converter adds."""
    return member.lstrip("/")


def _exception_handler(request: Request, exc: Exception) -> Response:
    if isinstance(exc, MemberNotFound):
        return _error(str(exc), 404)
    if isinstance(exc, QuotaExhausted):
        return _error(str(exc), 503)
    if isinstance(exc, (BackendDisabled, NoHealthyBackend)):
        return _error(str(exc), 502)
    if isinstance(exc, UnknownMode):
        return _error(str(exc), 400)
    return _error(repr(exc), 500)


async def _stream_member(state: GatewayState, member: str, kind: str):
    """Open a read under a cancel scope and yield an envelope stream.

    Framing: a one-line JSON header (``GW1`` marker, backend, generation),
    the raw member bytes unchanged, then a one-line JSON trailer carrying the
    running SHA-256.  The scope is registered with the backend so the admin
    drain endpoint can cancel this exact read.  Whatever happens - full
    consumption, client disconnect, admin drain or a tar error - ``aclose``
    runs and the quota slot is returned.
    """
    marker = b"GW1\n"
    scope = anyio.CancelScope()
    with scope:
        snapshot, stream = await state.router.open_read(
            member, kind=kind, cancel_scope=scope
        )
        digest = hashlib.sha256()
        try:
            yield (
                marker
                + (
                    f'{{"backend":"{snapshot.backend.name}",'
                    f'"generation":{snapshot.generation}}}\n'
                ).encode()
            )
            async for chunk in stream:
                digest.update(chunk)
                yield chunk
            yield b"\n" + marker + b'{"sha256":"' + digest.hexdigest().encode() + b'"}\n'
        finally:
            await stream.aclose(cancelled=scope.cancel_called)


# -- public routes ---------------------------------------------------------


@get("/healthz", media_type=MediaType.JSON)
async def healthz() -> dict[str, str]:
    return {"status": "ok"}


@get("/manifest", media_type=MediaType.JSON)
async def get_manifest(state: State) -> dict[str, Any]:
    gateway: GatewayState = state["gateway"]
    return {
        name: {"size": entry.size, "sha256": entry.sha256}
        for name, entry in sorted(gateway.manifest.items())
    }


@get("/meta/{member:path}", media_type=MediaType.JSON)
async def get_meta(state: State, member: FromPath[str]) -> dict[str, Any]:
    gateway: GatewayState = state["gateway"]
    member = _normalize_member(member)
    entry = gateway.manifest.get(member)
    if entry is None:
        raise MemberNotFound(f"unknown member {member!r}")
    return {"member": entry.name, "size": entry.size, "sha256": entry.sha256}


@get("/small/{member:path}")
async def get_small(state: State, member: FromPath[str]) -> Response:
    """Short, fully buffered read on the small-request quota lane."""
    gateway: GatewayState = state["gateway"]
    member = _normalize_member(member)
    entry = gateway.manifest.get(member)
    if entry is None:
        raise MemberNotFound(f"unknown member {member!r}")

    scope = anyio.CancelScope()
    with scope:
        snapshot, stream = await gateway.router.open_read(
            member, kind="small", cancel_scope=scope
        )
        try:
            data = await stream.read_all()
        finally:
            await stream.aclose(cancelled=scope.cancel_called)

    digest = hashlib.sha256(data).hexdigest()
    if digest != entry.sha256:
        return _error(f"digest mismatch for {member!r}", 502)
    return Response(
        data,
        media_type="application/octet-stream",
        headers={
            "Content-Length": str(len(data)),
            "X-Content-SHA256": digest,
            "X-Route-Backend": snapshot.backend.name,
            "X-Route-Generation": str(snapshot.generation),
        },
    )


@get("/files/{member:path}")
async def get_file(state: State, member: FromPath[str]) -> Stream:
    """Streamed read on the large-download quota lane."""
    gateway: GatewayState = state["gateway"]
    member = _normalize_member(member)
    entry = gateway.manifest.get(member)
    if entry is None:
        raise MemberNotFound(f"unknown member {member!r}")

    async def framed():
        async for chunk in _stream_member(gateway, member, kind="large"):
            yield chunk

    return Stream(
        framed,
        media_type="application/octet-stream",
        headers={
            "X-Content-SHA256": entry.sha256,
            "X-Expected-Size": str(entry.size),
        },
    )


# -- admin routes ----------------------------------------------------------


@post("/admin/mode", media_type=MediaType.JSON)
async def set_mode(state: State, request: Request) -> dict[str, Any]:
    gateway: GatewayState = state["gateway"]
    payload = await request.json()
    mode = payload.get("mode")
    if mode not in MODES:
        raise UnknownMode(f"unknown mode {mode!r}; expected one of {MODES}")
    router = gateway.router
    old_mode = router.current_mode()
    generation = router.set_mode(mode)
    gateway.record_switch(old_mode=old_mode, new_mode=mode, generation=generation)
    return {"mode": router.current_mode(), "generation": generation, "previous": old_mode}


@get("/admin/status", media_type=MediaType.JSON)
async def admin_status(state: State) -> dict[str, Any]:
    gateway: GatewayState = state["gateway"]
    router = gateway.router
    return {
        "mode": router.current_mode(),
        "generation": router.generation(),
        "history": list(gateway.history),
        "backends": {name: backend.stats() for name, backend in router.backends.items()},
        "pid": os.getpid(),
    }


@post("/admin/fault", media_type=MediaType.JSON)
async def admin_fault(state: State, request: Request) -> dict[str, Any]:
    gateway: GatewayState = state["gateway"]
    payload = await request.json()
    name = payload.get("backend", "a")
    backend = gateway.backends.get(name)
    if backend is None:
        raise MemberNotFound(f"unknown backend {name!r}")
    backend.inject_fault(fail=payload.get("fail"), delay=payload.get("delay"))
    if payload.get("block") is True:
        backend.block_reads()
    elif payload.get("block") is False:
        backend.unblock_reads()
    return {"backend": name, "fault": backend.stats()["fault"], "blocked": backend._block is not None}


@post("/admin/drain", media_type=MediaType.JSON)
async def admin_drain(state: State, request: Request) -> dict[str, Any]:
    gateway: GatewayState = state["gateway"]
    payload = await request.json()
    name = payload.get("backend", "a")
    backend = gateway.backends.get(name)
    if backend is None:
        raise MemberNotFound(f"unknown backend {name!r}")
    read_id = payload.get("id")
    cancelled = backend.drain(None if read_id is None else int(read_id))
    # Give cancelled tasks a tick to unwind and release their slots.
    await anyio.sleep(0)
    return {"backend": name, "cancelled": cancelled}


@get("/admin/audit", media_type=MediaType.JSON)
async def admin_audit(state: State) -> dict[str, Any]:
    gateway: GatewayState = state["gateway"]
    return {
        name: [
            {
                "ts": record.ts,
                "backend": record.backend,
                "member": record.member,
                "op": record.op,
                "path": record.path,
            }
            for record in backend.snapshot_audit()
        ]
        for name, backend in gateway.backends.items()
    }


def create_app(
    data_dir: str | None = None,
    *,
    large_quota: int = 4,
    small_quota: int = 16,
    acquire_timeout: float = 5.0,
) -> Litestar:
    if data_dir is None:
        data_dir = os.environ.get("ARCHIVE_GATEWAY_DATA", "data")
    gateway = build_state(
        data_dir,
        large_quota=large_quota,
        small_quota=small_quota,
        acquire_timeout=acquire_timeout,
    )
    return Litestar(
        route_handlers=[
            healthz,
            get_manifest,
            get_meta,
            get_small,
            get_file,
            set_mode,
            admin_status,
            admin_fault,
            admin_drain,
            admin_audit,
        ],
        state=State({"gateway": gateway}),
        exception_handlers={Exception: _exception_handler},
        debug=False,
    )


def __getattr__(name: str):
    if name == "app":
        return create_app()
    raise AttributeError(name)
