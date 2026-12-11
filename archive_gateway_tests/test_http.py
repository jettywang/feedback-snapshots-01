"""End-to-end HTTP behavior through the Litestar ASGI stack."""

from __future__ import annotations

import hashlib
import json

import pytest


@pytest.mark.anyio
async def test_health_and_manifest(test_client, data_dir):
    async with test_client as client:
        response = await client.get("/healthz")
        assert response.status_code == 200
        response = await client.get("/manifest")
        assert response.status_code == 200
        assert "large.bin" in response.json()


@pytest.mark.anyio
async def test_small_request_roundtrip_and_digest(test_client):
    async with test_client as client:
        manifest = (await client.get("/manifest")).json()
        name = next(key for key in manifest if key.startswith("small/"))
        response = await client.get(f"/small/{name}")
        assert response.status_code == 200
        assert response.headers["x-content-sha256"] == manifest[name]["sha256"]
        assert hashlib.sha256(response.content).hexdigest() == manifest[name]["sha256"]
        assert response.headers["x-route-backend"] in {"a", "b"}


@pytest.mark.anyio
async def test_streaming_download_complete_with_digest(test_client):
    from archive_gateway.envelope import MARKER, parse_envelope

    async with test_client as client:
        manifest = (await client.get("/manifest")).json()
        expected = manifest["large.bin"]
        async with client.stream("GET", "/files/large.bin") as response:
            assert response.status_code == 200
            assert response.headers["x-content-sha256"] == expected["sha256"]
            raw = b"".join([chunk async for chunk in response.aiter_bytes()])
        envelope = parse_envelope(raw)
        assert envelope.backend in {"a", "b"}
        assert isinstance(envelope.generation, int)
        assert len(envelope.body) == expected["size"]
        assert hashlib.sha256(envelope.body).hexdigest() == expected["sha256"]
        assert envelope.sha256 == expected["sha256"]


@pytest.mark.anyio
async def test_response_head_and_tail_framing(test_client):
    from archive_gateway.envelope import MARKER

    async with test_client as client:
        async with client.stream("GET", "/files/large.bin") as response:
            raw = b"".join([chunk async for chunk in response.aiter_bytes()])
    assert raw.startswith(MARKER + b'{"backend":"')
    assert raw.rstrip().endswith(b'}')
    assert raw.count(MARKER) == 2
    assert b'"sha256":"' in raw


@pytest.mark.anyio
async def test_mode_switch_admin(test_client):
    async with test_client as client:
        response = await client.post("/admin/mode", json={"mode": "a"})
        assert response.status_code in (200, 201)
        payload = response.json()
        assert payload["mode"] == "a" and payload["generation"] == 1

        status = (await client.get("/admin/status")).json()
        assert status["mode"] == "a"
        for backend in status["backends"].values():
            assert "large" in backend and "small" in backend

        bad = await client.post("/admin/mode", json={"mode": "nope"})
        assert bad.status_code == 400


@pytest.mark.anyio
async def test_small_lane_independent_from_large_lane(test_client):
    async with test_client as client:
        # Pin routing to backend a and fill its large lane with parked reads.
        await client.post("/admin/mode", json={"mode": "a"})
        await client.post("/admin/fault", json={"backend": "a", "block": True})
        manifest = (await client.get("/manifest")).json()
        small_name = next(key for key in manifest if key.startswith("small/"))

        async def hold_large_slot():
            async with client.stream("GET", "/files/large.bin") as response:
                async for _ in response.aiter_bytes():
                    pass

        async with anyio_create_task_group(hold_large_slot, count=3):
            import anyio

            await anyio.sleep(0.2)
            status = (await client.get("/admin/status")).json()
            assert status["backends"]["a"]["large"]["borrowed"] == 3
            # The small lane has its own limiter and stays responsive.
            response = await client.get(f"/small/{small_name}")
            assert response.status_code == 200

        await client.post("/admin/fault", json={"backend": "a", "block": False})
        await client.post("/admin/mode", json={"mode": "both"})


@pytest.mark.anyio
async def test_drain_frees_quota_observed_in_status(test_client):
    async with test_client as client:
        await client.post("/admin/mode", json={"mode": "a"})
        await client.post("/admin/fault", json={"backend": "a", "block": True})

        async def hold():
            async with client.stream("GET", "/files/large.bin") as response:
                async for _ in response.aiter_bytes():
                    pass

        import anyio

        async with anyio.create_task_group() as tg:
            tg.start_soon(hold)
            await anyio.sleep(0.2)
            status = (await client.get("/admin/status")).json()
            assert status["backends"]["a"]["large"]["borrowed"] >= 1
            drain = await client.post("/admin/drain", json={"backend": "a"})
            assert drain.status_code in (200, 201) and drain.json()["cancelled"]
            await anyio.sleep(0.3)

        status = (await client.get("/admin/status")).json()
        assert status["backends"]["a"]["large"]["borrowed"] == 0
        await client.post("/admin/fault", json={"backend": "a", "block": False})
        await client.post("/admin/mode", json={"mode": "both"})


@pytest.mark.anyio
async def test_unknown_member_404(test_client):
    async with test_client as client:
        assert (await client.get("/small/nope.bin")).status_code == 404
        assert (await client.get("/meta/nope.bin")).status_code == 404


@pytest.mark.anyio
async def test_audit_endpoint_lists_syscalls(test_client):
    async with test_client as client:
        await client.get("/small/large.bin")
        audit = (await client.get("/admin/audit")).json()
        ops = {entry["op"] for entry in audit["a"] + audit["b"]}
        assert {"open", "getmember", "read", "close"} & ops


# -- helper ----------------------------------------------------------------

from contextlib import asynccontextmanager  # noqa: E402


@asynccontextmanager
async def anyio_create_task_group(worker, *, count: int):
    import anyio

    async with anyio.create_task_group() as tg:
        for _ in range(count):
            tg.start_soon(worker)
        yield
        tg.cancel_scope.cancel()
