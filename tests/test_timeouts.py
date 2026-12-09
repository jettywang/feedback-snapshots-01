import pytest

import httpx


@pytest.mark.anyio
async def test_read_timeout(server):
    timeout = httpx.Timeout(None, read=1e-6)

    async with httpx.AsyncClient(timeout=timeout) as client:
        with pytest.raises(httpx.ReadTimeout):
            await client.get(server.url.copy_with(path="/slow_response"))


@pytest.mark.anyio
async def test_write_timeout(server):
    timeout = httpx.Timeout(None, write=1e-6)

    async with httpx.AsyncClient(timeout=timeout) as client:
        with pytest.raises(httpx.WriteTimeout):
            data = b"*" * 1024 * 1024 * 100
            await client.put(server.url.copy_with(path="/slow_response"), content=data)


@pytest.mark.anyio
@pytest.mark.network
async def test_connect_timeout(server):
    timeout = httpx.Timeout(None, connect=1e-6)

    async with httpx.AsyncClient(timeout=timeout) as client:
        with pytest.raises(httpx.ConnectTimeout):
            # See https://stackoverflow.com/questions/100841/
            await client.get("http://10.255.255.1/")


@pytest.mark.anyio
async def test_pool_timeout(server):
    limits = httpx.Limits(max_connections=1)
    timeout = httpx.Timeout(None, pool=1e-4)

    async with httpx.AsyncClient(limits=limits, timeout=timeout) as client:
        with pytest.raises(httpx.PoolTimeout):
            async with client.stream("GET", server.url):
                await client.get(server.url)


@pytest.mark.anyio
async def test_async_client_new_request_send_timeout(server):
    timeout = httpx.Timeout(1e-6)

    async with httpx.AsyncClient(timeout=timeout) as client:
        with pytest.raises(httpx.TimeoutException):
            await client.send(
                httpx.Request("GET", server.url.copy_with(path="/slow_response"))
            )


@pytest.mark.anyio
async def test_total_timeout_on_slow_response(server):
    # Generous per-operation timeouts, but a short overall budget. The overall
    # budget must cut the request off even though no single phase timed out.
    timeout = httpx.Timeout(10.0, total=0.3)

    async with httpx.AsyncClient(timeout=timeout) as client:
        with pytest.raises(httpx.TotalTimeout):
            await client.get(server.url.copy_with(path="/slow_response"))


@pytest.mark.anyio
async def test_total_timeout_while_streaming(server):
    timeout = httpx.Timeout(10.0, total=0.3)

    async with httpx.AsyncClient(timeout=timeout) as client:
        with pytest.raises(httpx.TotalTimeout):
            async with client.stream(
                "GET", server.url.copy_with(path="/slow_response")
            ) as response:
                await response.aread()


@pytest.mark.anyio
async def test_total_timeout_does_not_mask_phase_timeout(server):
    # A short per-phase timeout that fires while the overall budget still has
    # time remaining must keep its dedicated exception type.
    timeout = httpx.Timeout(10.0, read=0.05, total=5.0)

    async with httpx.AsyncClient(timeout=timeout) as client:
        with pytest.raises(httpx.ReadTimeout):
            await client.get(server.url.copy_with(path="/slow_response"))


@pytest.mark.anyio
async def test_total_timeout_caps_pool_wait(server):
    limits = httpx.Limits(max_connections=1)
    # The overall budget is shorter than the (generous) pool timeout, so an
    # exhausted pool surfaces as TotalTimeout rather than PoolTimeout.
    timeout = httpx.Timeout(10.0, pool=5.0, total=0.1)

    async with httpx.AsyncClient(limits=limits, timeout=timeout) as client:
        with pytest.raises(httpx.TotalTimeout):
            async with client.stream("GET", server.url):
                await client.get(server.url)


@pytest.mark.anyio
async def test_pool_timeout_remains_distinct_without_total(server):
    limits = httpx.Limits(max_connections=1)
    timeout = httpx.Timeout(5.0, pool=1e-4)

    async with httpx.AsyncClient(limits=limits, timeout=timeout) as client:
        with pytest.raises(httpx.PoolTimeout):
            async with client.stream("GET", server.url):
                await client.get(server.url)


@pytest.mark.anyio
async def test_fast_request_completes_within_total_budget(server):
    timeout = httpx.Timeout(10.0, total=5.0)

    async with httpx.AsyncClient(timeout=timeout) as client:
        response = await client.get(server.url)
        assert response.status_code == 200


@pytest.mark.anyio
async def test_total_timeout_is_a_timeout_exception():
    assert issubclass(httpx.TotalTimeout, httpx.TimeoutException)


def test_total_timeout_defaults_to_disabled():
    # Without an explicit `total`, requests carry no overall deadline and the
    # behaviour matches the historical per-operation-only timeouts.
    timeout = httpx.Timeout(5.0)
    assert timeout.total is None

    with httpx.Client(
        transport=httpx.MockTransport(lambda request: httpx.Response(200)),
        timeout=timeout,
    ) as client:
        response = client.get("http://localhost/")
        assert response.status_code == 200
        assert "total_deadline" not in response.request.extensions


def test_sync_total_timeout_on_slow_response(server):
    timeout = httpx.Timeout(10.0, total=0.3)

    with httpx.Client(timeout=timeout) as client:
        with pytest.raises(httpx.TotalTimeout):
            client.get(server.url.copy_with(path="/slow_response"))


def test_sync_total_timeout_does_not_mask_phase_timeout(server):
    timeout = httpx.Timeout(10.0, read=0.05, total=5.0)

    with httpx.Client(timeout=timeout) as client:
        with pytest.raises(httpx.ReadTimeout):
            client.get(server.url.copy_with(path="/slow_response"))


def test_sync_fast_request_completes_within_total_budget(server):
    timeout = httpx.Timeout(10.0, total=5.0)

    with httpx.Client(timeout=timeout) as client:
        response = client.get(server.url)
        assert response.status_code == 200
