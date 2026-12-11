"""Focused diagnostic: slow long-stream drain rate under read/write patterns.

Env DIAG_MODE:
  A = client readexactly(4096) tight, default TCP options (reproduces crawl)
  B = client reader.read(65536) tight
  C = mode A + TCP_NODELAY on both sockets
  D = mode B + TCP_NODELAY
Each run: 1s slow lead-in (client reads 4KB/20ms), then full-speed drain of
DIAG_BYTES (default 8 MiB) with a hard per-variant deadline.
"""
import asyncio, os, socket, time, sys
import uvloop

MODE = os.environ.get("DIAG_MODE", "A")
TOTAL = int(os.environ.get("DIAG_BYTES", str(8 * 1024 * 1024)))
LEAD = float(os.environ.get("DIAG_LEAD", "1.0"))
DEADLINE = float(os.environ.get("DIAG_DEADLINE", "12"))
NODELAY = MODE in ("C", "D")
BIGREAD = MODE in ("B", "D")
FRAME = 128
BATCH = 64

def log(*a): print(f"[diag {MODE} t={time.monotonic()-T0:.2f}]", *a, flush=True)
T0 = time.monotonic()

async def server(reader, writer):
    sock = writer.transport.get_extra_info("socket")
    if NODELAY: sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    try: sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 131072)
    except OSError: pass
    payload = bytes((i % 251 for i in range(FRAME)))
    sent = 0; seq = 0; buf = bytearray()
    qmax = 0
    async def sampler():
        nonlocal qmax
        while True:
            await asyncio.sleep(0.05)
            q = writer.transport.get_write_buffer_size()
            qmax = max(qmax, q)
    st = asyncio.create_task(sampler())
    try:
        while sent < TOTAL:
            for _ in range(BATCH):
                buf.extend(payload); seq += 1
            writer.write(bytes(buf)); buf.clear()
            await writer.drain()
            sent += FRAME * BATCH
        await writer.drain()
        log("server sent all", sent, "qmax", qmax)
    except Exception as e:
        log("server error", repr(e))
    finally:
        st.cancel()

async def client():
    reader, writer = await asyncio.open_connection("127.0.0.1", PORT)
    sock = writer.transport.get_extra_info("socket")
    if NODELAY: sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    try: sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16384)
    except OSError: pass
    received = 0; last = 0; last_t = time.monotonic(); reads = 0
    deadline = time.monotonic() + DEADLINE
    while received < TOTAL and time.monotonic() < deadline:
        if BIGREAD:
            chunk = await reader.read(65536)
        else:
            want = min(4096, TOTAL - received)
            try: chunk = await reader.readexactly(want)
            except asyncio.IncompleteReadError as e: chunk = e.partial
        if not chunk: break
        received += len(chunk); reads += 1
        now = time.monotonic()
        if received - last >= 1 << 20:
            rate = (received - last) / max(1e-9, now - last_t) / 1024
            log(f"recv {received//1024}KB reads={reads} window_rate={rate:.0f}KB/s")
            last = received; last_t = now
        if time.monotonic() - T0 < LEAD:
            await asyncio.sleep(0.02)
    dt = time.monotonic() - T0
    log(f"DONE received={received}/{TOTAL} reads={reads} elapsed={dt:.2f} "
        f"avg={received/1024/max(dt,1e-9):.0f}KB/s complete={received==TOTAL}")
    writer.close()
    return received == TOTAL

async def main():
    global PORT
    srv = await asyncio.start_server(server, "127.0.0.1", 0)
    PORT = srv.sockets[0].getsockname()[1]
    log("start nodelay", NODELAY, "bigread", BIGREAD)
    ok = await asyncio.wait_for(client(), timeout=DEADLINE + 3)
    srv.close(); await srv.wait_closed()
    log("RESULT", "PASS" if ok else "FAIL")
    return 0 if ok else 2

PORT = 0
sys.exit(uvloop.run(main()))
