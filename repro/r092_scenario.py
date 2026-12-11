"""R092 scenario: frame-batch shortening vs write-queue self-recovery.

Single uvloop process on loopback TCP:
  * one SLOW long-lived stream with a deterministic byte digest (same PID and
    same connection for the whole run; its reader throttles then speeds up);
  * many HEALTHY short request/response clients, measuring first-byte P99 and
    aggregate throughput per phase (baseline / short-peak-low-batch / recovery);
  * one CANCEL stream aborted mid-transfer, requiring exactly one terminal
    connection_lost notification.

The server frame sender coalesces FRAME-sized payloads into batches of
POLICY.batch frames per transport.write().  A short peak sets the batch to
LOW_BATCH; afterwards the DEFAULT batch is restored in the same process.

The last stdout line is ``R092_RESULT <json>``; exit 0 iff all thresholds
from the R092 acceptance are met.  Environment variables override sizes/timings.
"""
import asyncio
import contextlib
import hashlib
import json
import os
import socket
import sys
import time

import uvloop

FRAME = int(os.environ.get("R092_FRAME", "128"))
DEFAULT_BATCH = int(os.environ.get("R092_DEFAULT_BATCH", "64"))
LOW_BATCH = int(os.environ.get("R092_LOW_BATCH", "1"))
HEALTHY_CLIENTS = int(os.environ.get("R092_HEALTHY", "24"))
HEALTHY_ROUNDS = int(os.environ.get("R092_ROUNDS", "60"))
SLOW_TOTAL = int(os.environ.get("R092_SLOW_BYTES", 16 * 1024 * 1024))
SLOW_CHUNK = int(os.environ.get("R092_SLOW_CHUNK", "4096"))
SLOW_INTERVAL = float(os.environ.get("R092_SLOW_INTERVAL", "0.01"))
BASE_S = float(os.environ.get("R092_BASE_S", "3.0"))
PEAK_S = float(os.environ.get("R092_PEAK_S", "4.0"))
SPEEDUP_DELAY = float(os.environ.get("R092_SPEEDUP_DELAY", "1.0"))
OBSERVE_S = float(os.environ.get("R092_OBSERVE_S", "2.5"))
SLOW_TIMEOUT = float(os.environ.get("R092_SLOW_TIMEOUT", "60"))
INITIAL_S = float(os.environ.get("R092_INITIAL_S", "0.4"))
TTFB_RATIO_MAX = float(os.environ.get("R092_TTFB_RATIO", "1.2"))
QUEUE_CONVERGE_MAX = float(os.environ.get("R092_QUEUE_LIMIT", "2.0"))
TP_RATIO_MIN = float(os.environ.get("R092_TP_RATIO", "0.9"))
QUEUE_LOW = int(os.environ.get("R092_QUEUE_LOW", "16384"))

HOST = "127.0.0.1"
REPLY_HEAD = b"R092OK"  # 6 bytes; healthy reply = head + 1 request byte

assert SLOW_TOTAL % FRAME == 0


def monotonic():
    return time.monotonic()


def p99(values):
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = int(round(0.99 * (len(ordered) - 1)))
    return ordered[max(0, min(len(ordered) - 1, idx))]


class Policy:
    def __init__(self):
        self.batch = DEFAULT_BATCH
        self.history = []

    def set_batch(self, value, rel_t):
        self.history.append((round(rel_t, 4), self.batch, value))
        self.batch = value


POLICY = Policy()

# Shared measurements.
TTFB = {"baseline": [], "peak": [], "recovery": []}
EVENTS = []          # (rel_t, phase, reply_bytes, ttfb_seconds)
PHASE_T = {}         # phase -> (start_rel, end_rel)
SERVER_QUEUE = []    # (rel_t, server_slow_transport_queue_bytes)
CANCEL_LOST = 0
HEALTHY_ERRORS = 0
SLOW = {"bytes": 0, "digest_ok": False, "server_digest": None}
T0 = [0.0]


def relnow():
    return monotonic() - T0[0]


def phase_at(t):
    peak_start = INITIAL_S + BASE_S
    recovery_start = peak_start + PEAK_S
    if t < peak_start:
        return "baseline"
    if t < recovery_start:
        return "peak"
    return "recovery"


def make_frame(seq):
    prefix = seq.to_bytes(8, "little")
    return (prefix + bytes([seq & 0xFF]) * (FRAME - 8))[:FRAME]


async def sample_server_queue(writer, stop):
    while not stop.is_set():
        SERVER_QUEUE.append((relnow(), writer.transport.get_write_buffer_size()))
        await asyncio.sleep(0.02)


async def serve_healthy(reader, writer):
    sock = writer.transport.get_extra_info("socket")
    if sock is not None:
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
        except OSError:
            pass
    while True:
        try:
            req = await reader.readexactly(1)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, ConnectionError):
            break
        t0 = monotonic()
        writer.write(REPLY_HEAD + req)
        await writer.drain()
        # Server-side first-byte time is not what clients measure; the client
        # records TTFB.  Keep the handler alive until the client closes.
    try:
        await writer.wait_closed()
    except Exception:
        pass


async def serve_slow(reader, writer):
    sock = writer.transport.get_extra_info("socket")
    if sock is not None:
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 131072)
        except OSError:
            pass
    stop = asyncio.Event()
    sampler = asyncio.create_task(sample_server_queue(writer, stop))
    hasher = hashlib.sha256()
    seq = 0
    sent = 0
    batch = bytearray()
    try:
        while sent < SLOW_TOTAL:
            target = FRAME * max(1, POLICY.batch)
            batch.extend(make_frame(seq))
            hasher.update(batch[-FRAME:])
            sent += FRAME
            seq += 1
            if len(batch) >= target or POLICY.batch <= 1:
                writer.write(bytes(batch))
                batch.clear()
                await writer.drain()
        if batch:
            writer.write(bytes(batch))
            batch.clear()
            await writer.drain()
        digest = hasher.hexdigest()
        SLOW["server_digest"] = digest
        writer.write(b"DIGEST " + digest.encode() + b"\n")
        await writer.drain()
        await writer.wait_closed()
    except (ConnectionError, BrokenPipeError, RuntimeError):
        pass
    finally:
        stop.set()
        sampler.cancel()


async def serve_cancel(reader, writer):
    try:
        seq = 0
        while True:
            writer.write(make_frame(seq))
            seq += 1
            if seq % 16 == 0:
                await writer.drain()
    except (ConnectionError, BrokenPipeError, RuntimeError):
        return


async def server_handler(reader, writer):
    try:
        role = await reader.readexactly(1)
    except (asyncio.IncompleteReadError, ConnectionError):
        return
    if role == b"H":
        await serve_healthy(reader, writer)
    elif role == b"S":
        await serve_slow(reader, writer)
    elif role == b"C":
        await serve_cancel(reader, writer)
    else:
        writer.close()


async def healthy_client(addr, cid, barrier, stop_evt):
    global HEALTHY_ERRORS
    reader, writer = await asyncio.open_connection(*addr)
    sock = writer.transport.get_extra_info("socket")
    if sock is not None:
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
        except OSError:
            pass
    writer.write(b"H")
    await writer.drain()
    await barrier.wait()
    round_idx = 0
    pace = float(os.environ.get("R092_HEALTHY_PACE", "0.018"))
    while not stop_evt.is_set():
        phase = phase_at(relnow())
        t0 = monotonic()
        try:
            writer.write(bytes([cid & 0xFF]))
            await writer.drain()
            head = await asyncio.wait_for(reader.readexactly(len(REPLY_HEAD) + 1), timeout=10)
        except Exception:
            HEALTHY_ERRORS += 1
            break
        dt = monotonic() - t0
        TTFB[phase].append(dt)
        EVENTS.append((relnow(), phase, len(head), dt))
        round_idx += 1
        await asyncio.sleep(pace + (cid % 4) * 0.0015 + (round_idx % 7) * 0.00008)
    writer.close()
    try:
        await writer.wait_closed()
    except Exception:
        pass


class CancelProtocol(asyncio.Protocol):
    def __init__(self):
        self.lost = 0

    def connection_made(self, transport):
        self.transport = transport

    def data_received(self, data):
        pass

    def connection_lost(self, exc):
        self.lost += 1
        global CANCEL_LOST
        CANCEL_LOST += 1


async def cancel_client(addr):
    loop = asyncio.get_running_loop()
    proto = CancelProtocol()
    transport, _ = await loop.create_connection(lambda: proto, *addr)
    transport.write(b"C")
    await asyncio.sleep(1.2)
    transport.abort()
    await asyncio.sleep(0.6)
    return proto.lost


async def slow_client(addr, speedup_rel):
    reader, writer = await asyncio.open_connection(*addr)
    sock = writer.transport.get_extra_info("socket")
    if sock is not None:
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, SMALL_RCVBUF if False else 16384)
        except OSError:
            pass
    writer.write(b"S")
    await writer.drain()
    hasher = hashlib.sha256()
    received = 0
    last_log = 0
    while received < SLOW_TOTAL:
        want = min(SLOW_CHUNK, SLOW_TOTAL - received)
        try:
            chunk = await reader.readexactly(want)
        except asyncio.IncompleteReadError as exc:
            chunk = exc.partial
            if not chunk:
                break
        hasher.update(chunk)
        received += len(chunk)
        if received - last_log >= 1024 * 1024:
            last_log = received
            print(f"R092 slow-client t={relnow():.2f} recv={received}/{SLOW_TOTAL} "
                  f"throttled={relnow() < speedup_rel}", flush=True)
        if relnow() < speedup_rel:
            await asyncio.sleep(SLOW_INTERVAL)
    SLOW["bytes"] = received
    digest_line = await asyncio.wait_for(reader.readline(), timeout=15)
    expected = digest_line.strip().split(b" ", 1)[1].decode()
    SLOW["digest_ok"] = hasher.hexdigest() == expected == SLOW["server_digest"]
    print(f"R092 slow-client done bytes={received} digest_ok={SLOW['digest_ok']} "
          f"t={relnow():.2f}", flush=True)
    writer.close()
    try:
        await writer.wait_closed()
    except Exception:
        pass


async def main():
    T0[0] = monotonic()
    initial = INITIAL_S
    peak_start = initial + BASE_S
    recovery_start = peak_start + PEAK_S
    speedup_rel = recovery_start + SPEEDUP_DELAY
    PHASE_T["baseline"] = (initial, peak_start)
    PHASE_T["peak"] = (peak_start, recovery_start)
    PHASE_T["recovery"] = (recovery_start, recovery_start + 30)

    server = await asyncio.start_server(server_handler, HOST, 0)
    addr = server.sockets[0].getsockname()
    print(f"R092 start pid={os.getpid()} uvloop={uvloop.__version__} addr={addr}", flush=True)

    barrier = asyncio.Event()
    stop_healthy = asyncio.Event()
    healthy = [asyncio.create_task(healthy_client(addr, cid, barrier, stop_healthy))
               for cid in range(HEALTHY_CLIENTS)]
    cancel = asyncio.create_task(cancel_client(addr))
    # The slow long stream exists for the whole run on ONE connection/PID.
    slow = asyncio.create_task(slow_client(addr, speedup_rel))

    await asyncio.sleep(initial)
    barrier.set()
    await asyncio.sleep(BASE_S)

    POLICY.set_batch(LOW_BATCH, relnow())
    print(f"R092 t={relnow():.2f} batch {DEFAULT_BATCH}->{LOW_BATCH} (short peak)", flush=True)
    await asyncio.sleep(PEAK_S)

    restore_rel = relnow()
    POLICY.set_batch(DEFAULT_BATCH, restore_rel)
    print(f"R092 t={restore_rel:.2f} batch {LOW_BATCH}->{DEFAULT_BATCH} (restored, same pid)", flush=True)

    # Wait until the scheduled slow-reader speedup moment.
    await asyncio.sleep(max(0.0, speedup_rel - relnow()))
    print(f"R092 t={relnow():.2f} slow reader opens receive speed", flush=True)

    try:
        cancel_lost = await asyncio.wait_for(cancel, timeout=10)
    except Exception as exc:
        print(f"R092 cancel wait failed: {exc!r}", flush=True)
        cancel_lost = -1
    try:
        await asyncio.wait_for(slow, timeout=SLOW_TIMEOUT)
    except asyncio.TimeoutError:
        print("R092 slow stream TIMEOUT", flush=True)
        slow.cancel()
    except Exception as exc:
        print(f"R092 slow stream error: {exc!r}", flush=True)

    stop_healthy.set()
    await asyncio.gather(*healthy, return_exceptions=True)

    await asyncio.sleep(OBSERVE_S)
    server.close()
    with contextlib.suppress(Exception):
        await server.wait_closed()

    base_p99 = p99(TTFB["baseline"])
    peak_p99 = p99(TTFB["peak"])
    rec_p99 = p99(TTFB["recovery"])

    def phase_bytes_seconds(phase):
        evs = [e for e in EVENTS if e[1] == phase]
        total_bytes = sum(e[2] for e in evs)
        # Wall duration of the phase window actually covered by events.
        if phase in PHASE_T:
            lo, hi = PHASE_T[phase]
            dur = max(hi - lo, 1e-9)
        else:
            dur = 1.0
        return total_bytes / dur, len(evs)

    base_tp, base_n = phase_bytes_seconds("baseline")
    peak_tp, peak_n = phase_bytes_seconds("peak")
    rec_tp, rec_n = phase_bytes_seconds("recovery")

    # Queue convergence measured from the slow-reader speedup moment.
    converge = None
    q_after_speedup = [(t, q) for t, q in SERVER_QUEUE if t >= speedup_rel]
    for i, (t, q) in enumerate(q_after_speedup):
        if q <= QUEUE_LOW:
            tail = [q2 for _, q2 in q_after_speedup[i:i + 8]]
            if tail and all(q2 <= QUEUE_LOW * 2 for q2 in tail):
                converge = t - speedup_rel
                break
    max_q_restore = max((q for t, q in SERVER_QUEUE if t >= restore_rel), default=0)
    q_peak_max = max((q for t, q in SERVER_QUEUE if PHASE_T["peak"][0] <= t <= PHASE_T["peak"][1]),
                     default=0)

    result = {
        "pid": os.getpid(),
        "uvloop_version": uvloop.__version__,
        "ttfb_samples": {k: len(v) for k, v in TTFB.items()},
        "base_p99_s": round(base_p99, 6),
        "peak_p99_s": round(peak_p99, 6),
        "recovery_p99_s": round(rec_p99, 6),
        "peak_base_ratio": round(peak_p99 / base_p99, 3) if base_p99 else None,
        "recovery_base_ratio": round(rec_p99 / base_p99, 3) if base_p99 else None,
        "healthy_replies": {"baseline": base_n, "peak": peak_n, "recovery": rec_n},
        "base_tp_Bps": round(base_tp, 1),
        "peak_tp_Bps": round(peak_tp, 1),
        "recovery_tp_Bps": round(rec_tp, 1),
        "peak_tp_ratio": round(peak_tp / base_tp, 3) if base_tp else None,
        "queue_converge_after_speedup_s": round(converge, 3) if converge is not None else None,
        "queue_max_peak": q_peak_max,
        "queue_max_after_restore": max_q_restore,
        "queue_samples": len(SERVER_QUEUE),
        "slow_bytes": SLOW["bytes"],
        "slow_expected": SLOW_TOTAL,
        "slow_digest_ok": SLOW["digest_ok"],
        "cancel_protocol_lost": cancel_lost,
        "cancel_global_lost": CANCEL_LOST,
        "healthy_errors": HEALTHY_ERRORS,
        "policy_history": POLICY.history,
        "thresholds": {
            "ttfb_ratio_max": TTFB_RATIO_MAX,
            "queue_converge_max_s": QUEUE_CONVERGE_MAX,
            "tp_ratio_min": TP_RATIO_MIN,
            "queue_low_bytes": QUEUE_LOW,
        },
    }
    checks = {
        "short_p99_within_1_2x": bool(base_p99 and peak_p99 <= TTFB_RATIO_MAX * base_p99),
        "recovery_p99_within_1_2x": bool(base_p99 and rec_p99 <= TTFB_RATIO_MAX * base_p99),
        "extra_queue_converges_2s": converge is not None and converge <= QUEUE_CONVERGE_MAX,
        "healthy_tp_ge_90pct": bool(base_tp and peak_tp >= TP_RATIO_MIN * base_tp),
        "slow_digest_complete": SLOW["digest_ok"] and SLOW["bytes"] == SLOW_TOTAL,
        "cancel_unique_terminal": cancel_lost == 1 and CANCEL_LOST == 1,
        "healthy_no_errors": HEALTHY_ERRORS == 0 and base_n > 0 and peak_n > 0,
    }
    result["checks"] = checks
    result["pass"] = all(checks.values())
    print("R092_RESULT " + json.dumps(result, ensure_ascii=False), flush=True)
    return 0 if result["pass"] else 2


if __name__ == "__main__":
    sys.exit(uvloop.run(main()))
