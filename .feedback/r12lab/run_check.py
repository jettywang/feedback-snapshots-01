"""End-to-end R12 starvation check.

Runs a real gunicorn gthread server from /work with the r12_app fixture,
pins every configured thread with a paced slow stream, then measures first
byte latency of short requests (concurrent burst and sequential P99),
worker PID stability, OS thread count and slow-stream delivery integrity.

Usage inside the lab container:
    python3 /work/.feedback/r12lab/run_check.py [label]

Exit code 0 only when every acceptance criterion observed here holds.
"""
import hashlib
import json
import math
import os
import signal
import socket
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import r12_app  # noqa: E402

WORK = HERE.parents[1]
LABEL = sys.argv[1] if len(sys.argv) > 1 else "run"
N_THREADS = int(os.environ.get("R12_THREADS", "4"))
BURST = int(os.environ.get("R12_BURST", "64"))
SEQUENTIAL = int(os.environ.get("R12_SEQUENTIAL", "100"))
LIMIT_MS = float(os.environ.get("R12_TTFB_LIMIT_MS", "50"))
START_TIMEOUT = 25.0
SLOW_JOIN_TIMEOUT = 90.0


def pct(sorted_values, percentile):
    if not sorted_values:
        return None
    rank = int(math.ceil(percentile / 100.0 * len(sorted_values))) - 1
    return sorted_values[max(0, min(rank, len(sorted_values) - 1))]


def pick_free_port():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]
    finally:
        sock.close()


def count_threads(pid):
    task_dir = Path(f"/proc/{pid}/task")
    if task_dir.is_dir():
        try:
            return len(os.listdir(task_dir))
        except OSError:
            return None
    try:
        out = subprocess.run(["ps", "-o", "thcount=", "-p", str(pid)],
                             capture_output=True, text=True, timeout=5)
        if out.returncode == 0 and out.stdout.strip():
            return int(out.stdout.strip())
    except (OSError, subprocess.SubprocessError, ValueError):
        pass
    return None


def thread_comms(pid):
    task_dir = Path(f"/proc/{pid}/task")
    if not task_dir.is_dir():
        return None
    comms = []
    for task in sorted(task_dir.iterdir(), key=lambda p: int(p.name)):
        try:
            comms.append((task.name, (task / "comm").read_text().strip()))
        except OSError:
            pass
    return comms


def raw_request(port, path, timeout=20.0):
    """Return first-byte latency and fully read response (Connection: close)."""
    t0 = time.perf_counter()
    sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    sock.settimeout(timeout)
    try:
        sock.sendall(
            f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            "Connection: close\r\n\r\n".encode("ascii"))
        buf = b""
        first_byte_ms = None
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(65536)
            if not chunk:
                break
            if first_byte_ms is None:
                first_byte_ms = (time.perf_counter() - t0) * 1000.0
            buf += chunk
        head, _, rest = buf.partition(b"\r\n\r\n")
        lines = head.split(b"\r\n")
        status = int(lines[0].split()[1]) if len(lines[0].split()) > 1 else 0
        headers = {}
        for line in lines[1:]:
            if b":" in line:
                key, value = line.split(b":", 1)
                headers[key.strip().lower().decode("ascii", "replace")] = \
                    value.strip().decode("ascii", "replace")
        body = rest
        length = int(headers.get("content-length", "0") or 0)
        while length and len(body) < length:
            chunk = sock.recv(65536)
            if not chunk:
                break
            body += chunk
        total_ms = (time.perf_counter() - t0) * 1000.0
        return {
            "ttfb_ms": first_byte_ms if first_byte_ms is not None else total_ms,
            "total_ms": total_ms, "status": status, "headers": headers,
            "body": body,
        }
    finally:
        sock.close()


def wait_for_pid(port, deadline):
    while time.monotonic() < deadline:
        try:
            result = raw_request(port, "/pid", timeout=3)
            if result["status"] == 200:
                return int(result["body"].strip())
        except OSError:
            pass
        time.sleep(0.1)
    raise RuntimeError("gunicorn did not become ready")


class SlowStream(threading.Thread):
    def __init__(self, index, port):
        super().__init__(daemon=True)
        self.index = index
        self.port = port
        self.headers_seen = threading.Event()
        self.first_byte_ms = None
        self.elapsed_s = None
        self.ok = False
        self.sha256 = None
        self.body_len = 0
        self.error = None

    def run(self):
        sock = None
        try:
            t0 = time.perf_counter()
            sock = socket.create_connection(("127.0.0.1", self.port), timeout=30)
            sock.settimeout(60)
            sock.sendall(
                f"GET /slow?i={self.index} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                "Connection: close\r\n\r\n".encode("ascii"))
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = sock.recv(65536)
                if not chunk:
                    raise EOFError("closed before headers")
                if self.first_byte_ms is None:
                    self.first_byte_ms = (time.perf_counter() - t0) * 1000.0
                buf += chunk
            head, _, rest = buf.partition(b"\r\n\r\n")
            lines = head.split(b"\r\n")
            headers = {}
            for line in lines[1:]:
                if b":" in line:
                    key, value = line.split(b":", 1)
                    headers[key.strip().lower().decode()] = value.strip().decode()
            length = int(headers.get("content-length", "0"))
            self.headers_seen.set()
            body = rest
            while len(body) < length:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                body += chunk
            self.elapsed_s = time.perf_counter() - t0
            self.body_len = len(body)
            self.sha256 = hashlib.sha256(body).hexdigest()
            self.ok = (len(body) == length == len(r12_app.EXPECTED_BODY)
                       and self.sha256 == r12_app.EXPECTED_SHA256)
        except Exception as exc:  # noqa: BLE001
            self.error = repr(exc)
            self.headers_seen.set()
        finally:
            if sock is not None:
                sock.close()


class ThreadSampler(threading.Thread):
    def __init__(self, pid):
        super().__init__(daemon=True)
        self.pid = pid
        self.peak = 0
        self.samples = []
        self.states = []
        self.stop_event = threading.Event()

    def _snapshot_states(self):
        task_dir = Path(f"/proc/{self.pid}/task")
        if not task_dir.is_dir():
            return None
        snapshot = {}
        for task in task_dir.iterdir():
            try:
                stat = (task / "stat").read_text()
                # comm is parenthesised and may contain spaces; state is the
                # field right after the closing ')'.
                after_comm = stat[stat.rfind(")") + 2:]
                state = after_comm.split()[0]
                wchan = (task / "wchan").read_text().strip()
                snapshot[task.name] = [state, wchan]
            except OSError:
                pass
        return snapshot

    def run(self):
        while not self.stop_event.is_set():
            count = count_threads(self.pid)
            if count is not None:
                self.samples.append(count)
                self.peak = max(self.peak, count)
            states = self._snapshot_states()
            if states:
                self.states.append({"t": round(time.monotonic(), 3),
                                    "tasks": states})
            self.stop_event.wait(0.05)

    def stop(self):
        self.stop_event.set()
        self.join(timeout=2)


def latency_stats(samples):
    values = sorted(item["ttfb_ms"] for item in samples)
    return {
        "n": len(values),
        "min_ms": round(values[0], 3),
        "p50_ms": round(pct(values, 50), 3),
        "p95_ms": round(pct(values, 95), 3),
        "p99_ms": round(pct(values, 99), 3),
        "max_ms": round(values[-1], 3),
        "all_status_200": all(item["status"] == 200 for item in samples),
    }


def main():
    port = pick_free_port()
    log_path = HERE / "server.log"
    log_handle = log_path.open("wb")
    env = dict(os.environ)
    env["PYTHONPATH"] = str(HERE) + os.pathsep + env.get("PYTHONPATH", "")
    env["R12_SLOW_CHUNKS"] = str(r12_app.SLOW_CHUNKS)
    env["R12_SLOW_INTERVAL"] = str(r12_app.SLOW_INTERVAL)

    master = subprocess.Popen(
        [sys.executable, "-m", "gunicorn", "r12_app:app",
         "-k", "gthread", "--workers", "1",
         "--threads", str(N_THREADS),
         "--bind", f"127.0.0.1:{port}",
         "--timeout", "120", "--graceful-timeout", "30",
         "--keep-alive", "5", "--no-control-socket", "--chdir", str(HERE)],
        cwd=str(WORK), env=env, stdout=log_handle,
        stderr=subprocess.STDOUT, start_new_session=True)

    result = {"label": LABEL, "port": port, "n_threads_cfg": N_THREADS,
              "limit_ms": LIMIT_MS, "started_at": time.time()}
    try:
        wpid = wait_for_pid(port, time.monotonic() + START_TIMEOUT)
        result["master_pid"] = master.pid
        result["worker_pid"] = wpid
        print(f"[{LABEL}] gunicorn master={master.pid} worker={wpid} "
              f"threads={N_THREADS} port={port}", flush=True)

        slows = [SlowStream(i, port) for i in range(N_THREADS)]
        for stream in slows:
            stream.start()
        for stream in slows:
            if not stream.headers_seen.wait(15):
                raise RuntimeError(f"slow stream {stream.index} never sent headers")
        slow_first_bytes = [round(s.first_byte_ms or -1, 2) for s in slows]
        print(f"[{LABEL}] {len(slows)} slow streams live; first-byte ms="
              f"{slow_first_bytes}", flush=True)
        settle_s = float(os.environ.get("R12_SETTLE_S", "0.5"))
        time.sleep(settle_s)  # let every paced generator settle into its sleep

        threads_with_slows = count_threads(wpid)
        result["threads_with_n_slows"] = threads_with_slows
        comms_with_slows = thread_comms(wpid)
        result["comms_with_n_slows"] = comms_with_slows

        sampler = ThreadSampler(wpid)
        sampler.start()

        # Sequential sampler starts immediately and keeps issuing one short
        # request at a time throughout the slow-occupancy window. On an
        # unfixed worker its first request queues behind the N slow jobs.
        seq_samples = []
        seq_errors = []

        def sequential_worker():
            for index in range(SEQUENTIAL):
                try:
                    seq_samples.append(raw_request(port, "/fast"))
                except Exception as exc:  # noqa: BLE001
                    seq_errors.append({"index": index, "error": repr(exc)})
                    seq_samples.append({"ttfb_ms": None, "total_ms": None,
                                        "status": 0, "headers": {}, "body": b""})

        seq_thread = threading.Thread(target=sequential_worker, daemon=True)
        seq_thread.start()

        # Concurrent wave: all clients release at once while slows are pinned.
        pid_probe_count = N_THREADS
        total_wave = BURST + pid_probe_count
        barrier = threading.Barrier(total_wave)

        def wave_one(index):
            barrier.wait()
            path = "/pid" if index >= BURST else "/fast"
            return path, raw_request(port, path)

        with ThreadPoolExecutor(max_workers=total_wave) as pool:
            wave = list(pool.map(wave_one, range(total_wave)))
        burst_samples = [item for path, item in wave if path == "/fast"]
        pid_wave = [item for path, item in wave if path == "/pid"]
        result["concurrent_burst"] = latency_stats(burst_samples)
        result["pid_wave_bodies"] = [item["body"].strip().decode()
                                     for item in pid_wave]
        print(f"[{LABEL}] concurrent wave x{BURST} (+{pid_probe_count} pid): "
              f"{json.dumps(result['concurrent_burst'])}", flush=True)

        seq_thread.join(timeout=SEQUENTIAL * 25)
        result["sequential"] = latency_stats(
            [s for s in seq_samples if s.get("ttfb_ms") is not None])
        result["sequential_errors"] = seq_errors
        result["sequential_raw_count"] = len(seq_samples)
        print(f"[{LABEL}] sequential x{SEQUENTIAL} during occupancy: "
              f"{json.dumps(result['sequential'])} errors={len(seq_errors)}",
              flush=True)

        sustain_seconds = float(os.environ.get("R12_SUSTAIN_SECONDS", "6"))
        sustain_clients = int(os.environ.get("R12_SUSTAIN_CLIENTS", "16"))
        sustain_samples = []
        sustain_errors = []
        sustain_deadline = time.monotonic() + sustain_seconds
        sustain_lock = threading.Lock()

        def sustain_worker():
            while time.monotonic() < sustain_deadline:
                try:
                    sample = raw_request(port, "/fast")
                    with sustain_lock:
                        sustain_samples.append(sample)
                except Exception as exc:  # noqa: BLE001
                    with sustain_lock:
                        sustain_errors.append(repr(exc))

        sustain_threads = [threading.Thread(target=sustain_worker, daemon=True)
                           for _ in range(sustain_clients)]
        for thread in sustain_threads:
            thread.start()
        for thread in sustain_threads:
            thread.join()
        result["sustained"] = latency_stats(sustain_samples)
        result["sustained_error_count"] = len(sustain_errors)
        print(f"[{LABEL}] sustained {sustain_clients} clients x"
              f"{sustain_seconds}s: {json.dumps(result['sustained'])} "
              f"errors={len(sustain_errors)}", flush=True)

        pid_after_load = int(raw_request(port, "/pid")["body"].strip())
        result["pid_after_short_load"] = pid_after_load

        post_samples = [raw_request(port, "/fast") for _ in range(20)]
        result["post_recovery"] = latency_stats(post_samples)

        sampler.stop()
        result["threads_peak_during_load"] = sampler.peak
        result["thread_samples"] = sampler.samples[:200]
        result["thread_states"] = sampler.states[:600]
        result["comms_peak"] = thread_comms(wpid)

        for stream in slows:
            stream.join(SLOW_JOIN_TIMEOUT)
        result["slow_streams"] = [
            {"index": s.index, "ok": s.ok, "error": s.error,
             "first_byte_ms": round(s.first_byte_ms or -1, 2),
             "elapsed_s": round(s.elapsed_s or -1, 2),
             "body_len": s.body_len, "sha256": s.sha256}
            for s in slows]
        all_slow_ok = all(s.ok and not s.error for s in slows)
        result["all_slow_streams_complete"] = all_slow_ok
        print(f"[{LABEL}] slow streams complete={all_slow_ok}: "
              f"{[(s.index, s.ok, round(s.elapsed_s or -1, 1)) for s in slows]}",
              flush=True)

        pid_final = int(raw_request(port, "/pid")["body"].strip())
        result["pid_final"] = pid_final
        result["threads_after_slows"] = count_threads(wpid)

        burst_p99 = result["concurrent_burst"]["p99_ms"]
        seq_p99 = result["sequential"]["p99_ms"]
        sustain_p99 = result["sustained"]["p99_ms"] if result["sustained"] else None
        pid_wave_ok = all(body == str(wpid) for body in result["pid_wave_bodies"])
        result["checks"] = {
            "burst_p99_under_50ms": burst_p99 < LIMIT_MS,
            "sequential_p99_under_50ms": seq_p99 < LIMIT_MS,
            "sustained_p99_under_50ms":
                sustain_p99 is not None and sustain_p99 < LIMIT_MS
                and result["sustained_error_count"] == 0,
            "burst_all_200": result["concurrent_burst"]["all_status_200"],
            "sequential_all_200": result["sequential"]["all_status_200"]
            and not seq_errors,
            "pids_preserved": pid_wave_ok
            and pid_after_load == pid_final == wpid,
            "slow_streams_delivered_intact": all_slow_ok,
            "request_threads_within_threads_plus_2":
                (sampler.peak is not None
                 and sampler.peak - 1 <= N_THREADS + 2),
        }
        result["thread_budget"] = {
            "threads_cfg": N_THREADS,
            "threads_with_n_slows": threads_with_slows,
            "threads_peak_during_load": sampler.peak,
            "threads_after_slows": result["threads_after_slows"],
            "os_tasks_incl_main_peak": sampler.peak,
            "request_threads_peak_estimate":
                (sampler.peak - 1 if sampler.peak is not None else None),
            "request_threads_ceiling": N_THREADS + 2,
            "request_threads_within_budget":
                (sampler.peak is not None and sampler.peak - 1 <= N_THREADS + 2),
            "os_tasks_le_cfg_plus_2_incl_main":
                (sampler.peak is not None and sampler.peak <= N_THREADS + 2),
            "peak_delta_vs_pristine_peak_incl_main":
                (sampler.peak - (N_THREADS + 1)
                 if sampler.peak is not None else None),
        }
        result["core_passed"] = all(result["checks"].values())
        result["passed"] = result["core_passed"]
        print(f"[{LABEL}] CHECKS {json.dumps(result['checks'], ensure_ascii=False)}",
              flush=True)
        print(f"[{LABEL}] THREADS {json.dumps(result['thread_budget'], ensure_ascii=False)}",
              flush=True)
        summary_keys = ("passed", "core_passed", "checks", "thread_budget",
                        "concurrent_burst", "sequential", "sustained",
                        "post_recovery", "worker_pid", "master_pid",
                        "all_slow_streams_complete")
        print(f"[{LABEL}] RESULT {json.dumps({k: result[k] for k in summary_keys}, ensure_ascii=False)}",
              flush=True)
        return 0 if result["core_passed"] else 2
    except Exception as exc:  # noqa: BLE001
        result["fatal_error"] = repr(exc)
        print(f"[{LABEL}] FATAL {exc!r}", flush=True)
        return 3
    finally:
        try:
            os.killpg(master.pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            pass
        try:
            master.wait(timeout=12)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(master.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
            master.wait(timeout=5)
        log_handle.close()
        try:
            log_text = log_path.read_text(errors="replace")
            print("---- gunicorn server.log (tail) ----", flush=True)
            print(log_text[-4000:], flush=True)
        except OSError:
            pass
        (HERE / f"last_result_{LABEL}.json").write_text(
            json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")


if __name__ == "__main__":
    sys.exit(main())
