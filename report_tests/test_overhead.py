import statistics, threading, time
from apscheduler import Scheduler
from apscheduler.datastores.memory import MemoryDataStore
from report_service import ReportService
from report_service.generators import stable_generator


def settle(scheduler):
    for _ in range(50):
        time.sleep(0.05)
        if scheduler.state.name == "started":
            break


def test_thread_and_p95_overhead():
    n = 80

    # Baseline: a plain scheduler running the same number of sync jobs, fully settled.
    baseline = Scheduler(MemoryDataStore())
    baseline.start_in_background()
    settle(baseline)

    def plain(report_key):
        return {"summary": f"plain {report_key}"}

    baseline.configure_task("plain", func=plain)
    time.sleep(0.3)
    baseline_threads = threading.active_count()
    base_ms = []
    for i in range(n):
        t0 = time.perf_counter()
        baseline.add_job("plain", result_expiration_time=3600)
        base_ms.append((time.perf_counter() - t0) * 1000)
    time.sleep(2)

    # Service path: same machine, same scheduler role, adds only coordination state.
    serviced = Scheduler(MemoryDataStore())
    serviced.start_in_background()
    settle(serviced)
    svc = ReportService(serviced)
    svc.register_version("stable", stable_generator)
    svc.start()
    time.sleep(0.3)
    service_threads = threading.active_count()
    svc_ms = []
    for i in range(n):
        t0 = time.perf_counter()
        svc.submit_report(f"R{i}", result_expiration_time=3600)
        svc_ms.append((time.perf_counter() - t0) * 1000)
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline and len(svc.registry) < n:
        time.sleep(0.02)

    base_p95 = statistics.quantiles(base_ms, n=20)[18]
    svc_p95 = statistics.quantiles(svc_ms, n=20)[18]
    extra = service_threads - baseline_threads
    pct = (svc_p95 - base_p95) / base_p95 * 100
    print(f"\nbaseline resident threads={baseline_threads} "
          f"service resident threads={service_threads} extra={extra}")
    print(f"acceptance P95 baseline={base_p95:.4f}ms service={svc_p95:.4f}ms "
          f"change={pct:+.1f}%")
    assert len(svc.registry) == n
    assert extra <= 2, f"extra resident threads {extra} exceeds budget of 2"
    assert pct < 15, f"P95 regression {pct:.1f}% exceeds 15%"
    baseline.stop()
    serviced.stop()
