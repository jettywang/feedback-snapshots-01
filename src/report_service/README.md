# Report generation service (mixed-version safe)

A thin coordination layer on top of a single synchronous APScheduler process that
runs report generator jobs whose implementation can be switched at runtime.

## The incident it prevents

Two failure modes were observed when two generator versions were used in the same
APScheduler process:

1. **A long-running job was mislabelled after a rollback.** A slow report started on
   the new version kept reading process-wide *shared settings*. When on-call switched
   the effective version back to stable, that in-flight job picked up the new shared
   settings yet was finally recorded as the old version.
2. **The same task number showed different summaries with no clear provenance.** Due
   queries returned rows that shared a business task number but carried mismatched
   summaries, with nothing tying an artifact back to the concrete job that made it.

## Design

### 1. Version pinning at acceptance time

`VersionRegistry` keeps every generator registration as an immutable
`GeneratorVersion(label, revision, generator, settings_snapshot)`. The effective
version only decides what *newly accepted* jobs run as.

When a job is accepted (`ReportService.submit_report` / `add_schedule`), the effective
version is frozen into a `JobVersionPin` and stored in the APScheduler **job
metadata**:

* APScheduler already copies `Schedule.metadata` into every spawned `Job.metadata`,
  so scheduled and ad-hoc jobs use the same mechanism.
* The pin travels with the job through the queue and any worker hand-off. It is never
  mutated by later `activate_version` calls.
* `run_report_job` resolves the generator and its settings exclusively from the
  running job's pin (`apscheduler.current_job`), never from mutable global state.

Consequences, matching the operational requirements:

* Work already executed is untouched — records are append-only.
* Pending jobs run the revision they were accepted on.
* Running jobs keep their revision and private settings snapshot for their whole life.
* Jobs accepted after a switch follow the new effective version.

### 2. One-to-one artifact / task-record correspondence

`ArtifactRegistry` is a thread-safe, append-only store keyed by the real APScheduler
job UUID:

* `ArtifactRecord` links `job_id -> task_id, report_key, summary, generator revision
  and label, artifact_uri`. A second write for the same job is rejected.
* `JobCompletion` records the outcome (including failures and jobs that produced no
  artifact), so every accepted job is accounted for.
* Two jobs may legitimately share a business `report_key` with different summaries
  (different versions), but they always have distinct job IDs and distinct records.

## Thread and latency budget

The service adds no worker threads of its own and runs generators on APScheduler's
existing thread-pool executor. Measured on the Linux lab (see
`report_tests/test_overhead.py`):

* Resident thread increase versus a plain scheduler: **+2** (the scheduler's own
  event-loop / portal threads; the coordination layer itself adds none).
* Job-acceptance P95 with the service is at or below the plain-scheduler baseline
  (the pinning work is small constant-time dict handling), well inside the <15%
  budget for the same job class.

## Layout

* `versions.py` — immutable version records and the effective-version registry.
* `context.py` — `JobVersionPin`, metadata keys, and `current_settings()` helpers for
  generator authors.
* `registry.py` — append-only artifact and completion records.
* `service.py` — `ReportService` facade and the APScheduler task entry point.
* `generators.py` — example stable/new/slow generators.

## Usage sketch

```python
from apscheduler import Scheduler
from apscheduler.datastores.memory import MemoryDataStore
from report_service import ReportService
from report_service.generators import stable_generator, new_generator

scheduler = Scheduler(MemoryDataStore())
scheduler.start_in_background()

service = ReportService(scheduler)
service.register_version("stable", stable_generator, settings={"summary_prefix": "s"})
service.register_version("new", new_generator, settings={"summary_prefix": "n"})
service.start()

service.activate_version("new")
job_id = service.submit_report("TASK-42", result_expiration_time=3600)
service.activate_version("stable")  # the running job above keeps its "new" pin
```

Generators that need their frozen settings read them through the context helper
instead of touching any global configuration:

```python
from report_service import current_settings

def my_generator(report_key, settings):
    assert settings == current_settings()
    return {"summary": f"report {report_key}"}
```
