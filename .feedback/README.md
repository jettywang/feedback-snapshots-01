# Local test setup

From the repository root, install the pinned dependencies and run the focused local baseline.

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -m pytest -q -o addopts= tests/test_basic.py tests/test_cachelib.py
```

Measured on macOS in 3.640 seconds. Tests use local fixtures and require no external service.

# Writable session-storage health

`flask_session.health.SessionStorageHealth` adds write/clear evidence on top of
the read-only check. It saves and clears a short-lived probe session through a
real Flask client, keeps the failing stage, and removes its own record.

The local rehearsal needs only the pinned local configuration above:

```sh
.venv/bin/python drill/session_storage_drill.py
.venv/bin/python drill/session_storage_drill.py --json
.venv/bin/python -m pytest -q -o addopts= tests/test_health.py
```

The drill uses an in-memory cache double with switchable read/write/clear
faults and ends with a storage inventory proving no probe records remain.

