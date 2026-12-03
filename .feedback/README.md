# Local test setup

From the repository root, install the pinned dependencies and run the focused local baseline.

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -m pytest -q -o addopts= tests/test_metadata_serialization.py tests/test_metadata_eq_.py
```

Measured on macOS in 0.699 seconds. Tests use local fixtures and require no external service.

## Timestamp-only renewal regression

`tests/test_timestamp_renewal.py` exercises the forced `Repository.do_timestamp(force=True)` renewal against a publish-boundary local repository with real local signing keys, two `ngclient.Updater` clients (one cold, one keeping timestamp v1), signed-material/digest verification, real target downloads, and a subsequent formal snapshot release. It needs the `cryptography` backend pinned in `requirements.txt`.

```sh
.venv/bin/python -m pytest -q -o addopts= tests/test_timestamp_renewal.py
# or, matching the upstream unittest entry point:
.venv/bin/python -m unittest tests.test_timestamp_renewal -v
```
