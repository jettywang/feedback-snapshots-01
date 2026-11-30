# Local test setup

From the repository root, install the pinned dependencies and run the focused local baseline.

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -m pytest -q -o addopts= test.py::TOTPExampleValuesFromTheRFC::test_match_rfc test.py::HOTPExampleValuesFromTheRFC::test_match_rfc test.py::TOTPTimezones test.py::TOTPTimecode
```

Measured on macOS in 0.394 seconds. Tests use local fixtures and require no external service.
