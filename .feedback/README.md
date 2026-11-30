# Local test setup

From the repository root, install the pinned dependencies and run the focused local baseline.

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -m pytest -q -o addopts= xlsxwriter/test/worksheet/test_write_sheet_protection.py xlsxwriter/test/worksheet/test_write_row.py xlsxwriter/test/worksheet/test_write_sheet_pr.py
```

Measured on macOS in 0.502 seconds. Tests use local fixtures and require no external service.
