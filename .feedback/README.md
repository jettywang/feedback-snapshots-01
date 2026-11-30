# Local test setup

From the repository root, install the pinned dependencies and run the focused local baseline.

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -m pytest -q -o addopts= tests/test_txt.py tests/test_markdown.py tests/test_rst.py -k 'not malicious and not raw and not malformed'
```

Measured on macOS in 1.198 seconds. Tests use local fixtures and require no external service.
