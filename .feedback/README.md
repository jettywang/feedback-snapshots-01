# Local test setup

From the repository root, install the pinned dependencies and run the focused local baseline.

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e vcs-versioning -e setuptools-scm
.venv/bin/python -m pytest -q -o addopts= -p vcs_versioning.test_api setuptools-scm/testing_scm/test_config.py vcs-versioning/testing_vcs/test_config.py
```

Measured on macOS in 0.450 seconds. Tests use local fixtures and require no external service.
