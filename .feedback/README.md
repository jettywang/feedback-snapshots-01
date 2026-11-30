# Local test setup

From the repository root, install the pinned dependencies and run the focused local baseline.

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt 
.venv/bin/python -m pytest -q -o addopts= -o 'python_files=*_tests.py' tests/docx/relationships_xml_tests.py tests/docx/styles_xml_tests.py tests/html/collapse_tests.py tests/images_tests.py
```

Measured on macOS in 0.452 seconds. Tests use local fixtures and require no external service.
