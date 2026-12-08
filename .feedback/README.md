# Initial workspace

Upstream commit 81cf005f834a2c3fecadd11797749894838f2570.

The commands below exercise the upstream library with a small temporary input.

For live tracing or service cutover, see `.feedback/LAB.md`. The dual-database
session cutover scenario lives in `.feedback/scenario/`.

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python .feedback/smoke.py
```
