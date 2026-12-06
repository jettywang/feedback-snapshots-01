# Shared-tag monorepo fixture

Two Python subpackages live here: `alpha/` and `beta/`.
Both are built as independent setuptools-scm projects rooted at this
Git repository (`[tool.setuptools_scm] root = ".."`) and share the tag
`v1.0.0` on the release commit.

Control points:
- `alpha/src/alpha_chain/common.py` and `beta/src/beta_chain/common.py`
  share the basename `common.py` but contain distinct bytes.
- `alpha/alpha_local_note.txt` is tracked but marked `export-ignore`.
