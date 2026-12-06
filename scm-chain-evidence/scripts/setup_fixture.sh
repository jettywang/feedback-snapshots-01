#!/usr/bin/env bash
# Build the controlled two-subpackage Git fixture for the setuptools-scm chain audit.
set -euo pipefail
EVID="${EVID:-$TMPDIR/scm-chain-58592}"
REPO="$EVID/repo"
rm -rf "$REPO"
mkdir -p "$REPO/.git" 2>/dev/null || true
rm -rf "$REPO"
mkdir -p "$REPO"/{alpha/src/alpha_chain/data,beta/src/beta_chain/data}
cd "$REPO"
git init -q -b main
git config user.email "chain-forensics@example.local"
git config user.name "Chain Forensics"
git config commit.gpgsign false

# ---- Git attributes: one tracked file is export-ignored (the control) ----
cat > .gitattributes <<'EOF'
# Audit control: the tracked file below is excluded from `git archive`
# and from setuptools-scm's export-ignore-aware tracked-file listing.
alpha/alpha_local_note.txt export-ignore
EOF

# ---- Repo-level tracked files (outside both package build roots) ----
cat > README.md <<'EOF'
# Shared-tag monorepo fixture

Two Python subpackages live here: `alpha/` and `beta/`.
Both are built as independent setuptools-scm projects rooted at this
Git repository (`[tool.setuptools_scm] root = ".."`) and share the tag
`v1.0.0` on the release commit.

Control points:
- `alpha/src/alpha_chain/common.py` and `beta/src/beta_chain/common.py`
  share the basename `common.py` but contain distinct bytes.
- `alpha/alpha_local_note.txt` is tracked but marked `export-ignore`.
EOF

cat > ROOT_SHARED_NOTES.md <<'EOF'
ROOT_SHARED_NOTES_MARKER
This file is tracked at the Git root and is outside both package build roots.
It must never appear in either per-package sdist.
EOF

# ================= ALPHA =================
cat > alpha/pyproject.toml <<'EOF'
[build-system]
requires = ["setuptools>=68"]
build-backend = "setuptools.build_meta"

[project]
name = "alpha-chain-demo"
dynamic = ["version"]
description = "Alpha subpackage in the shared-tag setuptools-scm audit fixture"
readme = "README.md"
requires-python = ">=3.10"
authors = [{ name = "Chain Forensics Fixture" }]
license = { text = "MIT" }

[tool.setuptools.packages.find]
where = ["src"]

[tool.setuptools.package-data]
"alpha_chain" = ["data/*.txt", "data/*.bin"]

[tool.setuptools_scm]
# alpha/pyproject.toml is one level below the shared Git root.
root = ".."
EOF

cat > alpha/setup.py <<'EOF'
from setuptools import setup

setup()
EOF

cat > alpha/README.md <<'EOF'
# alpha-chain-demo

ALPHA_PACKAGE_README_MARKER alpha-readme-bytes-0001
This sdist belongs exclusively to the alpha subpackage.
EOF

cat > alpha/src/alpha_chain/__init__.py <<'EOF'
"""alpha_chain package: alpha side of the same-name ``common.py`` control."""

from .common import ALPHA_COMMON_PAYLOAD, COMMON_MODULE_ID

PACKAGE_MARKER = "alpha-chain-demo"

__all__ = ["ALPHA_COMMON_PAYLOAD", "COMMON_MODULE_ID", "PACKAGE_MARKER"]
EOF

cat > alpha/src/alpha_chain/common.py <<'EOF'
"""Same basename as beta_chain/common.py; deliberately different bytes."""

COMMON_MODULE_ID = "common.py@alpha"
ALPHA_COMMON_PAYLOAD = "ALPHA_COMMON_PAYLOAD_BYTES_0001"

def alpha_value() -> str:
    return ALPHA_COMMON_PAYLOAD
EOF

cat > alpha/src/alpha_chain/data/alpha_data.txt <<'EOF'
ALPHA_DATA_TXT_PAYLOAD_0001
line-two alpha deterministic content
sha-control: alpha-data
EOF

PYGEN="${PY:-/Users/apple/Documents/用户反馈项目/run-control/launch-20261207-0000/jobs/58592/workspace/.venv/bin/python}"
"$PYGEN" - <<'PYEOF'
from pathlib import Path
p = Path("alpha/src/alpha_chain/data/alpha_blob.bin")
p.write_bytes(b"ALPHA_BLOB_BYTES\x00\x01\x02" + bytes(range(256)) + b"\nEND_ALPHA_BLOB\n")
PYEOF

# THE export-ignore control file (tracked, attribute-excluded)
cat > alpha/alpha_local_note.txt <<'EOF'
EXPORT_IGNORE_CONTROL_FILE
control-path: alpha/alpha_local_note.txt
control-marker: ALPHA_EXPORT_IGNORE_CONTROL_0001
This file is tracked by Git (visible to `git ls-files`) but carries
`export-ignore` in .gitattributes, so `git archive` skips it and the
setuptools-scm git file finder excludes it via
`ls-files :(exclude,attr:export-ignore)`.
EOF

# ================= BETA =================
cat > beta/pyproject.toml <<'EOF'
[build-system]
requires = ["setuptools>=68"]
build-backend = "setuptools.build_meta"

[project]
name = "beta-chain-demo"
dynamic = ["version"]
description = "Beta subpackage in the shared-tag setuptools-scm audit fixture"
readme = "README.md"
requires-python = ">=3.10"
authors = [{ name = "Chain Forensics Fixture" }]
license = { text = "MIT" }

[tool.setuptools.packages.find]
where = ["src"]

[tool.setuptools.package-data]
"beta_chain" = ["data/*.txt", "data/*.bin"]

[tool.setuptools_scm]
# beta/pyproject.toml is one level below the shared Git root.
root = ".."
EOF

cat > beta/setup.py <<'EOF'
from setuptools import setup

setup()
EOF

cat > beta/README.md <<'EOF'
# beta-chain-demo

BETA_PACKAGE_README_MARKER beta-readme-bytes-0002
This sdist belongs exclusively to the beta subpackage.
EOF

cat > beta/src/beta_chain/__init__.py <<'EOF'
"""beta_chain package: beta side of the same-name ``common.py`` control."""

from .common import BETA_COMMON_PAYLOAD, COMMON_MODULE_ID

PACKAGE_MARKER = "beta-chain-demo"

__all__ = ["BETA_COMMON_PAYLOAD", "COMMON_MODULE_ID", "PACKAGE_MARKER"]
EOF

cat > beta/src/beta_chain/common.py <<'EOF'
"""Same basename as alpha_chain/common.py; deliberately different bytes."""

COMMON_MODULE_ID = "common.py@beta"
BETA_COMMON_PAYLOAD = "BETA_COMMON_PAYLOAD_BYTES_0002"

def beta_value() -> str:
    return BETA_COMMON_PAYLOAD
EOF

cat > beta/src/beta_chain/data/beta_data.txt <<'EOF'
BETA_DATA_TXT_PAYLOAD_0002
line-two beta deterministic content
sha-control: beta-data
EOF

"$PYGEN" - <<'PYEOF'
from pathlib import Path
p = Path("beta/src/beta_chain/data/beta_blob.bin")
p.write_bytes(b"BETA_BLOB_BYTES\xff\xfe\xfd" + bytes(range(256))[::-1] + b"\nEND_BETA_BLOB\n")
PYEOF

# ---- Commit the tracked tree and place the shared tag ----
git add .gitattributes README.md ROOT_SHARED_NOTES.md alpha beta
git commit -q -m "Shared release baseline: alpha and beta subpackages"
git tag v1.0.0
# An untracked scratch file created AFTER the tag commit (finder must ignore it)
cat > alpha/UNTRACKED_SCRATCH.txt <<'EOF'
UNTRACKED_SCRATCH_MARKER
This file is never added to Git; the tracked-file finder must not list it.
EOF

echo "FIXTURE_READY repo=$REPO"
git -C "$REPO" log --oneline --decorate
git -C "$REPO" tag -l
