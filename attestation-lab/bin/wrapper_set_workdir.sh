#!/usr/bin/env bash
# Wrapper that changes the working directory BEFORE launching the real build
# program. It models the "one protected build has its workdir set by a wrapper"
# scenario. The recorder (in-toto / surrogate) is invoked at the project root,
# but the spawned process actually runs inside project/subpkg.
#
# IMPORTANT: the chdir happens in this wrapper child process. It does not change
# the recorder parent process's cwd. That gap is exactly what the lab measures.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LAB_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
TARGET_DIR="${LAB_ROOT}/project/subpkg"

echo "WRAPPER_PID=$$"
echo "WRAPPER_CWD_BEFORE=$(pwd)"
cd "${TARGET_DIR}"
echo "WRAPPER_CWD_AFTER=$(pwd)"

# Exec the python program in the new working directory, forwarding all args.
exec "${PYTHON:-python3}" "${LAB_ROOT}/bin/build_step.py" "$@"
