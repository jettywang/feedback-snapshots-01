#!/usr/bin/env bash
# Build the patched uvloop extension inside the Linux lab container.
# Bundled libuv is prebuilt in build/libuv-aarch64 (see lab pre-build).
set -u
cd /work
PY=python3
if ! "$PY" -c 'import setuptools, Cython' >/dev/null 2>&1; then
  if [ -x /opt/feedback-venv/bin/python ]; then PY=/opt/feedback-venv/bin/python; fi
fi
echo "USING $PY"; "$PY" -V; "$PY" -c 'import Cython,setuptools;print("Cython",Cython.__version__,"setuptools",setuptools.__version__)'
export UVLOOP_OPT_CFLAGS="${UVLOOP_OPT_CFLAGS:--O1}"
"$PY" setup.py build_ext --cython-always --inplace -j2
rc=$?
echo "BUILD_RC=$rc"
ls -la uvloop/loop.cpython-*.so 2>/dev/null
exit $rc
