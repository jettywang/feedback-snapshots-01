#!/usr/bin/env python3
"""Run tests/test_log_rotation_integration.py without pytest installed.

The Linux lab image used for dynamic verification ships stdlib-only Python;
this installs a tiny pytest shim (the integration test only uses
``pytest.mark.skipif`` and ``pytest.fail``) and invokes the test function
with a temporary tmp_path. Under real CI pytest runs the same file directly.
"""
import importlib.util
import pathlib
import sys
import tempfile
import traceback
import types


class _MarkFactory:
    def skipif(self, *args, **kwargs):
        def decorator(func):
            return func
        return decorator


pytest_shim = types.ModuleType("pytest")
pytest_shim.mark = _MarkFactory()


def _fail(message=""):
    raise AssertionError(message)


pytest_shim.fail = _fail
sys.modules["pytest"] = pytest_shim

test_path = pathlib.Path("/work/tests/test_log_rotation_integration.py")
if not test_path.exists():
    test_path = pathlib.Path(__file__).resolve().parents[2] / \
        "tests" / "test_log_rotation_integration.py"

spec = importlib.util.spec_from_file_location(
    "test_log_rotation_integration", test_path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

tmp = pathlib.Path(tempfile.mkdtemp(prefix="rot-integration-"))
print("running", test_path, "with tmp", tmp, flush=True)
try:
    module.test_double_rotation_conserves_all_ids(tmp)
    print("INTEGRATION_TEST_DIRECT_PASS")
except Exception:  # noqa: BLE001
    traceback.print_exc()
    print("INTEGRATION_TEST_DIRECT_FAIL")
    sys.exit(1)
