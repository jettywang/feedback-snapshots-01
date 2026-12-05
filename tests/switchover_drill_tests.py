import importlib.util
from pathlib import Path

_drill_path = Path(__file__).resolve().parent.parent / "drills" / "switchover_drill.py"
_spec = importlib.util.spec_from_file_location("switchover_drill", str(_drill_path))
switchover_drill = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(switchover_drill)


def test_switchover_drill(tmp_path):
    checks = switchover_drill.run_drill(str(tmp_path / "store"))
    failures = [check for check in checks if not check.ok]
    assert not failures, "drill checks failed: {0}".format(
        [check.name for check in failures])
