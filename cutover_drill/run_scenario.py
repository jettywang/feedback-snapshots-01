"""Module entry: ``python -m cutover_drill.run_scenario``.

The lab fixture injects LAB_OLD_HOST/LAB_NEW_HOST as container IPs; the
scenario client uses them directly and falls back to the literal ``old``/
``new`` names used by host-side DNS shims.
"""
import os
import sys

os.environ.setdefault('CUTOVER_EXPERIMENT', os.environ.get('LAB_EXPERIMENT', 'local'))
sys.path.insert(0, '/work')

from cutover_drill.scenario import run  # noqa: E402

if __name__ == '__main__':
    raise SystemExit(run())
