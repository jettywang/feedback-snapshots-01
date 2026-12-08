"""Entry point for the cutover lab run.

Sets an experiment-scoped RQ key prefix before importing rq and maps the
LAB_*_HOST values to the private-network names reachable from the lab
container (the documented IPs sit on a different subnet).
"""
import os
import sys

os.environ.setdefault('RQ_KEY_PREFIX', f"rqlab:{os.environ.get('LAB_EXPERIMENT', 'local')}")
os.environ['LAB_OLD_HOST'] = 'old'
os.environ['LAB_NEW_HOST'] = 'new'
os.environ.setdefault('LAB_OLD_PORT', '6379')
os.environ.setdefault('LAB_NEW_PORT', '6379')

sys.path.insert(0, '/work')

from lab_cutover.cutover import run  # noqa: E402

if __name__ == '__main__':
    run()
