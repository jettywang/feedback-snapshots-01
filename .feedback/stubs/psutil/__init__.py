"""Minimal psutil shim for running tests/test_worker.py in the lab image,
which does not ship psutil. Only ``psutil.pid_exists`` is used by that module."""
import errno
import os


def pid_exists(pid: int) -> bool:
    if pid is None or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError as exc:
        return exc.errno != errno.ESRCH
    return True
