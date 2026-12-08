#!/usr/bin/env python3
"""One-command T14 acceptance drill (run inside the lab client container)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Django settings/app registry must be ready before notifycut modules import
# the ORM models (model classes are bound at class creation time).
from notifycut.bootstrap import setup_django

setup_django()

from notifycut.drill import main

if __name__ == "__main__":
    sys.exit(main())
