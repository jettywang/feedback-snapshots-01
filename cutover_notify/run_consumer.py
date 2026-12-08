#!/usr/bin/env python3
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from notifycut.bootstrap import setup_django

setup_django()

from notifycut.consumer_worker import main

if __name__ == "__main__":
    main()
