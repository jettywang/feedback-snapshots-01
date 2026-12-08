#!/usr/bin/env python3
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from notifycut.broker_server import main

if __name__ == "__main__":
    main()
