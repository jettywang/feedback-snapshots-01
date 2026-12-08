import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "ordercutover.settings")
import django; django.setup()
from django.db import connections
from run_all import provision, functional
provision(); connections.close_all(); functional(); print("FUNCTIONAL OK")
