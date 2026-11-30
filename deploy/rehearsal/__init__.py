"""Offline adapter-upgrade rehearsal for ncclient device handlers.

The package never opens a transport.  It instantiates real device handlers and
real manager operations against a recording session, then compares the XML
request category, capability assertions, and datastore scope of two adapter
profiles.
"""

__all__ = ["__version__"]
__version__ = "1.0.0"
