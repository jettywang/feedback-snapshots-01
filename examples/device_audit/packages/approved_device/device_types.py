"""Deployment package A: type-description generator for the approved device profile.

Preserved generation usage (unchanged entry point):

    cstruct-stubgen examples/device_audit/packages/approved_device

or, from the repository root with the project virtualenv:

    .venv/bin/python -m dissect.cstruct.tools.stubgen \
        examples/device_audit/packages/approved_device

The command imports this module, finds the ``cs`` cstruct instance and writes
``device_types.pyi`` next to this file. That ``.pyi`` is the bundled type description
that the offline security audit (``cstruct-audit verify``) checks against the approved
definition tree in ``examples/device_audit/definitions/approved``.

The audit itself never imports this module: it reads the generated ``.pyi`` as data and
parses the approved ``.cs`` files into local type objects.
"""

from pathlib import Path

from dissect.cstruct import cstruct

DEFINITIONS_ROOT = Path(__file__).resolve().parents[2] / "definitions" / "approved"

# Load order follows the transitive dependency direction: sensor -> link frame -> outer device.
cs = cstruct()
cs.loadfile(str(DEFINITIONS_ROOT / "sensor" / "sensor.cs"))
cs.loadfile(str(DEFINITIONS_ROOT / "link" / "frame.cs"))
cs.loadfile(str(DEFINITIONS_ROOT / "device" / "device.cs"))
