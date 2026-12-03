"""Deployment package B: same outer structure name, swapped indirect dependency.

This package keeps the identical outermost ``DevicePacket`` name and the shared
``device.cs`` / ``frame.cs`` definitions, but loads the replacement sensor dependency
``definitions/swapped/sensor_layout_v2.cs`` whose indirect ``SensorReading`` /
``SensorPayload`` real field layout differs from the approved baseline.

Generate its bundled description with the preserved entry point:

    cstruct-stubgen examples/device_audit/packages/swapped_device

The generated ``device_types.pyi`` still reads correctly and keeps every outer name;
the offline audit must trace the change to the specific swapped definition.
"""

from pathlib import Path

from dissect.cstruct import cstruct

DEFINITIONS_ROOT = Path(__file__).resolve().parents[2] / "definitions"
APPROVED_ROOT = DEFINITIONS_ROOT / "approved"
SWAPPED_ROOT = DEFINITIONS_ROOT / "swapped"

cs = cstruct()
# Only the indirect sensor dependency is swapped; the link and device definitions are shared.
cs.loadfile(str(SWAPPED_ROOT / "sensor_layout_v2.cs"))
cs.loadfile(str(APPROVED_ROOT / "link" / "frame.cs"))
cs.loadfile(str(APPROVED_ROOT / "device" / "device.cs"))
