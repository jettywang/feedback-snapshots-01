# /// script
# requires-python = ">=3.10"
# dependencies = ["dissect.cstruct"]
# ///
from __future__ import annotations

from dissect.cstruct import cstruct

# Two local definitions of the same hardware status enum.
# The old definition gives a legal value two names; the new one names a reserved number.
old_definition = """
enum HardwareStatus : uint8 {
    OFFLINE = 0,
    ONLINE  = 1,
    ACTIVE  = 1,
    STANDBY = 2
};

struct status_record {
    HardwareStatus  status;
};
"""

new_definition = """
enum HardwareStatus : uint8 {
    OFFLINE  = 0,
    ONLINE   = 1,
    ACTIVE   = 1,
    STANDBY  = 2,
    RESERVED = 3
};

struct status_record {
    HardwareStatus  status;
};
"""

old_cs = cstruct(old_definition)
new_cs = cstruct(new_definition)

# A normal record: value 1 (aliased in both definitions) and value 3 (named only in the new definition)
record = b"\x01\x03"

# One processing process keeps the decoded objects; reports are generated only afterwards.
decoded = [
    old_cs.status_record(record[0:1]).status,  # read 1, old definition
    new_cs.status_record(record[0:1]).status,  # read 2, new definition
    new_cs.status_record(record[1:2]).status,  # read 3, new definition
]

# The first review report, after the third read, recomputes the adopted definition, value and display.
for index, member in enumerate(decoded, start=1):
    print(f"read {index}")
    print(f"  display : {member}")
    print(f"  equals 1: {member == 1}")
    print(f"  report  : {member.forensic_record()}")

# The reserved number is undeclared in the old definition, so it carries no candidate name there.
print("old definition, value 3:", old_cs.HardwareStatus(b"\x03").forensic_record())
