"""Audit a rotated/compressed Loguru archive and attribute one security event.

The report is deliberately explicit about *why* an object is selected:

* provenance comes from parsed records, never from the file name or the file mtime;
* the gzip/tar/zip embedded member name is reported as supporting evidence only;
* an object that exists but cannot be decoded is reported as ``unreadable`` together with
  the time range it is expected to cover, so the range is marked *unknown* rather than
  silently reported as containing no event.
"""

import argparse
import datetime
import json
import os
import re

from .archive_probe import describe_object, find_records

UTC = datetime.timezone.utc


def _window_start(path_name):
    match = re.search(r"(\d{4}-\d{2}-\d{2})T(\d{2}):(\d{2}):(\d{2})\.(\d{6})", path_name)
    if not match:
        return None
    return datetime.datetime.strptime(
        "%s %s:%s:%s.%s" % match.groups(), "%Y-%m-%d %H:%M:%S.%f"
    ).replace(tzinfo=UTC)


def _window_start_in_name(path_name):
    """Start announced by a name such as ``security.2026-11-23_07-50-00_000000.log``."""
    match = re.search(r"(\d{4}-\d{2}-\d{2})_(\d{2})-(\d{2})-(\d{2})_(\d{6})\.log", path_name)
    if not match:
        return None
    return datetime.datetime.strptime(
        "%s %s:%s:%s.%s" % match.groups(), "%Y-%m-%d %H:%M:%S.%f"
    ).replace(tzinfo=UTC)


def _expected_range(path_name, sibling_names, readable_start):
    """Derive the window announced by a Loguru product name (07:50 -> 07:50-08:00)."""
    start = _window_start_in_name(path_name)
    if start is None:
        return None
    starts = [value for value in (_window_start_in_name(name) for name in sibling_names) if value]
    later = sorted(value for value in starts if value > start)
    end = later[0] if later else readable_start
    label = "window derived from rotation name; end is the next known rotation start"
    if end is None:
        label = "window derived from rotation name; end unknown"
    elif end == readable_start:
        label = "window derived from rotation name; end is the first retained record"
    return {
        "first": start.isoformat(),
        "last": end.isoformat() if end else None,
        "label": label,
    }


def _collect(directory):
    objects = []
    for root, _dirs, files in os.walk(directory):
        for name in files:
            absolute = os.path.join(root, name)
            described = describe_object(absolute)
            described["absolute_path"] = described["path"]
            described["path"] = os.path.relpath(absolute, directory)
            objects.append(described)
    return sorted(objects, key=lambda obj: obj["path"])


def _span(objects):
    values = []
    for obj in objects:
        for record in obj["records"]:
            values.append(record["timestamp"])
    if not values:
        return None
    return {"first": min(values).isoformat(), "last": max(values).isoformat()}


def build_report(directory, event):
    objects = _collect(directory)
    matches = find_records(objects, event)
    unreadable = [obj for obj in objects if not obj["readable"]]

    if len(matches) == 1:
        confidence = "confirmed"
        verdict = "attributed"
        note = "exactly one parsed object contains an exact match"
    elif len(matches) > 1:
        confidence = "conflicting"
        verdict = "conflicting"
        note = "several parsed objects contain an exact match"
    elif unreadable:
        confidence = "unknown"
        verdict = "unknown"
        note = "no readable object matches, but unreadable objects leave a gap"
    else:
        confidence = "none"
        verdict = "absent"
        note = "all objects are readable and none contains an exact match"

    return {
        "archive": os.path.abspath(directory),
        "event": event,
        "attribution": {
            "object": matches[0]["path"] if len(matches) == 1 else None,
            "objects": [obj["path"] for obj in matches],
            "confidence": confidence,
            "verdict": verdict,
            "note": note,
            "basis": "parsed-records",
        },
        "known_span": _span(objects),
        "unknown_ranges": [
            {
                "object": obj["path"],
                "kind": obj["kind"],
                "embedded_name": obj["embedded_name"],
                "reason": obj["reason"],
                "expected_range": _expected_range(
                    obj["embedded_name"] or obj["path"],
                    [other["embedded_name"] or other["path"] for other in objects],
                    min((r["timestamp"] for other in objects if other is not obj
                         for r in other["records"]), default=None),
                ),
            }
            for obj in unreadable
        ],
        "objects": objects,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", nargs="?", default=os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "sample", "archive"))
    parser.add_argument("--event", default="SEC-4731")
    arguments = parser.parse_args(argv)
    report = build_report(arguments.directory, arguments.event)
    print(json.dumps(report, indent=2, default=str))


if __name__ == "__main__":
    main()
