"""
Read-only reporting of Mach-O platform and minimum-version declarations.

macOS 11 introduced ``LC_BUILD_VERSION`` as the replacement for the
platform-specific ``LC_VERSION_MIN_*`` load commands.  Binaries linked
for older system versions, and some binaries that also carry the newer
command, can contain both forms.  A release review needs to see each
declaration in its slice context instead of a single "latest wins"
value.

This module deliberately only reads.  :class:`MachO` opens the file in
binary mode and none of the structures are written back.
"""

from __future__ import absolute_import

from macholib.MachO import MachO
from macholib.mach_o import (
    CPU_TYPE_NAMES,
    LC_BUILD_VERSION,
    LC_NAMES,
    LC_VERSION_MIN_IPHONEOS,
    LC_VERSION_MIN_MACOSX,
    LC_VERSION_MIN_TVOS,
    LC_VERSION_MIN_WATCHOS,
    PLATFORM_NAMES,
    TOOL_NAMES,
    build_tool_version,
    get_cpu_subtype,
)

_VERSION_MIN_PLATFORMS = {
    LC_VERSION_MIN_MACOSX: "macOS",
    LC_VERSION_MIN_IPHONEOS: "iOS",
    LC_VERSION_MIN_TVOS: "tvOS",
    LC_VERSION_MIN_WATCHOS: "watchOS",
}

# Routing of a disagreement between declarations in a single slice.
# Some differences are only about the version a device must satisfy and
# can be settled by an install/compatibility check; others change what
# the reviewer has to look at (platform or SDK) and need a release
# engineer to explain.
DEVICE_CHECK = "device-compatibility-check"
RELEASE_NOTE = "release-engineer-explanation"

COMPATIBLE = "confirmed-same"
CONFLICT = "conflict"
ONLY_BUILD_VERSION = "build-version-only"
ONLY_VERSION_MIN = "version-min-only"
NO_DECLARATION = "no-declaration"

# Status of one "slot" (platform/minimum/SDK) across the declarations of
# a slice.
SLOT_CONFLICT = "conflict"
SLOT_SAME = "same"


def decode_version(value):
    """
    Decode a packed ``xxxx.yy.zz`` version into ``"X.Y.Z"``.

    Both the ``LC_BUILD_VERSION`` ``minos``/``sdk`` fields and the
    ``LC_VERSION_MIN_*`` ``version``/``sdk`` fields use this packing.
    """
    value = int(value)
    major = (value >> 16) & 0xFFFF
    minor = (value >> 8) & 0xFF
    patch = value & 0xFF
    return "%d.%d.%d" % (major, minor, patch)


def _platform_name(platform):
    if platform in PLATFORM_NAMES:
        return PLATFORM_NAMES[platform]
    return "platform-%d" % (platform,)


def _version_min_declaration(lc, cmd, index):
    command = LC_NAMES.get(lc.cmd, str(lc.cmd))
    platform = _VERSION_MIN_PLATFORMS[lc.cmd]
    info = cmd.describe()
    return {
        "index": index,
        "command": command,
        "command_id": int(lc.cmd),
        "platform": platform,
        "platform_id": None,
        "minimum": info["version"],
        "sdk": info["sdk"],
    }


def _build_version_declaration(lc, cmd, index):
    command = LC_NAMES.get(lc.cmd, str(lc.cmd))
    platform = _platform_name(int(cmd.platform))
    return {
        "index": index,
        "command": command,
        "command_id": int(lc.cmd),
        "platform": platform,
        "platform_id": int(cmd.platform),
        "minimum": decode_version(cmd.minos),
        "sdk": decode_version(cmd.sdk),
    }


def _tool_versions(header, count, data):
    """
    Return the tool records that follow a ``build_version_command``.

    ``MachOHeader.load`` stores the bytes after the fixed part of the
    command in ``data``; the tool records are part of ``cmdsize`` and are
    therefore available without seeking in the file.  A malformed
    command that claims more tools than its payload holds is truncated
    at the available bytes instead of reading past them.
    """
    tools = []
    available = len(data) // 8
    for offset in range(min(count, available)):
        record = build_tool_version.from_str(
            data[offset * 8 : offset * 8 + 8], _endian_=header.endian
        )
        tools.append(
            {
                "tool": TOOL_NAMES.get(int(record.tool), int(record.tool)),
                "tool_id": int(record.tool),
                "version": decode_version(record.version),
            }
        )
    return tools


def _slice_identity(header):
    if header.MH_MAGIC in (0xFEEDFACF, 0xCFFAEDFE):
        size = "64-bit"
    else:
        size = "32-bit"
    arch = CPU_TYPE_NAMES.get(header.header.cputype, header.header.cputype)
    subarch = get_cpu_subtype(header.header.cputype, header.header.cpusubtype)
    return {
        "architecture": arch,
        "subarchitecture": subarch,
        "bits": size,
        "endian": header.endian,
        "offset": int(header.offset),
        "size": int(header.size),
    }


def _classify(slice_declarations):
    build = [d for d in slice_declarations if d["command"] == "LC_BUILD_VERSION"]
    old = [d for d in slice_declarations if d["command"] != "LC_BUILD_VERSION"]

    if not slice_declarations:
        return {"status": NO_DECLARATION, "conflicts": [], "reviewer_action": []}

    # Compare every declaration in the slice for the facts a reviewer
    # needs.  A difference in platform is checked first because the two
    # commands then do not describe the same system.
    fields = {}
    for field in ("platform", "minimum", "sdk"):
        values = []
        for declaration in slice_declarations:
            if declaration[field] not in values:
                values.append(declaration[field])
        fields[field] = sorted(values)

    if all(len(values) == 1 for values in fields.values()):
        if build and old:
            status = COMPATIBLE
        elif build:
            status = ONLY_BUILD_VERSION
        else:
            status = ONLY_VERSION_MIN
        return {"status": status, "conflicts": [], "reviewer_action": []}

    conflicts = []
    if len(fields["platform"]) > 1:
        conflicts.append(
            {
                "field": "platform",
                "values": fields["platform"],
                "reason": "new and old commands name different platforms",
                "route": RELEASE_NOTE,
            }
        )
    if len(fields["minimum"]) > 1:
        conflicts.append(
            {
                "field": "minimum",
                "values": fields["minimum"],
                "reason": "declarations disagree on the minimum system version",
                "route": DEVICE_CHECK,
            }
        )
    if len(fields["sdk"]) > 1:
        conflicts.append(
            {
                "field": "sdk",
                "values": fields["sdk"],
                "reason": "declarations disagree on the SDK version",
                "route": RELEASE_NOTE,
            }
        )
    if len(fields["platform"]) > 1 and len(fields["minimum"]) > 1:
        # Different platforms may legitimately use different version
        # numbering, so the minimum values are not comparable.
        for conflict in conflicts:
            if conflict["field"] == "minimum":
                conflict["route"] = RELEASE_NOTE
                conflict["reason"] = (
                    "platforms differ, so minimum versions are not comparable"
                )
    return {
        "status": CONFLICT,
        "conflicts": conflicts,
        "reviewer_action": sorted(set(conflict["route"] for conflict in conflicts)),
    }


def _slot_summary(slice_declarations, key):
    """
    Summarise one value slot across the declarations of a slice.

    The return value keeps every declaration when they disagree; it
    never collapses to the last or newest value seen.
    """
    if not slice_declarations:
        return {"status": "absent", "declarations": []}
    records = []
    for declaration in slice_declarations:
        records.append(
            {
                "value": declaration[key],
                "command": declaration["command"],
                "declaration_index": declaration["index"],
            }
        )
    values = []
    for record in records:
        if record["value"] not in values:
            values.append(record["value"])
    if len(values) > 1:
        status = SLOT_CONFLICT
    else:
        status = SLOT_SAME
    return {"status": status, "declarations": records}


def slice_report(header):
    """
    Build a read-only report for one Mach-O slice (one header).

    Every version declaration is retained in ``declarations`` together
    with the load command it came from and the command index.  The
    ``status`` field is one of ``build-version-only``,
    ``version-min-only``, ``confirmed-same``, ``conflict`` or
    ``no-declaration``.
    For a conflict ``conflicts`` lists each disagreeing field and routes
    it to either a device compatibility check or a release engineer.
    """
    declarations = []
    for index, (lc, cmd, data) in enumerate(header.commands):
        if lc.cmd == LC_BUILD_VERSION:
            declaration = _build_version_declaration(lc, cmd, index)
            declaration["tools"] = _tool_versions(header, int(cmd.ntools), data)
            declarations.append(declaration)
        elif lc.cmd in _VERSION_MIN_PLATFORMS:
            declarations.append(_version_min_declaration(lc, cmd, index))

    classification = _classify(declarations)

    platforms = []
    seen = set()
    for declaration in declarations:
        if declaration["platform"] in seen:
            continue
        seen.add(declaration["platform"])
        platforms.append(declaration["platform"])

    summary = {
        "platform": _slot_summary(declarations, "platform"),
        "minimum": _slot_summary(declarations, "minimum"),
        "sdk": _slot_summary(declarations, "sdk"),
    }

    return {
        "slice": _slice_identity(header),
        "filetype": header.filetype,
        "platform": platforms[0] if len(platforms) == 1 else platforms,
        "platforms": platforms,
        "status": classification["status"],
        "declarations": declarations,
        "summary": summary,
        "conflicts": classification["conflicts"],
        "reviewer_action": classification["reviewer_action"],
    }


def report(path):
    """
    Return a read-only version-declaration report for *path*.

    The result is a dict with a ``slices`` list, one entry per Mach-O
    header (each architecture of a fat file is reported separately).
    """
    macho = MachO(path)
    return {
        "path": path,
        "slices": [slice_report(header) for header in macho.headers],
    }


def format_report(report_data):
    """
    Render :func:`report` output as stable, line-oriented text.

    Each declaration is printed with its command name, source index and
    the facts it carries so a reviewer can point at the exact load
    command that produced a version.
    """
    lines = [report_data["path"]]
    for number, slice_data in enumerate(report_data["slices"]):
        identity = slice_data["slice"]
        lines.append(
            "  slice %d: %s %s %s endian=%s size=%d"
            % (
                number,
                identity["architecture"],
                identity["subarchitecture"],
                identity["bits"],
                identity["endian"],
                identity["size"],
            )
        )
        lines.append("    status: %s" % (slice_data["status"],))
        platforms = ", ".join(slice_data["platforms"]) or "(none)"
        lines.append("    platform: %s" % (platforms,))
        for declaration in slice_data["declarations"]:
            lines.append(
                "    declaration %d: %s platform=%s minimum=%s sdk=%s"
                % (
                    declaration["index"],
                    declaration["command"],
                    declaration["platform"],
                    declaration["minimum"],
                    declaration["sdk"],
                )
            )
            for tool in declaration.get("tools", []):
                lines.append("      tool %s %s" % (tool["tool"], tool["version"]))
        for conflict in slice_data["conflicts"]:
            lines.append(
                "    conflict %s: %s -> %s"
                % (conflict["field"], conflict["reason"], conflict["route"])
            )
    return "\n".join(lines)
