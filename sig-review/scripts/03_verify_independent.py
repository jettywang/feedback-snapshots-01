#!/usr/bin/env python3
"""
Independent byte-level verifier for the Mach-O signature-coverage review.

This script does NOT use ruby-macho or any Mach-O library. It reads raw bytes
with stdlib only, parses the fat/Mach-O headers, LC_CODE_SIGNATURE and the
embedded SuperBlob/CodeDirectory structures, then recomputes every CodeDirectory
page hash over the exact byte intervals the directory claims to cover.

It also compares preserved original/modified artifact pairs and reports:
  * outer (whole-file) SHA-256 change,
  * per-architecture declared slice ranges and slice SHA-256,
  * exact slice-relative differing byte intervals,
  * CodeDirectory coverage interval (code_limit) and per-page match results,
  * whether each signature blob itself is unchanged.

Usage: python3 03_verify_independent.py
Writes evidence/verification.json and prints a human-readable report.
"""
from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVID = ROOT / "evidence"
EVID.mkdir(exist_ok=True)

PAGE_SIZE_DEFAULT = 4096
LC_CODE_SIGNATURE = 0x1D

FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC64 = 0xCAFEBABF
FAT_CIGAM = 0xBEBAFECA
MH_MAGIC_64 = 0xFEEDFACF
MH_MAGIC = 0xFEEDFACE
MH_CIGAM_64 = 0xCFFAEDFE
MH_CIGAM = 0xCEFAEDFE

CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_CODEDIRECTORY = 0xFADE0C02

CPU_NAMES = {
    0x01000007: "x86_64",
    0x0100000C: "arm64",
    0x00000007: "x86",
    0x0000000C: "arm",
    0x01000000 | 12: "arm64",
}

TRACKS = [
    {
        "track": "thin-arm64",
        "kind": "thin",
        "original": ROOT / "artifacts/thin-arm64/original/hello_arm64_original.bin",
        "modified": ROOT / "artifacts/thin-arm64/modified/hello_arm64_loadrecord.bin",
        "change": "rewrite LC_RPATH load record in the single arm64 slice",
    },
    {
        "track": "fat-layout",
        "kind": "fat",
        "original": ROOT / "artifacts/fat-layout/original/hello_fat_original.bin",
        "modified": ROOT / "artifacts/fat-layout/modified/hello_fat_layout_only.bin",
        "change": "reverse slice order, move x86_64 to 2^16? no: 2^14 boundary, repad; slice bytes identical",
    },
    {
        "track": "fat-loadmod",
        "kind": "fat",
        "original": ROOT / "artifacts/fat-loadmod/original/hello_fat_original.bin",
        "modified": ROOT / "artifacts/fat-loadmod/modified/hello_fat_arm64_loadrecord.bin",
        "change": "rewrite LC_RPATH load record in the arm64 slice only; x86_64 untouched",
    },
]


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha1(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest()


def digest_for(hash_type: int):
    # CS_HASHTYPE_SHA1=1, CS_HASHTYPE_SHA256=2 (ruby signer emits 2)
    if hash_type == 1:
        return hashlib.sha1, 20
    if hash_type in (2, 3):
        return hashlib.sha256, 32
    if hash_type == 4:
        return hashlib.sha384, 48
    raise ValueError(f"unsupported CodeDirectory hash type {hash_type}")


def cpu_name(cputype: int) -> str:
    return CPU_NAMES.get(cputype, f"cpu_0x{cputype:08x}")


def parse_fat(data: bytes):
    """Return (fat_info, [arch descriptors]) or (None, None) for a thin file."""
    magic_be = struct.unpack_from(">I", data, 0)[0]
    if magic_be not in (FAT_MAGIC, FAT_MAGIC64, FAT_CIGAM):
        return None, None

    # Fat headers are big-endian on disk; FAT_CIGAM denotes a byte-swapped view.
    endian = ">" if magic_be in (FAT_MAGIC, FAT_MAGIC64) else "<"
    magic = struct.unpack_from(endian + "I", data, 0)[0]
    if magic not in (FAT_MAGIC, FAT_MAGIC64):
        raise ValueError(f"unrecognized fat magic 0x{magic:08x}")

    nfat = struct.unpack_from(endian + "I", data, 4)[0]
    archs = []
    off = 8
    if magic == FAT_MAGIC:
        for _ in range(nfat):
            cputype, cpusubtype, offset, size, align = struct.unpack_from(">iiIII", data, off)
            archs.append({
                "arch": cpu_name(cputype & 0xFFFFFFFF),
                "cputype": cputype & 0xFFFFFFFF,
                "cpusubtype": cpusubtype & 0xFFFFFFFF,
                "base": offset,
                "size": size,
                "align_log2": align,
                "entry_offset": off,
                "entry_size": 20,
            })
            off += 20
    else:
        for _ in range(nfat):
            cputype, cpusubtype, offset, size, align, _reserved = struct.unpack_from(">iiQQII", data, off)
            archs.append({
                "arch": cpu_name(cputype & 0xFFFFFFFF),
                "cputype": cputype & 0xFFFFFFFF,
                "cpusubtype": cpusubtype & 0xFFFFFFFF,
                "base": offset,
                "size": size,
                "align_log2": align,
                "entry_offset": off,
                "entry_size": 32,
            })
            off += 32
    fat_info = {"magic": f"0x{magic:08x}", "nfat_arch": nfat, "header_bytes": off}
    return fat_info, archs


def parse_macho_slice(slice_bytes: bytes, slice_base: int, outer: bytes):
    """Parse one thin Mach-O slice and its embedded signature directory."""
    magic_be = struct.unpack_from(">I", slice_bytes, 0)[0]
    if magic_be in (MH_MAGIC_64, MH_CIGAM_64):
        # magic read big-endian: MH_MAGIC_64 on disk means big-endian fields;
        # MH_CIGAM_64 (byte-swapped) means the slice fields are little-endian.
        endian = ">" if magic_be == MH_MAGIC_64 else "<"
        header_size = 32
        is64 = True
    elif magic_be in (MH_MAGIC, MH_CIGAM):
        endian = ">" if magic_be == MH_MAGIC else "<"
        header_size = 28
        is64 = False
    else:
        raise ValueError(f"not a Mach-O slice: magic 0x{magic_be:08x}")

    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags = struct.unpack_from(
        endian + "IiiIIII", slice_bytes, 0
    )
    lc_off = header_size
    lc_end = header_size + sizeofcmds
    signature_cmd = None
    rpath_cmds = []
    load_commands = []

    while lc_off < lc_end:
        cmd, cmdsize = struct.unpack_from(endian + "II", slice_bytes, lc_off)
        if cmdsize < 8 or lc_off + cmdsize > lc_end:
            raise ValueError(f"invalid load command at slice+{lc_off}: cmd=0x{cmd:x} cmdsize={cmdsize}")
        load_commands.append({"cmd": cmd, "offset_rel": lc_off, "cmdsize": cmdsize})
        if cmd == LC_CODE_SIGNATURE:
            dataoff, datasize = struct.unpack_from(endian + "II", slice_bytes, lc_off + 8)
            signature_cmd = {"dataoff_rel": dataoff, "datasize": datasize,
                              "lc_offset_rel": lc_off}
        if cmd == 0x8000001C:  # LC_RPATH
            path_offset = struct.unpack_from(endian + "I", slice_bytes, lc_off + 8)[0]
            raw = slice_bytes[lc_off + path_offset: lc_off + cmdsize]
            rpath_cmds.append(raw.split(b"\x00", 1)[0].decode("utf-8", "replace"))
        lc_off += cmdsize

    result = {
        "magic": f"0x{magic:08x}",
        "endian": "little" if endian == "<" else "big",
        "is_64": is64,
        "cputype": cputype & 0xFFFFFFFF,
        "arch": cpu_name(cputype & 0xFFFFFFFF),
        "cpusubtype": cpusubtype & 0xFFFFFFFF,
        "filetype": filetype,
        "ncmds": ncmds,
        "sizeofcmds": sizeofcmds,
        "header_size": header_size,
        "rpaths": rpath_cmds,
        "lc_code_signature": signature_cmd,
        "code_directory": None,
        "page_verification": None,
        "special_verification": None,
        "signature_blob_sha256": None,
    }

    if signature_cmd is None:
        return result

    dataoff = signature_cmd["dataoff_rel"]
    datasize = signature_cmd["datasize"]
    sig_abs_in_slice = dataoff
    superblob = slice_bytes[sig_abs_in_slice:sig_abs_in_slice + datasize]
    if len(superblob) < 12:
        raise ValueError("LC_CODE_SIGNATURE range too short for SuperBlob")
    result["signature_blob_sha256"] = sha256(superblob)
    result["signature_range"] = {
        "slice_relative": [dataoff, dataoff + datasize],
        "outer_absolute": [slice_base + dataoff, slice_base + dataoff + datasize],
    }

    sb_magic, sb_len, sb_count = struct.unpack_from(">III", superblob, 0)
    if sb_magic != CSMAGIC_EMBEDDED_SIGNATURE:
        # Could be a bare CodeDirectory in exotic cases; handle minimally.
        result["code_directory"] = parse_code_directory(superblob)
        return result

    indices = []
    for i in range(sb_count):
        ctype, coff = struct.unpack_from(">II", superblob, 12 + i * 8)
        indices.append({"type": ctype, "offset": coff})

    cd_report = None
    requirements_blob = None
    for idx in indices:
        blob = superblob[idx["offset"]:]
        bmagic, blen = struct.unpack_from(">II", blob, 0)
        if bmagic == CSMAGIC_CODEDIRECTORY and cd_report is None:
            cd_report = parse_code_directory(blob)
            cd_report["superblob_index_type"] = idx["type"]
            cd_report["superblob_offset"] = idx["offset"]
        if idx["type"] == 2:  # CSSLOT_REQUIREMENTS
            requirements_blob = blob[:blen]

    result["code_directory"] = cd_report

    if cd_report is not None:
        result["page_verification"] = verify_pages(slice_bytes, cd_report)
        if requirements_blob is not None:
            ht = cd_report["hash_type"]
            digest, hsize = digest_for(ht)
            expected = cd_report["special_hashes"].get("2")
            actual = digest(requirements_blob).digest()
            result["special_verification"] = {
                "slot": 2,
                "name": "CSSLOT_REQUIREMENTS",
                "hash_type": ht,
                "matches": expected == actual,
                "expected_sha": expected.hex() if expected else None,
                "actual_sha": actual.hex(),
                "requirements_blob_sha256": sha256(requirements_blob),
            }
    return result


def parse_code_directory(cd: bytes) -> dict:
    magic, length, version, flags, hash_offset, ident_offset, n_special, n_code, code_limit = \
        struct.unpack_from(">9I", cd, 0)
    hash_size = cd[36]
    hash_type = cd[37]
    platform = cd[38]
    page_size_exp = cd[39]
    page_size = 1 << page_size_exp if page_size_exp else PAGE_SIZE_DEFAULT

    code_limit_effective = code_limit
    if version >= 0x20300 and length >= 64:
        code_limit64 = struct.unpack_from(">Q", cd, 56)[0]
        if code_limit64:
            code_limit_effective = code_limit64

    ident_end = cd.index(b"\x00", ident_offset)
    identifier = cd[ident_offset:ident_end].decode("utf-8", "replace")

    special_hashes = {}
    for slot in range(1, n_special + 1):
        start = hash_offset - slot * hash_size
        special_hashes[slot] = cd[start:start + hash_size]

    code_hashes = [cd[hash_offset + i * hash_size:hash_offset + (i + 1) * hash_size]
                   for i in range(n_code)]

    return {
        "magic": f"0x{magic:08x}",
        "length": length,
        "version": f"0x{version:08x}",
        "version_int": version,
        "flags": flags,
        "flags_hex": f"0x{flags:08x}",
        "identifier": identifier,
        "hash_offset": hash_offset,
        "ident_offset": ident_offset,
        "n_special_slots": n_special,
        "n_code_slots": n_code,
        "code_limit": code_limit_effective,
        "code_limit32": code_limit,
        "hash_size": hash_size,
        "hash_type": hash_type,
        "hash_type_name": {1: "SHA1", 2: "SHA256", 3: "SHA256_TRUNC", 4: "SHA384"}.get(hash_type, "?"),
        "platform": platform,
        "page_size_exponent": page_size_exp,
        "page_size": page_size,
        "cd_blob_sha256": sha256(cd[:length]),
        "special_hashes": special_hashes,
        "code_hashes": code_hashes,
    }


def verify_pages(slice_bytes: bytes, cd: dict) -> dict:
    """Recompute page hashes over the covered prefix of the slice."""
    digest_ctor, hash_size = digest_for(cd["hash_type"])
    limit = cd["code_limit"]
    page_size = cd["page_size"]
    n_slots = cd["n_code_slots"]

    covered = slice_bytes[:limit]
    expected_slots = (limit + page_size - 1) // page_size
    slot_results = []
    mismatches = []
    for slot in range(n_slots):
        start = slot * page_size
        chunk = covered[start:min(start + page_size, limit)]
        actual = digest_ctor(chunk).digest()
        expected = cd["code_hashes"][slot] if slot < len(cd["code_hashes"]) else b""
        ok = actual == expected
        slot_results.append({"slot": slot, "ok": ok,
                             "covered_start_rel": start,
                             "covered_end_rel": start + len(chunk)})
        if not ok:
            mismatches.append({
                "slot": slot,
                "covered_interval_slice_rel": [start, start + len(chunk)],
                "expected_hash": expected.hex(),
                "recomputed_hash": actual.hex(),
            })

    return {
        "covered_interval_slice_rel": [0, limit],
        "covered_bytes": limit,
        "declared_n_code_slots": n_slots,
        "expected_slots_for_limit": expected_slots,
        "all_slots_match": not mismatches and n_slots == expected_slots,
        "matching_slots": sum(1 for r in slot_results if r["ok"]),
        "total_slots": n_slots,
        "mismatches": mismatches,
        "hash_semantics": "exact remaining bytes of final page (no zero padding), matching ruby-macho CodeDirectory.build",
    }


def diff_intervals(a: bytes, b: bytes):
    """Contiguous byte-difference runs between equal-length byte strings."""
    n = min(len(a), len(b))
    intervals = []
    start = None
    for i in range(n):
        if a[i] != b[i]:
            if start is None:
                start = i
        else:
            if start is not None:
                intervals.append([start, i])
                start = None
    if start is not None:
        intervals.append([start, n])
    if len(a) != len(b):
        intervals.append([n, max(len(a), len(b))])
    total_changed = sum(end - beg for beg, end in intervals)
    return intervals, total_changed, len(a), len(b)


def analyze_artifact(path: Path) -> dict:
    data = path.read_bytes()
    fat_info, archs = parse_fat(data)
    report = {
        "path": str(path),
        "file_name": path.name,
        "size": len(data),
        "outer_sha256": sha256(data),
        "kind": "fat" if fat_info else "thin",
        "fat": fat_info,
        "slices": [],
    }
    if fat_info:
        for arch in archs:
            base, size = arch["base"], arch["size"]
            slice_bytes = data[base:base + size]
            parsed = parse_macho_slice(slice_bytes, base, data)
            parsed["fat_arch"] = arch
            parsed["slice_sha256"] = sha256(slice_bytes)
            parsed["slice_length"] = len(slice_bytes)
            report["slices"].append(parsed)
    else:
        parsed = parse_macho_slice(data, 0, data)
        parsed["fat_arch"] = None
        parsed["slice_sha256"] = sha256(data)
        parsed["slice_length"] = len(data)
        report["slices"].append(parsed)
    return report


def pair_analysis(track: dict, orig: dict, mod: dict) -> dict:
    out = {
        "track": track["track"],
        "change_description": track["change"],
        "outer": {
            "original_size": orig["size"],
            "modified_size": mod["size"],
            "original_sha256": orig["outer_sha256"],
            "modified_sha256": mod["outer_sha256"],
            "outer_hash_changed": orig["outer_sha256"] != mod["outer_sha256"],
        },
        "architectures": [],
    }
    orig_by_arch = {s["arch"]: s for s in orig["slices"]}
    mod_by_arch = {s["arch"]: s for s in mod["slices"]}
    for arch_name in sorted(set(orig_by_arch) | set(mod_by_arch)):
        o = orig_by_arch.get(arch_name)
        m = mod_by_arch.get(arch_name)
        entry = {"arch": arch_name, "present_in_original": o is not None,
                 "present_in_modified": m is not None}
        if o and m:
            o_bytes = Path(track["original"]).read_bytes()
            m_bytes = Path(track["modified"]).read_bytes()
            o_base = o["fat_arch"]["base"] if o["fat_arch"] else 0
            m_base = m["fat_arch"]["base"] if m["fat_arch"] else 0
            o_slice = o_bytes[o_base:o_base + o["slice_length"]]
            m_slice = m_bytes[m_base:m_base + m["slice_length"]]
            intervals, changed, lo, ln = diff_intervals(o_slice, m_slice)
            entry["slice_range_original_outer"] = [o_base, o_base + o["slice_length"]]
            entry["slice_range_modified_outer"] = [m_base, m_base + m["slice_length"]]
            entry["slice_sha256_original"] = o["slice_sha256"]
            entry["slice_sha256_modified"] = m["slice_sha256"]
            entry["slice_content_identical"] = o["slice_sha256"] == m["slice_sha256"]
            entry["byte_diff"] = {
                "slice_length_original": lo,
                "slice_length_modified": ln,
                "changed_bytes": changed,
                "differing_intervals_slice_relative": intervals,
                "differing_intervals_outer_original": [[o_base + a, o_base + b] for a, b in intervals],
                "differing_intervals_outer_modified": [[m_base + a, m_base + b] for a, b in intervals],
            }
            for label, sl in (("original_cd", o), ("modified_cd", m)):
                cd = sl.get("code_directory")
                pv = sl.get("page_verification")
                entry[label] = {
                    "lc_code_signature": sl.get("lc_code_signature"),
                    "signature_blob_sha256": sl.get("signature_blob_sha256"),
                    "signature_range": sl.get("signature_range"),
                    "rpaths": sl.get("rpaths"),
                    "code_directory": None if cd is None else {
                        "identifier": cd["identifier"],
                        "version": cd["version"],
                        "flags_hex": cd["flags_hex"],
                        "hash_type": cd["hash_type_name"],
                        "page_size": cd["page_size"],
                        "code_limit": cd["code_limit"],
                        "n_code_slots": cd["n_code_slots"],
                        "n_special_slots": cd["n_special_slots"],
                        "cd_blob_sha256": cd["cd_blob_sha256"],
                    },
                    "page_verification": pv,
                    "special_verification": sl.get("special_verification"),
                }
            entry["signature_blob_unchanged"] = (
                o.get("signature_blob_sha256") is not None and
                o["signature_blob_sha256"] == m.get("signature_blob_sha256")
            )
            ov = o.get("page_verification") or {}
            mv = m.get("page_verification") or {}
            entry["facts"] = {
                "original_directory_fully_verifies": bool(ov.get("all_slots_match")),
                "modified_directory_still_fully_verifies": bool(mv.get("all_slots_match")),
                "changed_pages_in_modified": [mm["slot"] for mm in (mv.get("mismatches") or [])],
                "covered_interval_was_modified": bool(
                    mv.get("mismatches") and any(
                        iv[0] < (m.get("code_directory") or {}).get("code_limit", 0)
                        for iv in intervals
                    )
                ),
            }
        out["architectures"].append(entry)
    return out


def print_report(verification: dict):
    lines = []
    def emit(s=""):
        print(s)
        lines.append(s)

    emit("=" * 78)
    emit("Independent Mach-O signature-coverage verification (stdlib Python)")
    emit("=" * 78)
    for pv in verification["pairs"]:
        emit(f"\n### Track: {pv['track']}")
        emit(f"  change: {pv['change_description']}")
        o = pv["outer"]
        emit(f"  outer SHA-256 changed: {o['outer_hash_changed']}")
        emit(f"    original {o['original_size']}B {o['original_sha256']}")
        emit(f"    modified {o['modified_size']}B {o['modified_sha256']}")
        for a in pv["architectures"]:
            emit(f"  -- arch {a['arch']} --")
            emit(f"     slice ranges orig={a.get('slice_range_original_outer')} "
                 f"mod={a.get('slice_range_modified_outer')} (outer file offsets)")
            emit(f"     slice identical: {a.get('slice_content_identical')} "
                 f"| sig blob unchanged: {a.get('signature_blob_unchanged')}")
            d = a.get("byte_diff")
            if d:
                emit(f"     byte diff: {d['changed_bytes']} changed byte(s); "
                     f"slice-relative intervals={d['differing_intervals_slice_relative']}")
            for label in ("original_cd", "modified_cd"):
                info = a.get(label, {})
                cd = info.get("code_directory")
                pvf = info.get("page_verification") or {}
                if cd:
                    emit(f"     [{label}] id={cd['identifier']!r} {cd['hash_type']} "
                         f"page={cd['page_size']} code_limit={cd['code_limit']} "
                         f"slots={cd['n_code_slots']} flags={cd['flags_hex']} "
                         f"cdSha256={cd['cd_blob_sha256'][:16]}...")
                    emit(f"       pages: {pvf.get('matching_slots')}/{pvf.get('total_slots')} match "
                         f"all_match={pvf.get('all_slots_match')} "
                         f"mismatch_slots={[m['slot'] for m in pvf.get('mismatches', [])]}")
                    for mm in pvf.get("mismatches", []):
                        emit(f"         slot {mm['slot']} covered slice-rel "
                             f"{mm['covered_interval_slice_rel']}: "
                             f"dir={mm['expected_hash'][:16]}.. recomputed={mm['recomputed_hash'][:16]}..")
                else:
                    emit(f"     [{label}] no CodeDirectory parsed")
            f = a.get("facts", {})
            emit(f"     FACTS: orig_cd_valid={f.get('original_directory_fully_verifies')} "
                 f"mod_cd_valid={f.get('modified_directory_still_fully_verifies')} "
                 f"changed_pages={f.get('changed_pages_in_modified')} "
                 f"covered_bytes_modified={f.get('covered_interval_was_modified')}")
    (EVID / "verify_stdout_report.txt").write_text("\n".join(lines) + "\n")


def main():
    artifacts = {}
    for track in TRACKS:
        for role in ("original", "modified"):
            p = track[role]
            artifacts[str(p)] = analyze_artifact(p)

    pairs = []
    for track in TRACKS:
        pairs.append(pair_analysis(track,
                                   artifacts[str(track["original"])],
                                   artifacts[str(track["modified"])]))

    verification = {
        "tool": "03_verify_independent.py (independent stdlib byte parser; no ruby-macho)",
        "artifacts": list(artifacts.values()),
        "pairs": pairs,
    }

    def json_default(obj):
        if isinstance(obj, bytes):
            return obj.hex()
        raise TypeError(f"Object of type {obj.__class__.__name__} is not JSON serializable")

    (EVID / "verification.json").write_text(
        json.dumps(verification, indent=2, sort_keys=False, default=json_default) + "\n"
    )
    print_report(verification)
    print(f"\n[ok] wrote {EVID / 'verification.json'}")


if __name__ == "__main__":
    main()
