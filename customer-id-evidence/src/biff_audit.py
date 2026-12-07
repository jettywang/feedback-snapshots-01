"""Byte-level audit of BIFF8 records inside an .xls (CFB) workbook.

This is a supplementary evidence layer: the authoritative cell/format evidence
comes from xlrd's object API (extract_evidence.py).  This walker uses xlrd's
CompDoc only to unpack the OLE container, then walks raw BIFF records so the
actual FORMAT/XF/cell record bytes and the single-cell mutation offset can be
audited independently.
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass, asdict
from typing import Any, Dict, List, Optional

from xlrd.compdoc import CompDoc

OP_BOUNDSHEET = 0x0085
OP_BOF = 0x0809
OP_DIMENSIONS = 0x0200
OP_EOF = 0x000A
OP_FORMAT = 0x041E
OP_LABELSST = 0x00FD
OP_NUMBER = 0x0203
OP_SST = 0x00FC
OP_XF = 0x00E0


@dataclass
class BiffRecord:
    index: int
    stream_offset: int
    opcode: int
    opcode_hex: str
    length: int
    payload_hex: str
    parsed: Dict[str, Any]


def locate_workbook_stream(path: str) -> Dict[str, Any]:
    with open(path, "rb") as handle:
        raw = handle.read()
    cd = CompDoc(raw)
    mem, base, length = cd.locate_named_stream("Workbook")
    if mem is None:
        raise RuntimeError("Workbook stream not found in %s" % path)
    if base:
        stream = bytes(mem[base:base + length])
        file_base = base
        container = "contiguous"
    else:
        stream = bytes(mem)
        file_base = 0
        container = "assembled"
    directory = [
        {
            "did": d.DID,
            "name": d.name,
            "type": d.etype,
            "first_sid": d.first_SID,
            "size": d.tot_size,
            "child_id": d.root_DID,
            "children": list(d.children),
        }
        for d in cd.dirlist
    ]
    return {
        "file_path": path,
        "file_size": len(raw),
        "stream_file_base": file_base,
        "stream_logical_length": length,
        "stream_actual_length": len(stream),
        "container_mode": container,
        "directory": directory,
        "_raw": raw,
        "_stream": stream,
    }


def _parse_unicode_u16_count(payload: bytes, pos: int) -> (str, int):
    nchars = struct.unpack_from("<H", payload, pos)[0]
    pos += 2
    options = payload[pos]
    pos += 1
    if options & 0x01:
        text = payload[pos:pos + 2 * nchars].decode("utf-16-le")
        pos += 2 * nchars
    else:
        text = payload[pos:pos + nchars].decode("latin-1")
        pos += nchars
    return text, pos


def parse_record(opcode: int, payload: bytes) -> Dict[str, Any]:
    info: Dict[str, Any] = {}
    try:
        if opcode == OP_BOF and len(payload) >= 4:
            version, stream_type = struct.unpack_from("<HH", payload, 0)
            info["biff_version_hex"] = "0x%04x" % version
            info["stream_type"] = stream_type
            info["is_globals"] = stream_type == 0x0005
            info["is_worksheet"] = stream_type == 0x0010
        elif opcode == OP_FORMAT and len(payload) >= 3:
            info["format_key"] = struct.unpack_from("<H", payload, 0)[0]
            text, _ = _parse_unicode_u16_count(payload, 2)
            info["format_str"] = text
        elif opcode == OP_XF and len(payload) >= 6:
            font_index, format_key, type_par = struct.unpack_from("<HHH", payload, 0)
            info["font_index"] = font_index
            info["format_key"] = format_key
            info["type_par"] = "0x%04x" % type_par
            info["is_style"] = bool((type_par >> 2) & 1)
            info["parent_style_index"] = (type_par >> 4) & 0x0FFF
        elif opcode == OP_BOUNDSHEET and len(payload) >= 6:
            offset, visibility, sheet_type = struct.unpack_from("<iBB", payload, 0)
            info["sheet_stream_offset"] = offset
            info["visibility"] = visibility
            info["sheet_type"] = sheet_type
            try:
                nchars = payload[6]
                options = payload[7]
                if options & 0x01:
                    info["sheet_name"] = payload[8:8 + 2 * nchars].decode("utf-16-le")
                else:
                    info["sheet_name"] = payload[8:8 + nchars].decode("latin-1")
            except Exception:
                info["sheet_name"] = None
        elif opcode == OP_SST and len(payload) >= 8:
            total_refs, unique = struct.unpack_from("<II", payload, 0)
            info["total_refs"] = total_refs
            info["unique_strings"] = unique
        elif opcode == OP_LABELSST and len(payload) >= 10:
            row, col, xf_index, sst_index = struct.unpack_from("<HHHi", payload, 0)
            info.update(row=row, col=col, xf_index=xf_index, sst_index=sst_index,
                        excel_coord="%s%d" % (_col_letter(col), row + 1))
        elif opcode == OP_NUMBER and len(payload) >= 14:
            row, col, xf_index, value = struct.unpack_from("<HHHd", payload, 0)
            info.update(row=row, col=col, xf_index=xf_index, value=value,
                        value_repr=repr(value),
                        excel_coord="%s%d" % (_col_letter(col), row + 1))
        elif opcode == OP_DIMENSIONS and len(payload) >= 14:
            first_row, last_row, first_col, last_col, reserved = struct.unpack_from(
                "<IIHHH", payload, 0)
            info.update(first_row=first_row, last_row=last_row,
                        first_col=first_col, last_col=last_col)
        elif opcode == OP_EOF:
            info["eof"] = True
    except Exception as exc:  # pragma: no cover - audit must not crash
        info["parse_error"] = repr(exc)
    return info


def _col_letter(col: int) -> str:
    name = ""
    col += 1
    while col:
        col, rem = divmod(col - 1, 26)
        name = chr(ord("A") + rem) + name
    return name


def walk_records(path: str) -> Dict[str, Any]:
    located = locate_workbook_stream(path)
    stream: bytes = located.pop("_stream")
    raw: bytes = located.pop("_raw")
    records: List[BiffRecord] = []
    pos = 0
    index = 0
    bi = len(stream)
    in_worksheet = False
    while pos + 4 <= bi:
        opcode, length = struct.unpack_from("<HH", stream, pos)
        payload_start = pos + 4
        payload = stream[payload_start:payload_start + length]
        if len(payload) < length:
            break
        parsed = parse_record(opcode, payload)
        records.append(BiffRecord(
            index=index,
            stream_offset=pos,
            opcode=opcode,
            opcode_hex="0x%04x" % opcode,
            length=length,
            payload_hex=payload.hex(" "),
            parsed=parsed,
        ))
        pos = payload_start + length
        index += 1
        if opcode == OP_BOF and parsed.get("is_worksheet"):
            in_worksheet = True
        elif opcode == OP_EOF and in_worksheet:
            # End of the (single) worksheet substream; bytes after it are the
            # CFB-level zero padding used to keep the stream on a FAT chain.
            break
    located["records"] = [asdict(r) for r in records]
    located["walk_end_offset"] = pos
    located["raw_file"] = raw
    return located


def find_cell_record(path: str, excel_coord: str) -> Optional[Dict[str, Any]]:
    audit = walk_records(path)
    for rec in audit["records"]:
        parsed = rec["parsed"]
        if parsed.get("excel_coord") == excel_coord and rec["opcode"] in (
            OP_NUMBER, OP_LABELSST
        ):
            return {
                "record": rec,
                "stream_file_base": audit["stream_file_base"],
                "file_offset_of_ixfe_low_byte": (
                    audit["stream_file_base"]
                    + rec["stream_offset"]
                    + 4  # record header
                    + 4  # row(2) + col(2)
                ),
            }
    return None


if __name__ == "__main__":
    import json
    import sys

    for path in sys.argv[1:]:
        report = walk_records(path)
        print(json.dumps(
            {k: v for k, v in report.items() if k != "raw_file"},
            ensure_ascii=False, indent=2,
        ))
