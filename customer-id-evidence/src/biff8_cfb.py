"""Minimal deterministic writer for normal BIFF8 (.xls) files wrapped in CFB2.

The writer emits only the records needed to carry text (LABELSST + SST) and
numeric (NUMBER) cells with per-workbook FORMAT/XF tables.  It is intentionally
small and dependency-free so the fixture construction is fully reproducible.
The produced files are verified by the workspace xlrd 2.0.2 reader and by the
bundled LibreOffice headless converter (see verify_all.py).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"

FREE_SID = 0xFFFFFFFF
EOC_SID = 0xFFFFFFFE
FAT_SECT_SID = 0xFFFFFFFD

OP_BOF = 0x0809
OP_EOF = 0x000A
OP_CODEPAGE = 0x0042
OP_FONT = 0x0031
OP_FORMAT = 0x041E  # XL_FORMAT in xlrd 2.0.2 / BIFF8 FORMAT record
OP_XF = 0x00E0
OP_BOUNDSHEET = 0x0085
OP_SST = 0x00FC
OP_DIMENSIONS = 0x0200
OP_COLINFO = 0x007D
OP_LABELSST = 0x00FD
OP_NUMBER = 0x0203

def _bof_payload(stream_type: int) -> bytes:
    # Exact 16-byte BIFF8 BOF layout as emitted by LibreOffice's own writer:
    # version 0x0600, stream type (0x0005 globals / 0x0010 worksheet),
    # build 3515, year 1996, two trailing u32 words.
    return struct.pack("<HHHHII", 0x0600, stream_type, 0x0DDB, 0x07CC, 0, 6)


BOF_GLOBALS_PAYLOAD = _bof_payload(0x0005)
BOF_WORKSHEET_PAYLOAD = _bof_payload(0x0010)


def record(opcode: int, payload: bytes) -> bytes:
    if len(payload) > 8224:
        raise ValueError("BIFF record payload too large: %d" % len(payload))
    return struct.pack("<HH", opcode, len(payload)) + payload


def xl_unicode_u16_count(text: str, uncompressed: bool = True) -> bytes:
    """XLUnicodeString with a 16-bit character count (FORMAT, SST records)."""
    if uncompressed:
        return struct.pack("<HB", len(text), 0x01) + text.encode("utf-16-le")
    raw = text.encode("latin-1")
    return struct.pack("<HB", len(text), 0x00) + raw


def xl_unicode_u8_count(text: str) -> bytes:
    """XLUnicodeString with an 8-bit character count (FONT, BOUNDSHEET)."""
    try:
        raw = text.encode("latin-1")
        if len(raw) == len(text):
            return struct.pack("<BB", len(text), 0x00) + raw
    except UnicodeEncodeError:
        pass
    return struct.pack("<BB", len(text), 0x01) + text.encode("utf-16-le")


def font_record(name: str = "Calibri") -> bytes:
    fixed = struct.pack(
        "<HHHHHBBB",
        200,   # dyHeight: 10 pt
        0,     # grbit options
        8,     # icvColour (black, default palette)
        400,   # weight
        0,     # escapement
        0,     # underline
        2,     # family (Swiss)
        0,     # charset
    )
    return record(OP_FONT, fixed + xl_unicode_u8_count(name))


def codepage_record() -> bytes:
    return record(OP_CODEPAGE, struct.pack("<H", 1200))  # UTF-16


def format_record(format_key: int, format_str: str) -> bytes:
    # Number format codes in these fixtures are ASCII; emit the compressed
    # (latin-1) XLUnicodeString form, exactly as LibreOffice's own writer does.
    encoded = xl_unicode_u16_count(format_str, uncompressed=not format_str.isascii())
    payload = struct.pack("<H", format_key) + encoded
    return record(OP_FORMAT, payload)


def xf_record(
    format_key: int,
    *,
    is_style: bool = False,
    parent_style_index: int = 0,
    font_index: int = 0,
    locked: bool = True,
    format_used_flag: bool = True,
) -> bytes:
    type_par = (parent_style_index & 0x0FFF) << 4
    if is_style:
        type_par |= 0x0004
        type_par = (type_par | 0xFFF0) & 0xFFFF
    if locked:
        type_par |= 0x0001
    used_byte = 0x04 if format_used_flag else 0x00
    payload = struct.pack(
        "<HHHBBBBIiH",
        font_index,
        format_key,
        type_par & 0xFFFF,
        0,      # pkd_align1
        0,      # rotation
        0,      # pkd_align2
        used_byte,
        0,      # pkd_brdbkg1
        0,      # pkd_brdbkg2
        0,      # pkd_brdbkg3
    )
    return record(OP_XF, payload)


def boundsheet_record(sheet_name: str, sheet_stream_offset: int) -> bytes:
    payload = (
        struct.pack("<iBB", sheet_stream_offset, 0, 0)
        + xl_unicode_u8_count(sheet_name)
    )
    return record(OP_BOUNDSHEET, payload)


def dimensions_record(nrows: int, ncols: int) -> bytes:
    return record(OP_DIMENSIONS, struct.pack("<IIHHH", 0, nrows, 0, ncols, 0))


def colinfo_record(col_first: int, col_last: int, width_chars: float,
                   xf_index: int = 0, flags: int = 0x000F) -> bytes:
    cw = int(round(width_chars * 256))  # width in 1/256 of the '0' glyph
    payload = struct.pack("<HHHHHH", col_first, col_last, cw, flags, xf_index, 0)
    return record(OP_COLINFO, payload)


def labelsst_record(row: int, col: int, xf_index: int, sst_index: int) -> bytes:
    return record(OP_LABELSST, struct.pack("<HHHi", row, col, xf_index, sst_index))


def number_record(row: int, col: int, xf_index: int, value: float) -> bytes:
    return record(OP_NUMBER, struct.pack("<HHHd", row, col, xf_index, value))


def sst_record(strings: List[str], total_refs: int) -> bytes:
    body = struct.pack("<II", total_refs, len(strings))
    body += b"".join(xl_unicode_u16_count(s) for s in strings)
    return record(OP_SST, body)


@dataclass
class CellSpec:
    row: int
    col: int
    kind: str  # "text" | "number"
    value: object
    xf_index: int


@dataclass
class XfSpec:
    format_key: int
    is_style: bool = False
    parent_style_index: int = 0


class Biff8Workbook:
    def __init__(self, sheet_name: str):
        self.sheet_name = sheet_name
        self.formats: List[Tuple[int, str]] = []
        self.xfs: List[XfSpec] = []
        self.cells: List[CellSpec] = []
        self.column_widths: List[Tuple[int, int, float]] = []
        self._sst: List[str] = []
        self._sst_index: Dict[str, int] = {}

    def add_format(self, format_key: int, format_str: str) -> None:
        self.formats.append((format_key, format_str))

    def add_column_width(self, col_first: int, col_last: int, width_chars: float) -> None:
        self.column_widths.append((col_first, col_last, width_chars))

    def add_xf(self, format_key: int, *, is_style: bool = False,
               parent_style_index: int = 0) -> int:
        self.xfs.append(XfSpec(format_key, is_style, parent_style_index))
        return len(self.xfs) - 1

    def sst_index_for(self, text: str) -> int:
        if text not in self._sst_index:
            self._sst_index[text] = len(self._sst)
            self._sst.append(text)
        return self._sst_index[text]

    def add_text(self, row: int, col: int, text: str, xf_index: int) -> None:
        self.cells.append(CellSpec(row, col, "text", text, xf_index))

    def add_number(self, row: int, col: int, value: float, xf_index: int) -> None:
        self.cells.append(CellSpec(row, col, "number", float(value), xf_index))

    def build_workbook_stream(self) -> bytes:
        text_cells = [c for c in self.cells if c.kind == "text"]
        for cell in text_cells:
            self.sst_index_for(str(cell.value))
        total_text_refs = len(text_cells)

        prefix = record(OP_BOF, BOF_GLOBALS_PAYLOAD)
        prefix += codepage_record()
        prefix += font_record()
        for key, fmt in self.formats:
            prefix += format_record(key, fmt)
        for xf in self.xfs:
            prefix += xf_record(
                xf.format_key,
                is_style=xf.is_style,
                parent_style_index=xf.parent_style_index,
            )

        sst_rec = sst_record(self._sst, total_text_refs)

        bs_proto = boundsheet_record(self.sheet_name, 0)
        global_eof = record(OP_EOF, b"")
        sheet_start = len(prefix) + len(bs_proto) + len(sst_rec) + len(global_eof)
        bs_rec = boundsheet_record(self.sheet_name, sheet_start)

        nrows = max(c.row for c in self.cells) + 1
        ncols = max(c.col for c in self.cells) + 1
        sheet = record(OP_BOF, BOF_WORKSHEET_PAYLOAD)
        sheet += dimensions_record(nrows, ncols)
        for col_first, col_last, width_chars in self.column_widths:
            sheet += colinfo_record(col_first, col_last, width_chars, xf_index=1)
        for cell in sorted(self.cells, key=lambda c: (c.row, c.col)):
            if cell.kind == "text":
                idx = self.sst_index_for(str(cell.value))
                sheet += labelsst_record(cell.row, cell.col, cell.xf_index, idx)
            else:
                sheet += number_record(cell.row, cell.col, cell.xf_index, cell.value)
        sheet += record(OP_EOF, b"")

        return prefix + bs_rec + sst_rec + global_eof + sheet


def _directory_entry(
    name: str,
    entry_type: int,
    *,
    child_id: int = FREE_SID,
    first_sid: int = FREE_SID,
    stream_size: int = 0,
) -> bytes:
    name_bytes = name.encode("utf-16-le") + b"\x00\x00"
    name_field = name_bytes[:64].ljust(64, b"\x00")
    entry = bytearray(128)
    entry[0:64] = name_field
    struct.pack_into("<H", entry, 64, len(name_bytes))
    entry[66] = entry_type
    entry[67] = 1  # color: black
    struct.pack_into("<I", entry, 68, FREE_SID)  # left sibling
    struct.pack_into("<I", entry, 72, FREE_SID)  # right sibling
    struct.pack_into("<I", entry, 76, child_id)
    # 80..95 CLSID zeros; 96..99 state; 100..115 timestamps
    struct.pack_into("<I", entry, 116, first_sid & 0xFFFFFFFF)
    struct.pack_into("<Q", entry, 120, stream_size)
    return bytes(entry)


def write_compound_file(path: str, workbook_stream: bytes) -> None:
    sector_size = 512
    # xlrd's minimal CompDoc routes streams below the 4096-byte mini-stream
    # cutoff through the mini FAT.  These fixtures keep a plain FAT chain, so
    # extend the logical Workbook stream to the cutoff with zero padding after
    # the final BIFF EOF; every BIFF reader stops at the EOF records.
    logical_stream = workbook_stream
    if len(logical_stream) < 4096:
        logical_stream = logical_stream + b"\x00" * (4096 - len(logical_stream))
    stream_sectors = (len(logical_stream) + sector_size - 1) // sector_size
    total_data_sectors = 2 + stream_sectors  # SID0 FAT, SID1 directory

    fat = [FREE_SID] * (sector_size // 4)
    fat[0] = FAT_SECT_SID
    fat[1] = EOC_SID
    for i in range(stream_sectors):
        sid = 2 + i
        fat[sid] = (sid + 1) if i < stream_sectors - 1 else EOC_SID
    fat_sector = struct.pack("<%dI" % len(fat), *fat)

    root_entry = _directory_entry(
        "Root Entry", 5, child_id=1, first_sid=EOC_SID, stream_size=0
    )
    wb_entry = _directory_entry(
        "Workbook", 2, child_id=FREE_SID, first_sid=2,
        stream_size=len(logical_stream),
    )
    dir_sector = root_entry + wb_entry + b"\x00" * (sector_size - 256)

    header = bytearray(512)
    header[0:8] = OLE_MAGIC
    struct.pack_into("<H", header, 24, 0x003E)   # minor version
    struct.pack_into("<H", header, 26, 0x0003)   # major version (512-byte sectors)
    struct.pack_into("<H", header, 28, 0xFFFE)   # little-endian
    struct.pack_into("<H", header, 30, 9)        # sector shift -> 512
    struct.pack_into("<H", header, 32, 6)        # mini sector shift -> 64
    struct.pack_into("<I", header, 40, 0)        # directory sectors (v3)
    struct.pack_into("<I", header, 44, 1)        # FAT sectors
    struct.pack_into("<I", header, 48, 1)        # first directory SID
    struct.pack_into("<I", header, 52, 0)        # transaction signature
    struct.pack_into("<I", header, 56, 4096)     # mini stream cutoff
    struct.pack_into("<I", header, 60, EOC_SID)  # first mini FAT
    struct.pack_into("<I", header, 64, 0)        # mini FAT sectors
    struct.pack_into("<I", header, 68, EOC_SID)  # first DIFAT
    struct.pack_into("<I", header, 72, 0)        # DIFAT sectors
    difat = [FREE_SID] * 109
    difat[0] = 0
    struct.pack_into("<109I", header, 76, *difat)

    wb_padded = logical_stream.ljust(stream_sectors * sector_size, b"\x00")
    with open(path, "wb") as handle:
        handle.write(bytes(header))
        handle.write(fat_sector)
        handle.write(dir_sector)
        handle.write(wb_padded)


def sha256_file(path: str) -> str:
    import hashlib

    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()
