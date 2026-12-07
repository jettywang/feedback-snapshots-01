#!/usr/bin/env python
"""Build a deterministic legacy .xls (BIFF8) ledger fixture.

Stage 1: LibreOffice headless converts a plain CSV into an .xls so numeric
columns become genuine RK/NUMBER cells and text columns become shared-string
(LABELSST) cells.

Stage 2: a surgical BIFF8 patch converts selected "duplicate display" columns
into real FORMULA cells carrying cached results. The formula tokens encode a
plain reference to the neighbouring entry cell, so the raw stream records a
formula origin even though xlrd's public API exposes only the identical saved
value and cell type.

A minimal OLE2 compound-document writer then re-packages the streams. Only
the standard library and xlrd itself are required.
"""

from __future__ import print_function

import os
import struct
import subprocess
import sys
import tempfile

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_ROOT)

from xlrd import compdoc  # noqa: E402
from xlrd.book import unpack_SST_table  # noqa: E402
from xlrd.sheet import unpack_RK  # noqa: E402
from xlrd.biffh import (  # noqa: E402
    XL_BOF,
    XL_BOUNDSHEET,
    XL_CONTINUE,
    XL_EOF,
    XL_EXTERNSHEET,
    XL_FORMULA,
    XL_LABELSST,
    XL_MULRK,
    XL_NUMBER,
    XL_SST,
    XL_STRING,
    XL_SUPBOOK,
)

# (row, column) -> (result kind, referenced column). Formula columns mirror
# the neighbouring plain-entry column and display the identical saved value.
FORMULA_TARGETS = {
    (1, 3): ("number", 2),
    (2, 3): ("number", 2),
    (1, 5): ("text", 4),
    (2, 5): ("text", 4),
    (1, 7): ("number", 6),
    (2, 7): ("number", 6),
}

ENDOFCHAIN = 0xFFFFFFFE
FREESECT = 0xFFFFFFFF
FATENTRIES = 128
SECTORSIZE = 512
MINISECTORSIZE = 64
MINISTREAM_CUTOFF = 4096


def run_soffice(csv_path, outdir):
    filter_desc = (
        "MS Excel 97:44,34,76,1,,0/"
        "1/2/2/3/2/4/2/5/2/6/2/7/2/8/2"
    )
    cmd = [
        "soffice", "--headless",
        "--convert-to", "xls:" + filter_desc,
        csv_path, "--outdir", outdir,
    ]
    subprocess.check_call(cmd)
    return os.path.join(
        outdir, os.path.splitext(os.path.basename(csv_path))[0] + ".xls"
    )


def iter_records(stream):
    pos = 0
    while pos + 4 <= len(stream):
        code, length = struct.unpack("<HH", stream[pos:pos + 4])
        yield pos, code, stream[pos + 4:pos + 4 + length]
        pos += 4 + length


EXTERN_SHEET_INDEX = 0


def formula_tokens(row, ref_col):
    # BIFF8 PtgRef3d (opcode 0x3A) is a self-contained 7-byte operand:
    # opcode(1), external-sheet index(2) resolving to the internal
    # EXTERNSHEET injected into globals, then row(2) and column/flag(2).
    # No terminator opcode is needed for a single-cell reference formula.
    return struct.pack("<BHHH", 0x3A, EXTERN_SHEET_INDEX, row, ref_col)


def internal_extern_records(sheet_count):
    # Internal SUPBOOK for same-workbook 3D references, followed by an
    # EXTERNSHEET that references it. Together they define extern index 0.
    supbook_payload = struct.pack("<H", sheet_count) + b"\x01\x04"
    supbook = struct.pack("<HH", XL_SUPBOOK, len(supbook_payload)) + supbook_payload
    # EXTERNSHEET BIFF8: reference count(2), then one 6-byte entry:
    # supbook record index(2), first sheet(2), last sheet(2).
    extern_payload = struct.pack("<HHHH", 1, 0, 0, sheet_count - 1)
    externsheet = struct.pack("<HH", XL_EXTERNSHEET, len(extern_payload)) + extern_payload
    return supbook + externsheet


def formula_record(row, col, xf_index, result_bytes, tokens):
    # BIFF8 FORMULA body, formula tokens begin at offset 22:
    # row(2) col(2) xf(2) cached result(8) = 14 bytes,
    # flags(2) reserved(4) = 6 bytes (offset 14..20),
    # token length uint16(2) at offset 20, then tokens from offset 22.
    head = struct.pack(
        "<HHH8sHIH",
        row, col, xf_index, result_bytes,
        0,            # flags
        0,            # reserved
        len(tokens),  # formula token length (uint16 at offset 20)
    )
    payload = head + tokens
    return struct.pack("<HH", XL_FORMULA, len(payload)) + payload


def string_record(text):
    # BIFF8 STRING: character count(2), 1-byte option flag (bit0 = UTF-16),
    # then the encoded text. xlrd reads count(2), skips one flag byte.
    encoded = text.encode("utf-16-le")
    payload = struct.pack("<H", len(text)) + b"\x01" + encoded
    return struct.pack("<HH", XL_STRING, len(payload)) + payload


def patch_workbook_stream(stream, sst_texts, sheet_count=1):
    out = bytearray()
    in_globals = True  # the stream always opens with the globals BOF
    seen_boundsheet = False
    extern_injected = False
    boundsheet_offset_pos = 0
    for _offset, code, data in iter_records(stream):
        if code == XL_BOUNDSHEET and in_globals:
            seen_boundsheet = True
            # Reserve space; the absolute stream offset is rewritten once the
            # extern reference table length is known.
            sheet_offset = struct.unpack("<I", data[:4])[0]
            boundsheet_payload = (
                struct.pack("<I", sheet_offset) + data[4:]
            )
            out += struct.pack("<HH", XL_BOUNDSHEET, len(boundsheet_payload))
            out += boundsheet_payload
            boundsheet_offset_pos = len(out) - len(boundsheet_payload)
            continue
        if (
            in_globals
            and seen_boundsheet
            and not extern_injected
            and code != XL_BOF
        ):
            # First globals record after the final BOUNDSHEET: insert the
            # internal reference table that PtgRef3d index 0 resolves to.
            extern_blob = internal_extern_records(sheet_count)
            out += extern_blob
            extern_injected = True
            # The sheet substream now starts later in the workbook stream.
            shift = len(extern_blob)
            struct.pack_into(
                "<I", out, boundsheet_offset_pos, sheet_offset + shift
            )
        if code == XL_EOF and in_globals:
            in_globals = False
        if code == XL_LABELSST:
            row, col, xf_index, sst_index = struct.unpack("<HHHi", data)
            target = FORMULA_TARGETS.get((row, col))
            if target is None or target[0] != "text":
                out += struct.pack("<HH", XL_LABELSST, len(data)) + data
                continue
            _kind, ref_col = target
            tokens = formula_tokens(row, ref_col)
            # String result marker: last two bytes 0xFFFF, leading byte 0;
            # the actual text follows immediately in a STRING record.
            result_bytes = b"\x00" + b"\x00" * 5 + b"\xFF\xFF"
            out += formula_record(row, col, xf_index, result_bytes, tokens)
            out += string_record(sst_texts[sst_index])
            continue

        if code == XL_MULRK:
            row, first_col = struct.unpack("<HH", data[:4])
            last_col = struct.unpack("<H", data[-2:])[0]
            pos = 4
            for col in range(first_col, last_col + 1):
                xf_index = struct.unpack("<H", data[pos:pos + 2])[0]
                rk_bytes = data[pos + 2:pos + 6]
                pos += 6
                value = unpack_RK(rk_bytes)
                target = FORMULA_TARGETS.get((row, col))
                if target is not None and target[0] == "number":
                    tokens = formula_tokens(row, target[1])
                    out += formula_record(
                        row, col, xf_index, struct.pack("<d", value), tokens
                    )
                else:
                    payload = struct.pack("<HHHd", row, col, xf_index, value)
                    out += struct.pack("<HH", XL_NUMBER, len(payload)) + payload
            continue

        out += struct.pack("<HH", code, len(data)) + data
    return bytes(out)


def collect_sst_texts(stream):
    chunks = []
    declared = 0
    for _offset, code, data in iter_records(stream):
        if code == XL_SST:
            chunks.append(data)
            declared = struct.unpack("<i", data[4:8])[0]
        elif chunks and code == XL_CONTINUE:
            chunks.append(data)
        elif chunks and code != XL_CONTINUE:
            break
    strings, _ = unpack_SST_table(chunks, declared)
    return dict(enumerate(strings))


def directory_entry(name, etype, first_sid, size, left=-1, right=-1, child=-1):
    # OLE2 directory entry: UTF-16 name (with terminator) fills bytes 0..64,
    # the length field lives once at byte 64; metadata follows from byte 66.
    name_bytes = name.encode("utf-16-le") + b"\x00\x00"
    entry = name_bytes + b"\x00" * (64 - len(name_bytes))
    entry += struct.pack(
        "<HBBiii", len(name_bytes), etype, 1, left, right, child
    )
    entry += b"\x00" * 36  # CLSID (16) + timestamps (16): bytes 80..116
    entry += struct.pack("<ii", first_sid, size)  # bytes 116..124
    entry += b"\x00" * 4  # reserved tail to reach 128 bytes
    assert len(entry) == 128
    return entry


def write_ole2(streams):
    """Write a minimal valid OLE2 file using the mini stream for all data.

    Every stream here is below the 4096-byte mini-stream cutoff, so the FAT
    needs only: mini container sector(s), the directory sector and the FAT
    sector. A mini FAT describes the 64-byte pieces inside the mini stream.
    """
    ordered_names = [
        "Workbook",
        "\x01CompObj",
        "\x01Ole",
        "\x05SummaryInformation",
        "\x05DocumentSummaryInformation",
    ]
    user_streams = [(name, streams[name]) for name in ordered_names if name in streams]

    # Build the mini stream: 64-byte pieces tracked by the mini FAT.
    mini_stream = bytearray()
    mini_fat = []
    mini_locations = {}
    for name, data in user_streams:
        start_piece = len(mini_stream) // MINISECTORSIZE
        pieces = (len(data) + MINISECTORSIZE - 1) // MINISECTORSIZE
        mini_stream += data
        mini_stream += b"\x00" * ((-len(data)) % MINISECTORSIZE)
        for index in range(pieces):
            mini_fat.append(
                start_piece + index + 1
                if index < pieces - 1 else ENDOFCHAIN
            )
        mini_locations[name] = (start_piece, len(data))

    # Mini FAT occupies whole sectors first (64 entries per sector).
    mini_fat_sectors = (len(mini_fat) + FATENTRIES - 1) // FATENTRIES
    while len(mini_fat) < mini_fat_sectors * FATENTRIES:
        mini_fat.append(FREESECT)
    mini_fat_blob = struct.pack("<%dI" % len(mini_fat), *mini_fat)

    mini_container_sectors = (
        len(mini_stream) + SECTORSIZE - 1
    ) // SECTORSIZE
    mini_stream += b"\x00" * ((-len(mini_stream)) % SECTORSIZE)

    sectors = []
    fat = []
    sid = 0

    # 1) mini container chain.
    for index in range(mini_container_sectors):
        sectors.append(
            bytes(mini_stream[index * SECTORSIZE:(index + 1) * SECTORSIZE])
        )
        fat.append(sid + 1 if index < mini_container_sectors - 1 else ENDOFCHAIN)
        sid += 1
    mini_container_start = 0

    # 2) mini FAT chain.
    mini_fat_start = sid
    for index in range(mini_fat_sectors):
        sectors.append(
            mini_fat_blob[index * SECTORSIZE:(index + 1) * SECTORSIZE]
        )
        fat.append(sid + 1 if index < mini_fat_sectors - 1 else ENDOFCHAIN)
        sid += 1

    # 3) directory sector (four 128-byte entries fit: root + five users = 6,
    #    so allocate enough sectors).
    directory_start = sid
    directory = bytearray()
    # Root entry placeholder; child pointer patched after layout.
    directory += directory_entry(
        "Root Entry", 5,
        mini_container_start if mini_container_sectors else ENDOFCHAIN,
        len(mini_stream),
    )
    first_user_did = 1
    for index, (name, _data) in enumerate(user_streams):
        piece, size = mini_locations[name]
        right = (
            first_user_did + index + 1
            if index < len(user_streams) - 1 else -1
        )
        directory += directory_entry(
            name, 2, piece, size, left=-1, right=right
        )
    root = bytearray(directory[:128])
    struct.pack_into("<i", root, 76, first_user_did)  # root_DID at offset 76
    directory[0:128] = root
    while len(directory) % SECTORSIZE:
        directory += b"\x00"
    directory_sector_count = len(directory) // SECTORSIZE
    for index in range(directory_sector_count):
        sectors.append(
            bytes(directory[index * SECTORSIZE:(index + 1) * SECTORSIZE])
        )
        fat.append(sid + 1 if index < directory_sector_count - 1 else ENDOFCHAIN)
        sid += 1

    # 4) FAT sector describing every sector above plus itself.
    fat_start = sid
    fat.append(ENDOFCHAIN)  # FAT sector itself
    while len(fat) < FATENTRIES:
        fat.append(FREESECT)
    sectors.append(struct.pack("<%dI" % FATENTRIES, *fat))
    sid += 1

    header = bytearray(SECTORSIZE)
    header[0:8] = compdoc.SIGNATURE
    struct.pack_into("<H", header, 24, 0x003E)
    struct.pack_into("<H", header, 26, 0x0003)
    struct.pack_into("<H", header, 28, 0xFFFE)
    struct.pack_into("<H", header, 30, 9)
    struct.pack_into("<H", header, 32, 6)
    struct.pack_into("<I", header, 44, 1)            # number of FAT sectors
    struct.pack_into("<I", header, 48, directory_start)
    struct.pack_into("<I", header, 56, MINISTREAM_CUTOFF)
    struct.pack_into("<I", header, 60, mini_fat_start)
    struct.pack_into("<I", header, 64, mini_fat_sectors)
    struct.pack_into("<I", header, 68, ENDOFCHAIN)   # no extra MSAT sectors
    struct.pack_into("<I", header, 72, 1)
    msat = [FREESECT] * 109
    msat[0] = fat_start
    header[76:76 + 109 * 4] = struct.pack("<109I", *msat)

    return bytes(header) + b"".join(sectors)


def extract_streams(file_bytes):
    cd = compdoc.CompDoc(file_bytes)
    streams = {}
    for node in cd.dirlist:
        if node.etype != 2:
            continue
        mem, base, length = cd.locate_named_stream(node.name)
        if mem is None:
            continue
        streams[node.name] = bytes(mem[base:base + length] if base else mem[:length])
    return streams


def main():
    csv_path = os.path.join(REPO_ROOT, "local_archive", "ledger_source.csv")
    out_path = os.path.join(REPO_ROOT, "local_archive", "ledger_old.xls")
    workdir = tempfile.mkdtemp(prefix="ledger-fixture-")
    initial_xls = run_soffice(csv_path, workdir)
    original = open(initial_xls, "rb").read()

    streams = extract_streams(original)
    sst_texts = collect_sst_texts(streams["Workbook"])
    streams["Workbook"] = patch_workbook_stream(streams["Workbook"], sst_texts)

    rebuilt = write_ole2(streams)
    with open(out_path, "wb") as handle:
        handle.write(rebuilt)
    print("wrote", out_path, len(rebuilt), "bytes")


if __name__ == "__main__":
    main()
