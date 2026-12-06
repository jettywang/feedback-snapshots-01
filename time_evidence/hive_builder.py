"""Minimal real-structure Windows registry hive fixture writer.

python-registry is read-only, so the local check needs its own "normal
fixtures": genuine regf/hbin/cell/NK/VK/LF bytes with exact, controlled
FILETIME values.  This writer emits only the structures the traversal uses
(root NK, NK records, LF subkey lists, VK records, value lists, one shared
SK cell and data cells), computes the REGF checksum with the same XOR rule
as python-registry, and lays cells out with 8-byte alignment and a free
tail cell.  The resulting files parse with python-registry and pass
``validate_checksum()`` / sequence validation.

It is deliberately not a general hive editor; it exists to produce
deterministic forensic evidence fixtures.
"""

from __future__ import annotations

import os
import struct
from pathlib import Path

from . import time_model as tm

REG_SZ = 0x0001
REG_BIN = 0x0003
REG_DWORD = 0x0004
REG_QWORD = 0x000B

ROOT_FLAGS = 0x002C  # KEY_ROOT (0x4) | 0x8 | KEY_ASCII_NAME (0x20), as in shipped issue22.hive
ASCII_KEY_FLAGS = 0x0020


def align_up(value: int, alignment: int = 8) -> int:
    return (value + alignment - 1) // alignment * alignment


class Cell:
    """One HBIN cell payload; relocations are patched after layout."""

    def __init__(self, cid: int, payload: bytes | bytearray):
        self.cid = cid
        self.payload = bytearray(payload)
        self.relocs: list[tuple[int, "Cell"]] = []
        self.ref: int | None = None
        self.total: int | None = None

    def link(self, payload_offset: int, target: "Cell") -> None:
        self.relocs.append((payload_offset, target))


class HiveWriter:
    def __init__(self, internal_name: str, hbin_size: int = 0x4000):
        self.internal_name = internal_name
        self.hbin_size = hbin_size
        self.cells: list[Cell] = []
        self.root_cell: Cell | None = None

    def add_cell(self, payload: bytes | bytearray) -> Cell:
        cell = Cell(len(self.cells), payload)
        self.cells.append(cell)
        return cell

    # ---- record encoders -------------------------------------------------

    def nk(self, name: str, timestamp_ticks: int, *, parent: Cell | None,
           sublist: Cell | None, valuelist: Cell | None, sk: Cell | None,
           n_subkeys: int, n_values: int, root: bool = False) -> Cell:
        name_bytes = name.encode("ascii")
        record = bytearray(0x4C + len(name_bytes))
        record[0:2] = b"nk"
        struct.pack_into("<H", record, 0x02, ROOT_FLAGS if root else ASCII_KEY_FLAGS)
        struct.pack_into("<Q", record, 0x04, int(timestamp_ticks) & 0xFFFFFFFFFFFFFFFF)
        struct.pack_into("<I", record, 0x0C, 0)  # access bits (Win8+)
        struct.pack_into("<I", record, 0x10, 0xFFFFFFFF if parent is None else 0)
        struct.pack_into("<I", record, 0x14, n_subkeys)
        struct.pack_into("<I", record, 0x18, 0)  # volatile subkeys
        struct.pack_into("<I", record, 0x1C, 0 if sublist is not None else 0xFFFFFFFF)
        struct.pack_into("<I", record, 0x20, 0xFFFFFFFF)  # volatile list
        struct.pack_into("<I", record, 0x24, n_values)
        struct.pack_into("<I", record, 0x28, 0 if valuelist is not None else 0xFFFFFFFF)
        struct.pack_into("<I", record, 0x2C, 0 if sk is not None else 0xFFFFFFFF)
        struct.pack_into("<I", record, 0x30, 0xFFFFFFFF)  # class name offset
        struct.pack_into("<I", record, 0x34, len(name_bytes) * 2)  # max subkey name
        struct.pack_into("<I", record, 0x38, 0)                    # max class name
        struct.pack_into("<I", record, 0x3C, 0)                    # max value name
        struct.pack_into("<I", record, 0x40, 0)                    # max value data
        struct.pack_into("<I", record, 0x44, 0)                    # work var
        struct.pack_into("<H", record, 0x48, len(name_bytes))
        struct.pack_into("<H", record, 0x4A, 0)  # class name length
        record[0x4C:0x4C + len(name_bytes)] = name_bytes
        cell = self.add_cell(record)
        if parent is not None:
            cell.link(0x10, parent)
        if sublist is not None:
            cell.link(0x1C, sublist)
        if valuelist is not None:
            cell.link(0x28, valuelist)
        if sk is not None:
            cell.link(0x2C, sk)
        if root:
            self.root_cell = cell
        return cell

    def vk_dword(self, name: str, value_u32: int) -> Cell:
        name_bytes = name.encode("ascii")
        record = bytearray(0x14 + len(name_bytes))
        record[0:2] = b"vk"
        struct.pack_into("<H", record, 0x02, len(name_bytes))
        struct.pack_into("<I", record, 0x04, 4)          # data length
        struct.pack_into("<I", record, 0x08, value_u32 & 0xFFFFFFFF)  # inline data
        struct.pack_into("<I", record, 0x0C, REG_DWORD)
        struct.pack_into("<H", record, 0x10, 1)          # ASCII name flag
        record[0x14:0x14 + len(name_bytes)] = name_bytes
        return self.add_cell(record)

    def vk_external(self, name: str, value_type: int, data: bytes) -> Cell:
        name_bytes = name.encode("ascii")
        data_cell = self.add_cell(data)
        record = bytearray(0x14 + len(name_bytes))
        record[0:2] = b"vk"
        struct.pack_into("<H", record, 0x02, len(name_bytes))
        struct.pack_into("<I", record, 0x04, len(data))
        struct.pack_into("<I", record, 0x08, 0)           # patched -> data cell
        struct.pack_into("<I", record, 0x0C, value_type)
        struct.pack_into("<H", record, 0x10, 1)
        record[0x14:0x14 + len(name_bytes)] = name_bytes
        vk_cell = self.add_cell(record)
        vk_cell.link(0x08, data_cell)
        return vk_cell

    def vk_empty_binary(self, name: str) -> Cell:
        name_bytes = name.encode("ascii")
        record = bytearray(0x14 + len(name_bytes))
        record[0:2] = b"vk"
        struct.pack_into("<H", record, 0x02, len(name_bytes))
        struct.pack_into("<I", record, 0x04, 0)           # zero-length data
        struct.pack_into("<I", record, 0x08, 0)
        struct.pack_into("<I", record, 0x0C, REG_BIN)
        struct.pack_into("<H", record, 0x10, 1)
        record[0x14:0x14 + len(name_bytes)] = name_bytes
        return self.add_cell(record)

    def string_value(self, name: str, text: str) -> Cell:
        data = text.encode("utf-16le") + b"\x00\x00"
        return self.vk_external(name, REG_SZ, data)

    def qword_filetime_value(self, name: str, ticks: int) -> Cell:
        return self.vk_external(name, REG_QWORD, struct.pack("<Q", ticks))

    def qword_unix_millis_value(self, name: str, millis: int) -> Cell:
        return self.vk_external(name, REG_QWORD, struct.pack("<Q", millis))

    def binary_filetime_value(self, name: str, ticks: int) -> Cell:
        return self.vk_external(name, REG_BIN, struct.pack("<Q", ticks))

    def binary_bytes_value(self, name: str, data: bytes) -> Cell:
        return self.vk_external(name, REG_BIN, data)

    def dword_signed_value(self, name: str, signed_value: int) -> Cell:
        return self.vk_dword(name, struct.unpack("<I", struct.pack("<i", signed_value))[0])

    def value_list(self, vk_cells: list[Cell]) -> Cell:
        payload = bytearray(4 * len(vk_cells))
        lst = self.add_cell(payload)
        for index, vk in enumerate(vk_cells):
            lst.link(4 * index, vk)
        return lst

    def lf_subkey_list(self, nk_cells: list[Cell]) -> Cell:
        payload = bytearray(4 + 8 * len(nk_cells))
        payload[0:2] = b"lf"
        struct.pack_into("<H", payload, 0x02, len(nk_cells))
        lst = self.add_cell(payload)
        for index, nk in enumerate(nk_cells):
            # Entry: DWORD NK cell reference + DWORD LF name hash (unused by
            # python-registry traversal; zero is tolerated).
            lst.link(4 + 8 * index, nk)
        return lst

    def sk_cell(self) -> Cell:
        return self.add_cell(b"sk" + b"\x00" * 0x28)

    # ---- image assembly --------------------------------------------------

    def build(self, header_ticks: int, sequence: int = 1) -> bytes:
        cursor = 0x20  # first cell starts right after the 0x20 HBIN header
        for cell in self.cells:
            cell.ref = cursor
            cell.total = align_up(4 + len(cell.payload))
            cursor += cell.total

        if cursor > self.hbin_size:
            raise ValueError((
                "fixture hive needs 0x%x hbin bytes but only 0x%x allocated"
                % (cursor, self.hbin_size)
            ))
        free_size = self.hbin_size - cursor
        if free_size < 8:
            raise ValueError("not enough room for the free tail cell")

        for cell in self.cells:
            for offset, target in cell.relocs:
                if target.ref is None:
                    raise RuntimeError("relocation target was not laid out")
                struct.pack_into("<I", cell.payload, offset, target.ref)

        hbin = bytearray(self.hbin_size)
        hbin[0:4] = b"hbin"
        struct.pack_into("<I", hbin, 0x04, 0)          # this hbin relative to first
        struct.pack_into("<I", hbin, 0x08, self.hbin_size)

        position = 0x20
        for cell in self.cells:
            struct.pack_into("<i", hbin, position, -cell.total)  # allocated
            hbin[position + 4:position + 4 + len(cell.payload)] = bytes(cell.payload)
            position += cell.total
        struct.pack_into("<i", hbin, position, free_size)        # positive = free

        header = bytearray(0x1000)
        header[0:4] = b"regf"
        struct.pack_into("<II", header, 0x04, sequence, sequence)
        struct.pack_into("<Q", header, 0x0C, int(header_ticks) & 0xFFFFFFFFFFFFFFFF)
        struct.pack_into("<II", header, 0x14, 1, 5)   # format version 1.5
        struct.pack_into("<I", header, 0x1C, 0)       # FILE_TYPE_PRIMARY
        struct.pack_into("<I", header, 0x20, 1)       # file format
        assert self.root_cell is not None
        struct.pack_into("<I", header, 0x24, self.root_cell.ref)
        struct.pack_into("<I", header, 0x28, self.hbin_size)
        struct.pack_into("<I", header, 0x2C, 1)       # clustering factor
        name_field = self.internal_name.encode("utf-16le") + b"\x00\x00"
        if len(name_field) > 64:
            raise ValueError("internal hive name does not fit the 64-byte field")
        header[0x30:0x30 + len(name_field)] = name_field

        checksum = 0
        for offset in range(0x0, 0x1FC, 4):
            checksum ^= struct.unpack_from("<I", header, offset)[0]
        if checksum == 0:
            checksum_stored = 1
        elif checksum == 0xFFFFFFFF:
            checksum_stored = 0xFFFFFFFE
        else:
            checksum_stored = checksum
        struct.pack_into("<I", header, 0x1FC, checksum_stored)

        return bytes(header) + bytes(hbin)


# ---------------------------------------------------------------------------
# Deterministic case corpus
# ---------------------------------------------------------------------------

A0 = tm.ANCHOR_TICKS
T = tm.TICKS_PER_SECOND


def _build_hive_a() -> bytes:
    """SOFTWARE hive of OFFLINE-PC-01: same-second tick keys + app time encodings."""
    w = HiveWriter(r"\REGISTRY\MACHINE\SOFTWARE", hbin_size=0x4000)
    sk = w.sk_cell()
    # Windows SYSTEMTIME day-of-week is Sunday=0..Saturday=6; Python Monday=0.
    anchor_dow = (tm.ANCHOR_UTC.weekday() + 1) % 7
    anchor_systemtime = _systemtime(
        tm.ANCHOR_UTC.year, tm.ANCHOR_UTC.month, anchor_dow,
        tm.ANCHOR_UTC.day, 8, 37, 0, 0,  # local UTC+8 wall clock 08:37:00
    )

    # --- AppSettings values: one displayed second, six+ source encodings ---
    app_values = [
        w.qword_filetime_value("TimeFiletimeQ", A0 + 3_500_000),
        w.binary_filetime_value("TimeFiletimeBin", A0 + 7_250_000),
        w.vk_dword("TimeUnixSec", tm.ANCHOR_UNIX_SECONDS),
        w.qword_unix_millis_value("TimeUnixMs", tm.ANCHOR_UNIX_SECONDS * 1000 + 456),
        w.string_value("TimeStringLocal", "2026-12-07 08:37:00"),
        w.string_value("TimeStringUtc", "2026-12-07T00:37:00Z"),
        w.binary_bytes_value("TimeSystemTimeBin", anchor_systemtime),
        w.qword_filetime_value("TimeZeroQ", 0),
        w.binary_filetime_value("TimeZeroBin", 0),
        w.vk_dword("TimeZeroUnix", 0),
        w.string_value("TimeGarbage", "not-a-time"),
        w.vk_empty_binary("TimeEmptyBin"),
    ]
    app_value_list = w.value_list(app_values)
    app_settings = w.nk(
        "AppSettings", A0 + 4_200_000, parent=None,  # parent linked below
        sublist=None, valuelist=app_value_list, sk=sk,
        n_subkeys=0, n_values=len(app_values),
    )

    # --- Keys carrying distinct FILETIME ticks inside one displayed second ---
    tick_specs = [
        ("TickSameSecA", A0 + 12_345),          # +1.2345 ms; lib rounds to .001234
        ("TickSameSecB", A0 + 9_876_543),       # +0.9876543 s
        ("TickCarryEdge", A0 + 9_999_999),     # last 100ns tick of the second
        ("TickNextSec", A0 + 10_000_000),       # first tick of the next second
        ("KeyZeroNKTime", 0),                   # genuine NK zero (1601 epoch)
    ]
    tick_cells = [
        w.nk(name, ticks, parent=None, sublist=None, valuelist=None, sk=sk,
             n_subkeys=0, n_values=0)
        for name, ticks in tick_specs
    ]
    time_lab_list = w.lf_subkey_list(tick_cells + [app_settings])
    time_lab = w.nk(
        "TimeLab", A0 + 5_000_000, parent=None,
        sublist=time_lab_list, valuelist=None, sk=sk,
        n_subkeys=len(tick_cells) + 1, n_values=0,
    )

    # --- Key that has no time-class value at all ---------------------------
    no_time_values = [w.vk_dword("Enabled", 1)]
    no_time_list = w.value_list(no_time_values)
    no_time = w.nk(
        "NoTimeEvidence", A0 + 6_000_000, parent=None,
        sublist=None, valuelist=no_time_list, sk=sk,
        n_subkeys=0, n_values=1,
    )

    # --- Root ----------------------------------------------------------------
    root_values = [w.string_value("MachineId", "OFFLINE-PC-01")]
    root_value_list = w.value_list(root_values)
    root_list = w.lf_subkey_list([time_lab, no_time])
    root = w.nk(
        "SOFTWARE", A0 + 2_000_000, parent=None,
        sublist=root_list, valuelist=root_value_list, sk=sk,
        n_subkeys=2, n_values=1, root=True,
    )

    # Parent pointers are added after both ends exist.
    app_settings.link(0x10, time_lab)
    for tick_cell in tick_cells:
        tick_cell.link(0x10, time_lab)
    time_lab.link(0x10, root)
    no_time.link(0x10, root)

    return w.build(header_ticks=A0 + 10_250_000, sequence=1)


def _build_hive_b() -> bytes:
    """SYSTEM hive of the same machine: timezone evidence + cross-hive value."""
    w = HiveWriter(r"\REGISTRY\MACHINE\SYSTEM", hbin_size=0x2000)
    sk = w.sk_cell()

    tz_values = [
        w.dword_signed_value("Bias", tm.MACHINE_TZ_BIAS_MINUTES),  # -480
        w.vk_dword("StandardBias", 0),
        w.vk_dword("DaylightBias", 0),
        w.string_value("StandardName", "China Standard Time"),
        w.string_value("TimeZoneKeyName", "China Standard Time"),
        w.binary_bytes_value("StandardStart", _systemtime(0, 11, 0, 1, 2, 0, 0, 0)),
    ]
    tz_list = w.value_list(tz_values)
    tz_key = w.nk(
        "TimeZoneInformation", A0 + 2_500_000, parent=None,
        sublist=None, valuelist=tz_list, sk=sk, n_subkeys=0, n_values=len(tz_values),
    )
    control_list = w.lf_subkey_list([tz_key])
    control = w.nk(
        "Control", A0 + 2_000_000, parent=None,
        sublist=control_list, valuelist=None, sk=sk, n_subkeys=1, n_values=0,
    )
    ccs_list = w.lf_subkey_list([control])
    ccs = w.nk(
        "CurrentControlSet", A0 + 1_800_000, parent=None,
        sublist=ccs_list, valuelist=None, sk=sk, n_subkeys=1, n_values=0,
    )

    app_b_values = [
        w.qword_filetime_value("LastSyncTime", A0 + 6_000_000),
        w.string_value("SyncDisplayString", "2026-12-07 08:37:00"),
    ]
    app_b_list = w.value_list(app_b_values)
    app_b = w.nk(
        "AppSettingsB", A0 + 3_200_000, parent=None,
        sublist=None, valuelist=app_b_list, sk=sk, n_subkeys=0, n_values=2,
    )
    timelab_b_list = w.lf_subkey_list([app_b])
    timelab_b = w.nk(
        "TimeLabB", A0 + 3_000_000, parent=None,
        sublist=timelab_b_list, valuelist=None, sk=sk, n_subkeys=1, n_values=0,
    )

    root_values = [w.string_value("MachineId", "OFFLINE-PC-01")]
    root_value_list = w.value_list(root_values)
    root_list = w.lf_subkey_list([ccs, timelab_b])
    root = w.nk(
        "SYSTEM", A0 + 1_500_000, parent=None,
        sublist=root_list, valuelist=root_value_list, sk=sk,
        n_subkeys=2, n_values=1, root=True,
    )

    tz_key.link(0x10, control)
    control.link(0x10, ccs)
    ccs.link(0x10, root)
    app_b.link(0x10, timelab_b)
    timelab_b.link(0x10, root)

    return w.build(header_ticks=A0 + 7_500_000, sequence=1)


def _systemtime(year: int, month: int, day_of_week: int, day: int,
                 hour: int, minute: int, second: int, millis: int) -> bytes:
    return struct.pack(
        "<8H", year, month, day_of_week, day, hour, minute, second, millis
    )


def _xor_checksum(buf: bytearray) -> int:
    checksum = 0
    for offset in range(0x0, 0x1FC, 4):
        checksum ^= struct.unpack_from("<I", buf, offset)[0]
    if checksum == 0:
        return 1
    if checksum == 0xFFFFFFFF:
        return 0xFFFFFFFE
    return checksum


def make_dirty_copies(hive_a_path: Path, fixtures_dir: Path) -> dict[str, Path]:
    """Create two integrity-state variants used by the recovery caveat checks."""
    raw = bytearray(hive_a_path.read_bytes())

    seq_mismatch = bytearray(raw)
    struct.pack_into("<I", seq_mismatch, 0x4, 2)   # sequence1 advanced, seq2 stays 1
    struct.pack_into("<I", seq_mismatch, 0x1FC, _xor_checksum(seq_mismatch))
    dirty_seq_path = fixtures_dir / "fixture_dirty_sequence.hive"
    dirty_seq_path.write_bytes(seq_mismatch)

    bad_checksum = bytearray(raw)
    bad_checksum[0x1FC] ^= 0xFF                    # corrupt stored checksum only
    dirty_cksum_path = fixtures_dir / "fixture_dirty_checksum.hive"
    dirty_cksum_path.write_bytes(bad_checksum)

    return {"dirty_sequence": dirty_seq_path, "dirty_checksum": dirty_cksum_path}


def build_case_fixtures(output_dir: str | os.PathLike) -> dict[str, Path]:
    out = Path(output_dir)
    fixtures = out / "fixtures"
    fixtures.mkdir(parents=True, exist_ok=True)

    hive_a = fixtures / "case_machine_SOFTWARE.hive"
    hive_b = fixtures / "case_machine_SYSTEM.hive"
    hive_a.write_bytes(_build_hive_a())
    hive_b.write_bytes(_build_hive_b())
    dirty = make_dirty_copies(hive_a, fixtures)

    return {
        "hive_a": hive_a,
        "hive_b": hive_b,
        **dirty,
        "fixtures_dir": fixtures,
    }
