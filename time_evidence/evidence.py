"""Extract the three registry time classes with python-registry and verify.

Entry points:
- ``extract_hive(path)``: full structural/raw extraction for any hive.
- ``build_and_check(output_dir)``: build the deterministic fixture pair,
  extract + decode + run every invariant, write ``time_evidence_report.json``.
- ``render_markdown(report)``: the human-readable final report.
- ``main()``: CLI used by ``time_evidence_check.py``.

The explicit APP_TIME_PROFILES table is the audit anchor for application
values: the registry type only names the container (QWORD/BINARY/SZ/DWORD);
the epoch/unit/timezone is application convention and must be stated.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import json
import platform
import struct
import sys
from pathlib import Path

from Registry.Registry import Registry as RegistryReader

from . import time_model as tm
from .hive_builder import build_case_fixtures

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT = Path(__file__).resolve().parent / "output"
REPORT_JSON = "time_evidence_report.json"
REPORT_MD = "TIME_EVIDENCE_REPORT.md"

SOURCE_HEADER = "REGF_BLOCK_HEADER"
SOURCE_NK = "NK_KEY_LAST_WRITE"
SOURCE_APP = "APP_SETTING_VALUE"

# ---------------------------------------------------------------------------
# Application time-source profiles for the generated case corpus.
# Each profile states the real-world encoding convention the application uses;
# the checker verifies the on-disk type/bytes against that convention.
# ---------------------------------------------------------------------------

APP_TIME_PROFILES = [
    {
        "hive": "case_machine_SOFTWARE.hive",
        "path": r"SOFTWARE\TimeLab\AppSettings",
        "name": "TimeFiletimeQ",
        "encoding": "filetime_qword",
        "expected_type": 0x000B,
        "precision": "100ns",
        "rule": "REG_QWORD 整数即 FILETIME tick（1601-01-01 UTC，100ns）",
        "source_note": "应用把 FILETIME 直接存成 QWORD（常见于自绘设置项）",
    },
    {
        "hive": "case_machine_SOFTWARE.hive",
        "path": r"SOFTWARE\TimeLab\AppSettings",
        "name": "TimeFiletimeBin",
        "encoding": "filetime_binary",
        "expected_type": 0x0003,
        "precision": "100ns",
        "rule": "REG_BINARY 前 8 字节小端 FILETIME",
        "source_note": "应用把 FILETIME 放进二进制 blob（MRU/配置块常见）",
    },
    {
        "hive": "case_machine_SOFTWARE.hive",
        "path": r"SOFTWARE\TimeLab\AppSettings",
        "name": "TimeUnixSec",
        "encoding": "unix_seconds_dword",
        "expected_type": 0x0004,
        "precision": "1s",
        "rule": "REG_DWORD 无符号整数 = Unix 秒（1970-01-01 UTC）",
        "source_note": "跨平台应用惯用的 epoch 秒",
    },
    {
        "hive": "case_machine_SOFTWARE.hive",
        "path": r"SOFTWARE\TimeLab\AppSettings",
        "name": "TimeUnixMs",
        "encoding": "unix_millis_qword",
        "expected_type": 0x000B,
        "precision": "1ms",
        "rule": "REG_QWORD 整数 = Unix 毫秒（1970-01-01 UTC）",
        "source_note": "Java/JS 风格的毫秒时间戳",
    },
    {
        "hive": "case_machine_SOFTWARE.hive",
        "path": r"SOFTWARE\TimeLab\AppSettings",
        "name": "TimeStringLocal",
        "encoding": "local_string_naive",
        "expected_type": 0x0001,
        "precision": "1s",
        "rule": 'REG_SZ "YYYY-MM-DD HH:MM:SS" 为机器本地墙钟；用同机 SYSTEM  hive 的 Bias=-480 换算 UTC',
        "source_note": "应用直接写本地化显示字符串，不带时区",
    },
    {
        "hive": "case_machine_SOFTWARE.hive",
        "path": r"SOFTWARE\TimeLab\AppSettings",
        "name": "TimeStringUtc",
        "encoding": "iso_utc_string",
        "expected_type": 0x0001,
        "precision": "1s",
        "rule": 'REG_SZ ISO-8601 带 Z，直接是 UTC',
        "source_note": "应用写入带时区标记的 ISO 字符串",
    },
    {
        "hive": "case_machine_SOFTWARE.hive",
        "path": r"SOFTWARE\TimeLab\AppSettings",
        "name": "TimeSystemTimeBin",
        "encoding": "systemtime_local_bin",
        "expected_type": 0x0003,
        "precision": "1ms",
        "rule": "REG_BINARY 16 字节 = 8 个 LE WORD 的 SYSTEMTIME（本地墙钟），再按 Bias 转 UTC",
        "source_note": "Win32 SYSTEMTIME 结构（与随仓 issue22.hive 的 StandardStart 同族）",
    },
    {
        "hive": "case_machine_SOFTWARE.hive",
        "path": r"SOFTWARE\TimeLab\AppSettings",
        "name": "TimeZeroQ",
        "encoding": "filetime_qword",
        "expected_type": 0x000B,
        "precision": "100ns",
        "rule": "QWORD=0：存在的时间值，原始零即 FILETIME 纪元 1601-01-01",
        "source_note": "应用用 0 表示“从未设置”的哨兵",
        "zero_sentinel": True,
    },
    {
        "hive": "case_machine_SOFTWARE.hive",
        "path": r"SOFTWARE\TimeLab\AppSettings",
        "name": "TimeZeroBin",
        "encoding": "filetime_binary",
        "expected_type": 0x0003,
        "precision": "100ns",
        "rule": "8 个零字节：存在的 FILETIME 零值",
        "source_note": "二进制时间字段的零初始化",
        "zero_sentinel": True,
    },
    {
        "hive": "case_machine_SOFTWARE.hive",
        "path": r"SOFTWARE\TimeLab\AppSettings",
        "name": "TimeZeroUnix",
        "encoding": "unix_seconds_dword",
        "expected_type": 0x0004,
        "precision": "1s",
        "rule": "DWORD=0：存在的 Unix 零值，即 1970-01-01",
        "source_note": "epoch 秒哨兵",
        "zero_sentinel": True,
    },
    {
        "hive": "case_machine_SOFTWARE.hive",
        "path": r"SOFTWARE\TimeLab\AppSettings",
        "name": "TimeGarbage",
        "encoding": "unparseable_string",
        "expected_type": 0x0001,
        "precision": "unknown",
        "rule": "类型是字符串但内容不是任何已知时间格式",
        "source_note": "应用把非时间文本放进了同名/候选设置项",
        "control": "unparseable",
    },
    {
        "hive": "case_machine_SOFTWARE.hive",
        "path": r"SOFTWARE\TimeLab\AppSettings",
        "name": "TimeEmptyBin",
        "encoding": "empty_binary",
        "expected_type": 0x0003,
        "precision": "unknown",
        "rule": "REG_BINARY 长度为 0：值记录存在但没有任何时间字节",
        "source_note": "时间字段被清空/从未写入数据",
        "control": "empty",
    },
    {
        "hive": "case_machine_SYSTEM.hive",
        "path": r"SYSTEM\TimeLabB\AppSettingsB",
        "name": "LastSyncTime",
        "encoding": "filetime_qword",
        "expected_type": 0x000B,
        "precision": "100ns",
        "rule": "REG_QWORD FILETIME；资产期望的同步时间在 B 份中存在",
        "source_note": "同一机器第二份 hive 中的应用时间来源",
    },
    {
        "hive": "case_machine_SYSTEM.hive",
        "path": r"SYSTEM\TimeLabB\AppSettingsB",
        "name": "SyncDisplayString",
        "encoding": "local_string_naive",
        "expected_type": 0x0001,
        "precision": "1s",
        "rule": "本地墙钟字符串，按同机 Bias=-480 转 UTC",
        "source_note": "跨 hive 的同显示秒、不同来源对照",
    },
]
PROFILE_INDEX = {
    (p["hive"], p["path"], p["name"]): p for p in APP_TIME_PROFILES
}

# Value names the asset pipeline expects as time evidence but that are absent
# from the named hive/key (the "missing time class" control).
EXPECTED_TIME_ABSENT = [
    {
        "hive": "case_machine_SOFTWARE.hive",
        "path": r"SOFTWARE\TimeLab\AppSettings",
        "name": "LastSyncTime",
        "note": "资产清单要求的 LastSyncTime 在 A 份 AppSettings 中不存在（B 份存在）",
    }
]


# ---------------------------------------------------------------------------
# Extraction
# ---------------------------------------------------------------------------

def _iso_naive(value: _dt.datetime | None) -> str | None:
    return value.isoformat(sep=" ") if value is not None else None


def extract_hive(path: str | Path, role: str = "case") -> dict:
    """Read a hive with python-registry and keep raw + decoded facts."""
    path = Path(path)
    reg = RegistryReader(str(path))
    regf = reg._regf

    header_ticks = regf.unpack_qword(0x0C)
    header_ft = tm.filetime_exact(header_ticks)
    header_lib = tm.python_registry_filetime_datetime(header_ticks)

    hive_type_enum = reg.hive_type()
    hive_type_label = getattr(hive_type_enum, "value", None) or f"UNKNOWN(internal={reg.hive_name()!r})"

    analysis = {
        "role": role,
        "hive_path": str(path),
        "file_name": path.name,
        "file_size": path.stat().st_size if path.exists() else None,
        "internal_name": reg.hive_name(),
        "hive_type": hive_type_label,
        "integrity": {
            "signature": regf.unpack_dword(0) == 0x66676572,
            "sequence1": regf.hive_sequence1(),
            "sequence2": regf.hive_sequence2(),
            "checksum_valid": regf.validate_checksum(),
            "sequence_valid": regf.validate_sequence_numbers(),
            "recovery": list(regf.recovery_required()),
        },
        "header_time": {
            "source_class": SOURCE_HEADER,
            "location": "REGF base block offset 0x0C (8-byte LE FILETIME)",
            "raw_ticks": header_ticks,
            **header_ft,
            "python_registry_datetime_naive_utc": _iso_naive(header_lib),
            "asset_display_floor": tm.asset_second_display(header_ft["utc_second_floor"]),
            "asset_display_round_half_even": tm.asset_second_display(
                tm.round_filetime_to_second_half_even(header_ticks)
            ),
            "status": "ZERO_FIELD" if header_ticks == 0 else "OK",
        },
        "keys": [],
        "flat_values": [],
        "type_counts": {},
    }

    def walk(key, depth: int) -> None:
        nk = key._nkrecord
        raw_ts = nk.unpack_qword(0x4)
        ft = tm.filetime_exact(raw_ts)
        lib_ts = key.timestamp()
        key_row = {
            "source_class": SOURCE_NK,
            "path": key.path(),
            "name": key.name(),
            "depth": depth,
            "location": "NK record offset 0x04 (8-byte LE FILETIME)",
            "raw_ticks": raw_ts,
            **ft,
            "python_registry_datetime_naive_utc": _iso_naive(lib_ts),
            "asset_display_floor": tm.asset_second_display(ft["utc_second_floor"]),
            "asset_display_round_half_even": tm.asset_second_display(
                tm.round_filetime_to_second_half_even(raw_ts)
            ),
            "status": "ZERO_FIELD" if raw_ts == 0 else "OK",
            "values_number": key.values_number(),
            "subkeys_number": key.subkeys_number(),
        }
        analysis["keys"].append(key_row)

        for value in key.values():
            vrow = extract_value_row(value, key.path())
            analysis["flat_values"].append(vrow)
            type_name = vrow["type_str"]
            analysis["type_counts"][type_name] = analysis["type_counts"].get(type_name, 0) + 1

        for subkey in key.subkeys():
            walk(subkey, depth + 1)

    walk(reg.root(), 0)
    analysis["counts"] = {
        "keys": len(analysis["keys"]),
        "values": len(analysis["flat_values"]),
        "nk_timestamp_fields": len(analysis["keys"]),
        "header_timestamp_fields": 1,
    }
    return analysis


def extract_value_row(value, key_path: str) -> dict:
    raw = value.raw_data()
    try:
        decoded = value.value()
        if isinstance(decoded, (bytes, bytearray)):
            decoded_repr = decoded.hex()
            decoded_kind = "bytes_hex"
        elif isinstance(decoded, _dt.datetime):
            decoded_repr = decoded.isoformat()
            decoded_kind = "datetime"
        else:
            decoded_repr = decoded
            decoded_kind = type(decoded).__name__
    except Exception as exc:  # pragma: no cover - defensive
        decoded_repr = f"<decode error: {exc}>"
        decoded_kind = "error"

    return {
        "key_path": key_path,
        "name": value.name(),
        "type_int": value.value_type(),
        "type_str": value.value_type_str(),
        "raw_len": len(raw),
        "raw_hex": raw.hex(),
        "registry_decoded_kind": decoded_kind,
        "registry_decoded": decoded_repr,
        "raw_bytes": raw,  # not JSON serializable; stripped before dump
    }


# ---------------------------------------------------------------------------
# Value-time decoding (profiled authoritative + generic candidates)
# ---------------------------------------------------------------------------

def decode_profiled(value_row: dict, profile: dict, bias_minutes: int | None) -> dict:
    """Decode a fixture app value according to its stated source convention."""
    raw: bytes = value_row["raw_bytes"]
    encoding = profile["encoding"]
    te = {
        "source_class": SOURCE_APP,
        "hive_file": profile["hive"],
        "key_path": profile["path"],
        "name": profile["name"],
        "encoding": encoding,
        "conversion_rule": profile["rule"],
        "source_note": profile["source_note"],
        "raw_type": f'{value_row["type_str"]} (0x{value_row["type_int"]:04X})',
        "raw_len": value_row["raw_len"],
        "precision": profile["precision"],
        "status": "OK",
        "ordering_eligible": True,
        "ordering_note": "应用时间，按已知编码可转 UTC；但它记录的是应用事件而非键写入",
    }

    if encoding == "unparseable_string":
        te.update({
            "raw_value": value_row["registry_decoded"],
            "utc_exact": None, "utc_second_floor": None,
            "asset_display": None,
            "status": "UNPARSEABLE_PRESENT",
            "ordering_eligible": False,
            "ordering_note": "值存在且类型为字符串，但无法按任何时间格式解码，不能参与排序",
        })
        return te

    if encoding == "empty_binary":
        te.update({
            "raw_value": raw.hex(),
            "utc_exact": None, "utc_second_floor": None,
            "asset_display": None,
            "status": "EMPTY_DATA",
            "ordering_eligible": False,
            "ordering_note": "VK 记录存在但数据长度为 0，没有时间字节；与‘值不存在’和‘零值’都不同",
        })
        return te

    if encoding == "filetime_qword":
        ticks = struct.unpack("<Q", raw)[0] if len(raw) == 8 else None
        if ticks is None:
            te["status"] = "TYPE_LAYOUT_MISMATCH"
            return te
        ft = tm.filetime_exact(ticks)
        lib = tm.python_registry_filetime_datetime(ticks)
        te.update({
            "raw_value": ticks,
            **{k: v for k, v in ft.items() if k != "raw_ticks"},
            "python_registry_datetime_naive_utc": _iso_naive(lib),
            "asset_display": tm.asset_second_display(ft["utc_second_floor"]),
        })
        if ticks == 0:
            te["status"] = "ZERO_EPOCH_PRESENT"
            te["ordering_eligible"] = False
            te["ordering_note"] = "真实零值（FILETIME 纪元 1601-01-01），通常是‘从未设置’哨兵；不是真实事件时刻"
        return te

    if encoding == "filetime_binary":
        if len(raw) != 8:
            te["status"] = "TYPE_LAYOUT_MISMATCH"
            te["reason"] = f"expected 8 bytes FILETIME, got {len(raw)}"
            return te
        ticks = struct.unpack("<Q", raw)[0]
        ft = tm.filetime_exact(ticks)
        lib = tm.python_registry_filetime_datetime(ticks)
        te.update({
            "raw_value_hex": raw.hex(), "raw_ticks": ticks,
            **{k: v for k, v in ft.items() if k != "raw_ticks"},
            "python_registry_datetime_naive_utc": _iso_naive(lib),
            "asset_display": tm.asset_second_display(ft["utc_second_floor"]),
        })
        if ticks == 0:
            te["status"] = "ZERO_EPOCH_PRESENT"
            te["ordering_eligible"] = False
            te["ordering_note"] = "真实零值（8 个零字节），FILETIME 纪元；与缺失严格区分"
        return te

    if encoding == "unix_seconds_dword":
        seconds = struct.unpack("<I", raw)[0] if len(raw) == 4 else None
        if seconds is None:
            te["status"] = "TYPE_LAYOUT_MISMATCH"
            return te
        u = tm.unix_seconds_to_utc_iso(seconds)
        te.update({
            "raw_value": seconds,
            "utc_exact_1s": u["utc_exact"],
            "utc_second_floor": u["utc_second_floor"],
            "asset_display": tm.asset_second_display(u["utc_second_floor"]),
        })
        if seconds == 0:
            te["status"] = "ZERO_EPOCH_PRESENT"
            te["ordering_eligible"] = False
            te["ordering_note"] = "真实 Unix 零值（1970-01-01），哨兵含义需结合应用判断"
        else:
            te["ordering_note"] = "秒级精度：只能把事件定位到某一秒窗口，不能与 tick 源做秒内排序"
        return te

    if encoding == "unix_millis_qword":
        millis = struct.unpack("<Q", raw)[0] if len(raw) == 8 else None
        if millis is None:
            te["status"] = "TYPE_LAYOUT_MISMATCH"
            return te
        u = tm.unix_millis_to_utc_iso(millis)
        te.update({
            "raw_value": millis,
            "utc_exact_ms": u["utc_exact"],
            "utc_second_floor": u["utc_second_floor"],
            "asset_display": tm.asset_second_display(u["utc_second_floor"]),
        })
        if millis == 0:
            te["status"] = "ZERO_EPOCH_PRESENT"
            te["ordering_eligible"] = False
        return te

    if encoding == "iso_utc_string":
        text = value_row["registry_decoded"]
        moment = _dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
        utc_iso = moment.astimezone(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        te.update({
            "raw_value": text,
            "utc_exact_1s": utc_iso,
            "utc_second_floor": utc_iso,
            "asset_display": tm.asset_second_display(utc_iso),
        })
        te["ordering_note"] = "字符串只有秒精度；来源自带 UTC 标记，可直接比较"
        return te

    if encoding == "local_string_naive":
        text = value_row["registry_decoded"]
        local_naive = tm.parse_wall_string(text)
        if local_naive is None:
            te["status"] = "UNPARSEABLE_PRESENT"
            return te
        if bias_minutes is None:
            te.update({"raw_value": text, "status": "TZ_UNKNOWN",
                       "ordering_eligible": False,
                       "ordering_note": "本地时间字符串缺少同机时区证据，无法唯一转 UTC"})
            return te
        utc_naive = tm.local_naive_to_utc(local_naive, bias_minutes)
        utc_iso = utc_naive.strftime("%Y-%m-%dT%H:%M:%SZ")
        te.update({
            "raw_value": text,
            "local_wall": local_naive.strftime("%Y-%m-%d %H:%M:%S"),
            "bias_minutes": bias_minutes,
            "utc_exact_1s": utc_iso,
            "utc_second_floor": utc_iso,
            "asset_display": tm.asset_second_display(utc_iso),
        })
        te["ordering_note"] = "秒级本地时间；依赖同机 TimeZoneInformation 的 Bias（及夏令时规则）才能比较"
        return te

    if encoding == "systemtime_local_bin":
        st = tm.parse_systemtime_blob(raw)
        if not st["ok"] or not st.get("plausible"):
            te.update({"status": "UNPARSEABLE_PRESENT",
                       "reason": st.get("reason", "fields out of SYSTEMTIME range")})
            return te
        te["systemtime_fields"] = {k: st[k] for k in (
            "year", "month", "day_of_week", "day", "hour", "minute", "second", "millisecond")}
        te["raw_value_hex"] = raw.hex()
        if not st["absolute"]:
            te.update({
                "status": "RECURRING_SYSTEMTIME_NO_YEAR",
                "ordering_eligible": False,
                "ordering_note": "SYSTEMTIME 年=0 表示周期性日期（如每月/每周规则），不是绝对时刻",
            })
            return te
        if bias_minutes is None or st["naive_local"] is None:
            te.update({"status": "TZ_UNKNOWN", "ordering_eligible": False})
            return te
        utc_naive = tm.local_naive_to_utc(st["naive_local"], bias_minutes)
        utc_iso = utc_naive.strftime("%Y-%m-%dT%H:%M:%S.") + f"{st['millisecond']:03d}Z"
        te.update({
            "bias_minutes": bias_minutes,
            "utc_exact_ms": utc_iso,
            "utc_second_floor": utc_iso[:19] + "Z",
            "asset_display": tm.asset_second_display(utc_iso[:19] + "Z"),
        })
        return te

    te["status"] = "UNKNOWN_PROFILE_ENCODING"
    return te


def generic_value_candidates(vrow: dict, bias_minutes: int | None) -> list[dict]:
    """Best-effort source candidates for values not covered by an explicit profile.

    These are hypotheses for real-world hives where the application convention
    is unknown; range checks keep them honest.  They must never be presented as
    the decoded truth without application context.
    """
    candidates: list[dict] = []
    raw: bytes = vrow["raw_bytes"]
    t = vrow["type_int"]

    if t == 0x000B and len(raw) == 8:
        q = struct.unpack("<Q", raw)[0]
        if tm.FILETIME_TO_UNIX_OFFSET_TICKS <= q <= 2_650_467_743_999_999_994:
            ft = tm.filetime_exact(q)
            candidates.append({"encoding": "filetime_qword?", "utc": ft["utc_exact_100ns"],
                               "precision": "100ns", "confidence": "range-match"})
        if 1_000_000_000 <= q <= 4_294_967_295:
            candidates.append({"encoding": "unix_seconds_qword?",
                               "utc": tm.unix_seconds_to_utc_iso(q)["utc_exact"],
                               "precision": "1s", "confidence": "range-match"})
        if 1_000_000_000_000 <= q <= 4_294_967_295_000:
            candidates.append({"encoding": "unix_millis_qword?",
                               "utc": tm.unix_millis_to_utc_iso(q)["utc_exact"],
                               "precision": "1ms", "confidence": "range-match"})
    elif t == 0x0004 and len(raw) == 4:
        u = struct.unpack("<I", raw)[0]
        if 1_000_000_000 <= u <= 2_147_483_647:
            candidates.append({"encoding": "unix_seconds_dword?",
                               "utc": tm.unix_seconds_to_utc_iso(u)["utc_exact"],
                               "precision": "1s", "confidence": "range-match"})
        s = struct.unpack("<i", raw)[0]
        if abs(s) <= 1440 and vrow["name"].lower() in ("bias", "activebias", "standardbias", "daylightbias"):
            candidates.append({"encoding": "tz_bias_minutes_signed_dword",
                               "value_minutes": s, "confidence": "name+range"})
    elif t == 0x0003 and len(raw) == 8:
        q = struct.unpack("<Q", raw)[0]
        if tm.FILETIME_TO_UNIX_OFFSET_TICKS <= q <= 2_650_467_743_999_999_994:
            ft = tm.filetime_exact(q)
            candidates.append({"encoding": "filetime_binary?", "utc": ft["utc_exact_100ns"],
                              "precision": "100ns", "confidence": "range-match"})
    elif t == 0x0003 and len(raw) == 16:
        st = tm.parse_systemtime_blob(raw)
        if st.get("plausible") and st["absolute"] and 1980 <= st["year"] <= 2099:
            candidates.append({"encoding": "systemtime_local_bin?",
                               "fields": {k: st[k] for k in ("year", "month", "day", "hour", "minute", "second")},
                               "precision": "1ms", "confidence": "shape-match"})
        elif st.get("plausible") and not st["absolute"]:
            candidates.append({"encoding": "systemtime_recurring_rule?",
                               "fields": {k: st[k] for k in ("year", "month", "day_of_week", "day", "hour", "minute", "second")},
                               "precision": "1ms", "confidence": "shape-match-year0"})
    elif t == 0x0001:
        parsed = tm.parse_wall_string(str(vrow["registry_decoded"]))
        if parsed is not None:
            candidates.append({"encoding": "wall_string?",
                               "local_or_utc_naive": parsed.strftime("%Y-%m-%d %H:%M:%S"),
                               "tz_dependent": True, "confidence": "format-match"})
    return candidates


def find_machine_bias(hive_b: dict) -> int | None:
    for v in hive_b["flat_values"]:
        if v["key_path"].endswith("TimeZoneInformation") and v["name"] == "Bias":
            raw = v["raw_bytes"]
            if len(raw) == 4:
                return struct.unpack("<i", raw)[0]
    return None


def annotate_generic_candidates(analysis: dict) -> None:
    """Attach best-effort time-source candidates to every value (total)."""
    bias = find_machine_bias(analysis)
    for v in analysis["flat_values"]:
        try:
            v["time_candidates"] = generic_value_candidates(v, bias)
        except Exception as exc:  # arbitrary/untrusted hive bytes must not abort
            v["time_candidates"] = [{"encoding": "candidate_scan_error", "error": repr(exc)}]


# ---------------------------------------------------------------------------
# Checks + report assembly
# ---------------------------------------------------------------------------

class Recorder:
    def __init__(self) -> None:
        self.checks: list[dict] = []

    def check(self, cid: str, title: str, condition: bool, detail: str) -> None:
        self.checks.append({
            "id": cid, "title": title, "passed": bool(condition), "detail": detail,
        })

    @property
    def all_passed(self) -> bool:
        return all(c["passed"] for c in self.checks)


def _strip_raw_bytes(analysis: dict, *, full: bool = True) -> dict:
    """Return a JSON-safe copy of an extraction.

    ``full=False`` keeps integrity/header/counts only (used for the large
    shipped real hive whose tens of thousands of value blobs would otherwise
    dominate the report).  The in-memory analysis used by the checks is
    untouched.
    """
    safe = json.loads(json.dumps(
        analysis,
        default=lambda o: o.hex() if isinstance(o, (bytes, bytearray)) else str(o),
    ))
    for v in safe.get("flat_values", []):
        v.pop("raw_bytes", None)
    if not full:
        safe["keys"] = []
        safe["flat_values"] = []
        safe["detail_omitted"] = "large reference hive; full traversal used for checks only"
    return safe


def build_and_check(output_dir: str | Path = DEFAULT_OUT,
                    external_hives: list[str | Path] | None = None) -> dict:
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    paths = build_case_fixtures(out)
    rec = Recorder()

    hive_a = extract_hive(paths["hive_a"], role="case_a_SOFTWARE")
    hive_b = extract_hive(paths["hive_b"], role="case_b_SYSTEM")
    dirty_seq = extract_hive(paths["dirty_sequence"], role="dirty_sequence")
    dirty_cksum = extract_hive(paths["dirty_checksum"], role="dirty_checksum")

    issue22_path = REPO_ROOT / "tests" / "reg_samples" / "issue22.hive"
    log1_path = REPO_ROOT / "testing" / "reg_samples" / "new_log_1" / "SYSTEM"
    issue22 = extract_hive(issue22_path, role="shipped_issue22") if issue22_path.exists() else None
    log1 = extract_hive(log1_path, role="shipped_new_log_1") if log1_path.exists() else None

    bias = find_machine_bias(hive_b)
    rec.check(
        "TZ-BIAS", "同机时区证据：SYSTEM hive 的 TimeZoneInformation\\Bias 为 -480（UTC+8）",
        bias == tm.MACHINE_TZ_BIAS_MINUTES,
        f"decoded signed Bias = {bias} minutes",
    )

    # Annotate profiled app values on both fixture hives.
    app_rows: list[dict] = []
    for analysis in (hive_a, hive_b):
        index = {(v["key_path"], v["name"]): v for v in analysis["flat_values"]}
        file_name = analysis["file_name"]
        for profile in APP_TIME_PROFILES:
            if profile["hive"] != file_name:
                continue
            vrow = index.get((profile["path"], profile["name"]))
            if vrow is None:
                continue  # absence is checked explicitly below
            te = decode_profiled(vrow, profile, bias)
            te["actual_type_int"] = vrow["type_int"]
            te["actual_type_str"] = vrow["type_str"]
            te["type_matches_profile"] = vrow["type_int"] == profile["expected_type"]
            app_rows.append(te)
            rec.check(
                f"TYPE-{profile['name']}",
                f"类型/布局核对 {file_name} :: {profile['name']} 期望 {profile['encoding']}",
                te["type_matches_profile"] and te.get("status") not in ("TYPE_LAYOUT_MISMATCH",),
                f"actual={vrow['type_str']} raw_len={vrow['raw_len']} status={te.get('status')}",
            )

    # Generic candidates for the shipped real hive and any external hives.
    external = []
    for ext in (external_hives or []):
        ext_an = extract_hive(ext, role="external")
        annotate_generic_candidates(ext_an)
        external.append(_strip_raw_bytes(ext_an))

    if issue22 is not None:
        annotate_generic_candidates(issue22)

    # ---- Count / integrity checks ----------------------------------------
    rec.check("A-COUNTS", "A 份原始计数：9 个键、9 个 NK 时间字段、14 个值",
              hive_a["counts"] == {"keys": 9, "values": 14,
                                   "nk_timestamp_fields": 9, "header_timestamp_fields": 1},
              json.dumps(hive_a["counts"], ensure_ascii=False))
    expected_types_a = {"RegSZ": 4, "RegBin": 4, "RegDWord": 3, "RegQWord": 3}
    rec.check("A-TYPES", "A 份值类型直方图为 SZ=4 / BIN=4 / DWORD=3 / QWORD=3",
              hive_a["type_counts"] == expected_types_a,
              json.dumps(hive_a["type_counts"], ensure_ascii=False))
    rec.check("B-COUNTS", "B 份原始计数：6 个键、6 个 NK 时间字段、9 个值",
              hive_b["counts"] == {"keys": 6, "values": 9,
                                   "nk_timestamp_fields": 6, "header_timestamp_fields": 1},
              json.dumps(hive_b["counts"], ensure_ascii=False))
    expected_types_b = {"RegSZ": 4, "RegDWord": 3, "RegBin": 1, "RegQWord": 1}
    rec.check("B-TYPES", "B 份值类型直方图为 SZ=4 / DWORD=3 / BIN=1 / QWORD=1",
              hive_b["type_counts"] == expected_types_b,
              json.dumps(hive_b["type_counts"], ensure_ascii=False))

    for role, an in (("A", hive_a), ("B", hive_b)):
        integ = an["integrity"]
        rec.check(
            f"INTEGRITY-{role}",
            f"{role} 份夹具通过 regf 签名/序号/校验和，无需恢复",
            integ["signature"] and integ["checksum_valid"] and integ["sequence_valid"]
            and integ["recovery"] == [False, False],
            json.dumps(integ, ensure_ascii=False),
        )

    mid_a = next(v for v in hive_a["flat_values"] if v["name"] == "MachineId")
    mid_b = next(v for v in hive_b["flat_values"] if v["name"] == "MachineId")
    rec.check("MACHINE-ID", "两份 hive 的 MachineId 同为 OFFLINE-PC-01（同一台离线机器）",
              mid_a["registry_decoded"] == mid_b["registry_decoded"] == "OFFLINE-PC-01",
              f"A={mid_a['registry_decoded']!r} B={mid_b['registry_decoded']!r}")

    if issue22 is not None:
        rec.check("SAMPLE-ISSUE22", "随仓真实样本 issue22.hive 可被 python-registry 完整读取（1 键 10 值、校验和有效）",
                  issue22["counts"]["keys"] == 1 and issue22["counts"]["values"] == 10
                  and issue22["integrity"]["checksum_valid"],
                  f"counts={issue22['counts']} checksum={issue22['integrity']['checksum_valid']}")
    if log1 is not None:
        logs_present = (log1_path.parent / "SYSTEM.LOG1").exists() and (log1_path.parent / "SYSTEM.LOG2").exists()
        rec.check("SAMPLE-LOG1", "随仓 new_log_1/SYSTEM 序号不一致且校验和有效 -> recover_data=True（日志恢复旁证）",
                  (not log1["integrity"]["sequence_valid"]) and log1["integrity"]["checksum_valid"]
                  and log1["integrity"]["recovery"] == [False, True] and logs_present,
                  f"integrity={log1['integrity']} logs_present={logs_present}")

    rec.check("DIRTY-SEQ", "变异副本：重算校验和但序号不一致 -> recover_header=False, recover_data=True",
              dirty_seq["integrity"]["recovery"] == [False, True],
              json.dumps(dirty_seq["integrity"], ensure_ascii=False))
    rec.check("DIRTY-CKSUM", "变异副本：破坏校验和 -> recover_header=True, recover_data=True",
              dirty_cksum["integrity"]["recovery"] == [True, True],
              json.dumps(dirty_cksum["integrity"], ensure_ascii=False))

    # ---- Same-second tick ordering + cross-second carry ------------------
    tick_paths = {
        "A": r"SOFTWARE\TimeLab\TickSameSecA",
        "B": r"SOFTWARE\TimeLab\TickSameSecB",
        "Edge": r"SOFTWARE\TimeLab\TickCarryEdge",
        "Next": r"SOFTWARE\TimeLab\TickNextSec",
        "ZeroNK": r"SOFTWARE\TimeLab\KeyZeroNKTime",
    }
    nk_by_path = {k["path"]: k for k in hive_a["keys"]}
    t_a = nk_by_path[tick_paths["A"]]
    t_b = nk_by_path[tick_paths["B"]]
    t_edge = nk_by_path[tick_paths["Edge"]]
    t_next = nk_by_path[tick_paths["Next"]]
    t_zero = nk_by_path[tick_paths["ZeroNK"]]

    rec.check("TICK-ORDER", "同一秒内三个键的原始 FILETIME tick 严格递增且秒级显示相同",
              t_a["raw_ticks"] < t_b["raw_ticks"] < t_edge["raw_ticks"]
              and t_a["asset_display_floor"] == t_b["asset_display_floor"] == t_edge["asset_display_floor"]
              == "2026-12-07 00:37:00 UTC",
              f"ticks={t_a['raw_ticks']} < {t_b['raw_ticks']} < {t_edge['raw_ticks']}; "
              f"floor={t_edge['utc_second_floor']}")
    rec.check("CARRY-EXACT", "跨秒边界：CarryEdge 精确为 .9999999（仍属 00:37:00 秒），NextSec 为下一秒首 tick",
              t_edge["utc_exact_100ns"] == "2026-12-07T00:37:00.9999999Z"
              and t_next["utc_exact_100ns"] == "2026-12-07T00:37:01.0000000Z"
              and t_next["raw_ticks"] - t_edge["raw_ticks"] == 1,
              f"edge={t_edge['utc_exact_100ns']} next={t_next['utc_exact_100ns']} delta=1 tick")
    rec.check("CARRY-LIB-COLLAPSE",
              "python-registry 的微秒四舍五入把 CarryEdge 进位成 00:37:01.000000，与 NextSec 的库时间完全相同（原始 tick 仍相差 1）",
              t_edge["python_registry_datetime_naive_utc"] == "2026-12-07 00:37:01"
              and t_next["python_registry_datetime_naive_utc"] == "2026-12-07 00:37:01"
              and t_a["python_registry_datetime_naive_utc"] == "2026-12-07 00:37:00.001234",
              f"edge_lib={t_edge['python_registry_datetime_naive_utc']} "
              f"next_lib={t_next['python_registry_datetime_naive_utc']} "
              f"a_lib={t_a['python_registry_datetime_naive_utc']}")
    rec.check("CARRY-DISPLAY-RULES", "资产‘显示到秒’的两种规则给出不同结论：截断仍为 00:37:00，四舍五入进位为 00:37:01",
              t_edge["asset_display_floor"] == "2026-12-07 00:37:00 UTC"
              and t_edge["asset_display_round_half_even"] == "2026-12-07 00:37:01 UTC",
              f"floor={t_edge['asset_display_floor']} round={t_edge['asset_display_round_half_even']}")
    rec.check("NK-ZERO", "KeyZeroNKTime 的 NK 时间字段原始零值解码为 1601-01-01（真实零字段，不是缺失）",
              t_zero["raw_ticks"] == 0 and t_zero["python_registry_datetime_naive_utc"] == "1601-01-01 00:00:00"
              and t_zero["status"] == "ZERO_FIELD",
              f"lib={t_zero['python_registry_datetime_naive_utc']}")

    # ---- Same displayed second, different app sources --------------------
    ok_app = [r for r in app_rows if r.get("status") == "OK"]
    displays = {r["asset_display"] for r in ok_app if r.get("asset_display")}
    rec.check("APP-SAME-DISPLAY",
              "全部可解码应用时间（A 的 7 种来源 + B 的 2 条，共 9 条）在资产秒级视图中同为 2026-12-07 00:37:00 UTC",
              len(ok_app) == 9 and displays == {"2026-12-07 00:37:00 UTC"},
              f"decoded_ok={len(ok_app)} displays={sorted(displays)}")
    # Every OK app instant must fall in the anchor second at its precision.
    anchor_floor = tm.filetime_exact(A0_TICKS := tm.ANCHOR_TICKS)["utc_second_floor"]
    within = []
    for r in ok_app:
        instant = r.get("utc_exact_100ns") or r.get("utc_exact_1s") or r.get("utc_exact_ms")
        within.append(instant[:19] == anchor_floor[:19])
    rec.check("APP-UTC-ALIGNED", "各来源按自身规则换算后都落在锚点秒内（sub-second 偏差保留各自精度）",
              all(within) and len(within) == 9, f"anchor_floor={anchor_floor}; instants={[ (r.get('name'), r.get('utc_exact_100ns') or r.get('utc_exact_1s') or r.get('utc_exact_ms')) for r in ok_app ]}")
    local_rows = [r for r in app_rows if r["encoding"] == "local_string_naive"]
    rec.check("APP-LOCAL-TZ", "两个本地字符串/SYSTEMTIME 经 Bias=-480 换算后等于锚点 UTC",
              all(r.get("utc_second_floor") == anchor_floor and r.get("bias_minutes") == -480 for r in local_rows)
              and any(r["encoding"] == "systemtime_local_bin" and r.get("utc_second_floor") == anchor_floor for r in app_rows),
              f"local_rows={[(r['name'], r.get('local_wall'), r.get('utc_second_floor'), r.get('bias_minutes')) for r in local_rows]}")

    # ---- Missing vs zero vs unparseable vs empty -------------------------
    by_name = {(r["hive_file"], r["name"]): r for r in app_rows}
    zq = by_name[("case_machine_SOFTWARE.hive", "TimeZeroQ")]
    zb = by_name[("case_machine_SOFTWARE.hive", "TimeZeroBin")]
    zu = by_name[("case_machine_SOFTWARE.hive", "TimeZeroUnix")]
    garbage = by_name[("case_machine_SOFTWARE.hive", "TimeGarbage")]
    empty = by_name[("case_machine_SOFTWARE.hive", "TimeEmptyBin")]
    rec.check("ZERO-DISTINCT", "三类真实零值分别落在 1601 FILETIME 纪元与 1970 Unix 纪元，且状态为 ZERO_EPOCH_PRESENT",
              zq["status"] == zb["status"] == zu["status"] == "ZERO_EPOCH_PRESENT"
              and zq["utc_second_floor"] == "1601-01-01T00:00:00Z"
              and zb["utc_second_floor"] == "1601-01-01T00:00:00Z"
              and zu["utc_second_floor"] == "1970-01-01T00:00:00Z",
              f"zeroQ={zq['utc_second_floor']} zeroBin={zb['utc_second_floor']} zeroUnix={zu['utc_second_floor']}")
    rec.check("BAD-VALUE-DISTINCT", "不可解析字符串与零长度二进制分别保留 UNPARSEABLE_PRESENT / EMPTY_DATA 结论",
              garbage["status"] == "UNPARSEABLE_PRESENT" and empty["status"] == "EMPTY_DATA",
              f"garbage={garbage['status']} empty={empty['status']}")

    missing_findings = []
    for spec in EXPECTED_TIME_ABSENT:
        an = hive_a if spec["hive"] == hive_a["file_name"] else hive_b
        key = nk_by_path.get(spec["path"])  # only NK paths in hive_a index; do direct search
        target_key = None
        for k in an["keys"]:
            if k["path"] == spec["path"]:
                target_key = k
                break
        present = False
        if target_key is not None:
            present = any(v["key_path"] == spec["path"] and v["name"] == spec["name"]
                          for v in an["flat_values"])
        missing_findings.append({**spec, "key_found": target_key is not None, "value_present": present})
    missing_ok = all((not m["value_present"]) and m["key_found"] for m in missing_findings)
    rec.check("MISSING-DISTINCT", "资产期望的 LastSyncTime 在 A 份对应键下确实不存在（ABSENT），而 B 份存在并可解码",
              missing_ok and any(r["name"] == "LastSyncTime" and r["status"] == "OK" for r in app_rows),
              json.dumps(missing_findings, ensure_ascii=False))

    no_time_key = nk_by_path[r"SOFTWARE\NoTimeEvidence"]
    no_time_values = [v for v in hive_a["flat_values"] if v["key_path"] == no_time_key["path"]]
    rec.check("NO-TIME-CLASS", "NoTimeEvidence 键只有 Enabled(DWORD=1)，没有任何时间类值 -> NO_TIME_CLASS 结论",
              len(no_time_values) == 1 and no_time_values[0]["name"] == "Enabled"
              and no_time_values[0]["type_int"] == 0x0004,
              f"values={[(v['name'], v['type_str'], v['registry_decoded']) for v in no_time_values]}")

    # ---- Header rows sanity ----------------------------------------------
    rec.check("HEADER-TIMES", "两份夹具块头时间为独立 FILETIME（A=A0+1.025s 显示 00:37:01；B=A0+0.75s 显示 00:37:00）",
              hive_a["header_time"]["raw_ticks"] == tm.ANCHOR_TICKS + 10_250_000
              and hive_b["header_time"]["raw_ticks"] == tm.ANCHOR_TICKS + 7_500_000
              and hive_a["header_time"]["asset_display_floor"] == "2026-12-07 00:37:01 UTC"
              and hive_b["header_time"]["asset_display_floor"] == "2026-12-07 00:37:00 UTC",
              f"A_hdr={hive_a['header_time']['utc_exact_100ns']} B_hdr={hive_b['header_time']['utc_exact_100ns']}")

    # ---- Assemble unified evidence rows ----------------------------------
    time_rows = []
    for an in (hive_a, hive_b):
        h = an["header_time"]
        time_rows.append({
            "source_class": SOURCE_HEADER, "hive_file": an["file_name"],
            "location": h["location"], "name": "regf_header_last_written",
            "raw_type": "FILETIME QWORD @0x0C", "raw_value": h["raw_ticks"],
            "encoding": "filetime_100ns_utc", "conversion_rule": "tick/10^7 秒，epoch 1601-01-01 UTC",
            "utc_exact": h["utc_exact_100ns"], "utc_floor_display": h["asset_display_floor"],
            "python_registry_decoded": h["python_registry_datetime_naive_utc"],
            "precision": h["precision"], "status": h["status"],
            "ordering_eligible": False,
            "ordering_note": "hive 级最后刷写时间：任何该 hive 的提交都会更新，不能定位具体键写入，也不能跨 hive 排序键事件",
        })
        for k in an["keys"]:
            time_rows.append({
                "source_class": SOURCE_NK, "hive_file": an["file_name"],
                "location": k["location"], "name": k["path"],
                "raw_type": "FILETIME QWORD @NK+0x04", "raw_value": k["raw_ticks"],
                "encoding": "filetime_100ns_utc", "conversion_rule": "tick/10^7 秒，epoch 1601-01-01 UTC",
                "utc_exact": k["utc_exact_100ns"], "utc_floor_display": k["asset_display_floor"],
                "python_registry_decoded": k["python_registry_datetime_naive_utc"],
                "precision": k["precision"], "status": k["status"],
                "ordering_eligible": k["raw_ticks"] != 0,
                "ordering_note": (
                    "键级最后写入：同一机器时钟下可按原始 tick 排序；秒级显示会合并同秒键；"
                    "零字段是哨兵/异常，不能当作 1601 年事件" if k["raw_ticks"] != 0
                    else "NK 时间字段为真实零：解码到 1601 纪元，但通常表示未初始化，不构成写入事件证据"
                ),
            })
    for te in app_rows:
        time_rows.append({
            "source_class": SOURCE_APP, "hive_file": te["hive_file"],
            "location": f'{te["key_path"]} :: {te["name"]}', "name": te["name"],
            "raw_type": te["raw_type"], "raw_value": te.get("raw_value", te.get("raw_value_hex")),
            "encoding": te["encoding"], "conversion_rule": te["conversion_rule"],
            "utc_exact": te.get("utc_exact_100ns") or te.get("utc_exact_1s") or te.get("utc_exact_ms"),
            "utc_floor_display": te.get("asset_display"),
            "python_registry_decoded": None,
            "precision": te["precision"], "status": te["status"],
            "ordering_eligible": te.get("ordering_eligible", False),
            "ordering_note": te.get("ordering_note", ""),
            "source_note": te.get("source_note", ""),
        })

    report = {
        "meta": {
            "generated_at_utc": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "python_registry_version": _registry_version(),
            "anchor_utc": tm.ANCHOR_UTC.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "anchor_ticks": tm.ANCHOR_TICKS,
            "machine_timezone_bias_minutes": bias,
            "note": "工作区未随附原始两份 case hive；本检查按题意用真实 regf 结构生成确定性夹具，"
                    "并用 python-registry 回读核对；另含随仓真实样本 issue22.hive 与 new_log_1/SYSTEM 旁证。",
        },
        "fixture_paths": {k: str(v) for k, v in paths.items() if isinstance(v, Path)},
        "analyses": {
            "hive_a": _strip_raw_bytes(hive_a),
            "hive_b": _strip_raw_bytes(hive_b),
            "dirty_sequence": _strip_raw_bytes(dirty_seq),
            "dirty_checksum": _strip_raw_bytes(dirty_cksum),
            "shipped_issue22": _strip_raw_bytes(issue22) if issue22 else None,
            "shipped_log1": _strip_raw_bytes(log1, full=False) if log1 else None,
            "external_hives": external,
        },
        "app_time_evidence": app_rows,
        "missing_expectations": missing_findings,
        "time_rows": time_rows,
        "checks": rec.checks,
        "all_checks_passed": rec.all_passed,
        "checks_passed_count": sum(1 for c in rec.checks if c["passed"]),
        "checks_total": len(rec.checks),
    }

    (out / REPORT_JSON).write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    return report


def _registry_version() -> str:
    try:
        import Registry
        return getattr(Registry, "_version_", "unknown")
    except Exception:
        return "unknown"


# ---------------------------------------------------------------------------
# Markdown report
# ---------------------------------------------------------------------------

def _md_table(headers: list[str], rows: list[list]) -> str:
    def cell(value) -> str:
        text = "" if value is None else str(value)
        return text.replace("|", "\\|").replace("\n", " ")
    lines = ["| " + " | ".join(headers) + " |",
             "| " + " | ".join(["---"] * len(headers)) + " |"]
    for row in rows:
        lines.append("| " + " | ".join(cell(c) for c in row) + " |")
    return "\n".join(lines)


def render_markdown(report: dict) -> str:
    meta = report["meta"]
    checks = report["checks"]
    rows = report["time_rows"]
    a = report["analyses"]["hive_a"]
    b = report["analyses"]["hive_b"]
    out: list[str] = []
    out.append("# 注册表三种时间来源的 python-registry 本地核对报告")
    out.append("")
    out.append(f"- 生成时间（UTC）：`{meta['generated_at_utc']}`")
    out.append(f"- 运行环境：Python `{meta['python']}` / {meta['platform']} / python-registry `{meta['python_registry_version']}`")
    out.append(f"- 确定性锚点：`{meta['anchor_utc']}`（FILETIME tick `{meta['anchor_ticks']}`）；机器时区 Bias=`{meta['machine_timezone_bias_minutes']}` 分钟（UTC+8）")
    out.append(f"- 自动核对：**{report['checks_passed_count']}/{report['checks_total']} 通过**；总结果：**{'PASS' if report['all_checks_passed'] else 'FAIL'}**")
    out.append(f"- 说明：{meta['note']}")
    out.append("")

    out.append("## 1. 三种时间来自何处、如何转成可比 UTC")
    out.append("")
    out.append(_md_table(
        ["时间类别", "物理位置 / python-registry 接口", "原始编码", "UTC 转换（保留精度）", "排序地位"],
        [
            ["① 块头更新时间",
             "REGF 基块偏移 `0x0C`（`regf`@0x00、序号@0x04/0x08、校验和@0x1FC）；`reg._regf.unpack_qword(0x0C)` / `.modification_timestamp()`",
             "8 字节 LE FILETIME，100ns tick，1601-01-01 UTC",
             "`ticks//10` 得微秒；精确到 100ns 应自行格式化为 7 位小数。库返回 naive、按 ROUND_HALF_EVEN 舍入到 µs 的 UTC 墙钟",
             "hive 级最后刷写点；任何写入都会更新，只能作上界/完整性旁证，不能给具体键写入排序"],
            ["② 键最后写入",
             "每个 NK 记录偏移 `0x04`（`nk` 单元格内）；`key._nkrecord.unpack_qword(0x4)` / `key.timestamp()`",
             "同上 FILETIME",
             "同上；原始 tick 保留 100ns，库 datetime 仅 µs 且可能进位",
             "键级事件时间；同一完好机器时钟下可按原始 tick 在 hive 内/跨 hive 比较；秒级显示会合并同秒键"],
            ["③ 应用设置值时间",
             "VK 值数据：`value.value_type()` + `value.raw_data()`；类型可能是 REG_QWORD(11)/REG_BINARY(3)/REG_SZ(1)/REG_DWORD(4) 等",
             "编码由应用约定：FILETIME（QWORD 或 8 字节 BIN）、Unix 秒/毫秒、本地/ISO 字符串、SYSTEMTIME 16 字节等",
             "按各自 epoch 与单位换算；本地时间必须借同机 `SYSTEM\\CurrentControlSet\\Control\\TimeZoneInformation` 的 Bias/夏令时规则",
             "记录应用事件（最近运行/同步等），与所在 NK 写入时刻不必相同；秒级源只能给窗口，零值/缺失/不可解析不能排序"],
        ],
    ))
    out.append("")

    out.append("## 2. 可跑检查与夹具")
    out.append("")
    out.append("运行：")
    out.append("")
    out.append("```sh")
    out.append(".venv/bin/python time_evidence_check.py")
    out.append("# 或：.venv/bin/python -m pytest -q tests/test_time_evidence.py")
    out.append("# 也可对真实两份 hive 追加：.venv/bin/python time_evidence_check.py /path/SOFTWARE /path/SYSTEM")
    out.append("```")
    out.append("")
    out.append("检查用一个最小但结构真实的 hive 写入器（`time_evidence/hive_builder.py`）生成两份 regf 文件：")
    out.append(f"- `{Path(report['fixture_paths']['hive_a']).name}`：内部名 `{a['internal_name']}`，{a['file_size']} 字节；{a['counts']['keys']} 键 / {a['counts']['values']} 值；校验和={a['integrity']['checksum_valid']}，序号={a['integrity']['sequence1']}/{a['integrity']['sequence2']}，恢复状态={a['integrity']['recovery']}")
    out.append(f"- `{Path(report['fixture_paths']['hive_b']).name}`：内部名 `{b['internal_name']}`，{b['file_size']} 字节；{b['counts']['keys']} 键 / {b['counts']['values']} 值；校验和={b['integrity']['checksum_valid']}，序号={b['integrity']['sequence1']}/{b['integrity']['sequence2']}，恢复状态={b['integrity']['recovery']}")
    out.append("- 另生成 `fixture_dirty_sequence.hive`（序号不一致、校验和重算）与 `fixture_dirty_checksum.hive`（校验和破坏）两个完整性变体。")
    out.append("- 旁证使用仓库自带真实样本 `tests/reg_samples/issue22.hive`（含真实 Bias 与 16 字节 SYSTEMTIME）与 `testing/reg_samples/new_log_1/SYSTEM`（日志恢复状态）。")
    out.append("")

    out.append("### 2.1 原始计数与类型直方图")
    out.append("")
    out.append(_md_table(
        ["Hive", "键(NK)", "NK 时间字段", "值(VK)", "类型计数（python-registry `value_type_str`）", "完整性"],
        [
            [a["file_name"], a["counts"]["keys"], a["counts"]["nk_timestamp_fields"], a["counts"]["values"],
             json.dumps(a["type_counts"], ensure_ascii=False),
             f"cksum={a['integrity']['checksum_valid']} seq={a['integrity']['sequence_valid']} recovery={a['integrity']['recovery']}"],
            [b["file_name"], b["counts"]["keys"], b["counts"]["nk_timestamp_fields"], b["counts"]["values"],
             json.dumps(b["type_counts"], ensure_ascii=False),
             f"cksum={b['integrity']['checksum_valid']} seq={b['integrity']['sequence_valid']} recovery={b['integrity']['recovery']}"],
        ],
    ))
    out.append("")

    out.append("## 3. 同一秒内不同 FILETIME tick 的键（来源②）")
    out.append("")
    nk_rows = [r for r in rows if r["source_class"] == SOURCE_NK and r["hive_file"] == a["file_name"]
               and r["name"].startswith(r"SOFTWARE\TimeLab")]
    out.append(_md_table(
        ["键路径", "原始 tick", "精确 UTC（100ns）", "python-registry `.timestamp()`（naive, µs 舍入）", "资产秒显示(截断)", "秒四舍五入"],
        [[r["name"].replace("SOFTWARE\\TimeLab\\", ""), r["raw_value"], r["utc_exact"],
          r["python_registry_decoded"], r["utc_floor_display"],
          next(k["asset_display_round_half_even"] for k in a["keys"] if k["path"] == r["name"])]
         for r in nk_rows],
    ))
    out.append("")
    out.append("核对结论：`TickSameSecA < TickSameSecB < TickCarryEdge` 的原始 tick 严格递增且秒级显示同为 "
               "`2026-12-07 00:37:00 UTC`；`TickCarryEdge` 精确到 `00:37:00.9999999`，与 `TickNextSec`（`00:37:01.0000000`）"
               "仅差 **1 个 tick（100 ns）**。python-registry 的微秒 ROUND_HALF_EVEN 把 CarryEdge 舍入成 "
               "`2026-12-07 00:37:01`，与 NextSec 的库返回值完全相同——**排序必须回到原始 qword tick，不能用库 datetime 或秒显示**。")
    out.append("")

    out.append("## 4. 同显示秒、不同来源的应用设置时间（来源③）")
    out.append("")
    app_table_rows = []
    for r in report["app_time_evidence"]:
        instant = r.get("utc_exact_100ns") or r.get("utc_exact_1s") or r.get("utc_exact_ms")
        raw_value = r.get("raw_value", r.get("raw_value_hex"))
        app_table_rows.append([
            f'{r["hive_file"].replace("case_machine_", "").replace(".hive", "")} :: {r["name"]}',
            r["raw_type"], r["encoding"], raw_value,
            instant or "—", r["precision"], r["status"], r.get("asset_display") or "—",
        ])
    out.append(_md_table(
        ["值（hive::名称）", "磁盘类型", "来源编码/约定", "原始整数/hex", "换算后 UTC", "精度", "状态", "资产秒显示"],
        app_table_rows,
    ))
    out.append("")
    out.append("资产系统把以上 9 条可解码值都显示为 `2026-12-07 00:37:00`（UTC；本地视图为 `2026-12-07 08:37:00`），"
               "但它们来自 7 种编码（FILETIME-QWORD、FILETIME-BINARY、Unix 秒-DWORD、Unix 毫秒-QWORD、"
               "naive 本地字符串、带 Z 的 ISO 字符串、16 字节 SYSTEMTIME），精度从 100ns 到 1s 不等。"
               "类型字段只说明容器：同为 REG_QWORD，"
               "`TimeFiletimeQ` 是 1601 起 FILETIME，`TimeUnixMs` 是 1970 起毫秒，`LastSyncTime` 又是 FILETIME——"
               "**没有应用约定就不能跨来源排序**。本地字符串/SYSTEMTIME 的 UTC 换算使用 B 份 hive 中 "
               "`TimeZoneInformation\\Bias = -480` 的同机时区证据。")
    out.append("")

    out.append("## 5. 跨秒进位、缺失与真实零值：保留不同结论")
    out.append("")
    special = [
        ["跨秒进位", "TickCarryEdge", "tick=…9999999", "截断显示 00:37:00；四舍五入/库 µs 舍入显示 00:37:01", "同一原始记录的三种秒级结论并存，排序以 tick 为准"],
        ["跨秒边界", "TickNextSec", "tick=A0+10_000_000", "精确 00:37:01.0000000", "与 CarryEdge 相差 1 tick，tick 序明确"],
        ["真实零值(FILETIME)", "TimeZeroQ / TimeZeroBin / KeyZeroNKTime", "qword/字段=0 或 8×00", "1601-01-01T00:00:00Z", "状态 ZERO_EPOCH_PRESENT / ZERO_FIELD；是‘存在的零’，多为未设置哨兵"],
        ["真实零值(Unix)", "TimeZeroUnix", "DWORD=0", "1970-01-01T00:00:00Z", "与 FILETIME 零值纪元不同，不能混为一个日期"],
        ["值缺失", "A 份 AppSettings\\LastSyncTime", "VK 不存在", "无", "状态 ABSENT；B 份同名值存在且可解码"],
        ["时间类缺失", "SOFTWARE\\NoTimeEvidence", "仅有 Enabled=1(DWORD)", "无时间字节", "状态 NO_TIME_CLASS；该键没有任何时间证据"],
        ["存在但空数据", "TimeEmptyBin", "REG_BINARY raw_len=0", "无", "状态 EMPTY_DATA；记录在、数据空"],
        ["存在但不可解析", "TimeGarbage", 'REG_SZ "not-a-time"', "无", "状态 UNPARSEABLE_PRESENT；不能猜测为时间"],
        ["时区缺失风险", "本地时间字符串（若无机区证据）", "naive 本地墙钟", "无法唯一 UTC", "状态 TZ_UNKNOWN；需 TimeZoneInformation 或应用时区"],
    ]
    out.append(_md_table(["情形", "夹具对象", "原始证据", "解码/显示", "保留的结论"], special))
    out.append("")

    out.append("## 6. 完整性、日志与不能据此排序的场景")
    out.append("")
    out.append(_md_table(
        ["对象", "序号1/序号2", "校验和", "recovery_required()", "取证含义"],
        [
            ["case A (SOFTWARE)", f"{a['integrity']['sequence1']}/{a['integrity']['sequence2']}",
             a["integrity"]["checksum_valid"], str(a["integrity"]["recovery"]), "干净主文件，时间字段可直接使用"],
            ["case B (SYSTEM)", f"{b['integrity']['sequence1']}/{b['integrity']['sequence2']}",
             b["integrity"]["checksum_valid"], str(b["integrity"]["recovery"]), "干净主文件；同时提供机器时区"],
            ["dirty_sequence 变体", f"{report['analyses']['dirty_sequence']['integrity']['sequence1']}/{report['analyses']['dirty_sequence']['integrity']['sequence2']}",
             report["analyses"]["dirty_sequence"]["integrity"]["checksum_valid"],
             str(report["analyses"]["dirty_sequence"]["integrity"]["recovery"]),
             "校验和有效但序号不一致：更新中途状态，需日志恢复后再信时间"],
            ["dirty_checksum 变体", "1/1",
             report["analyses"]["dirty_checksum"]["integrity"]["checksum_valid"],
             str(report["analyses"]["dirty_checksum"]["integrity"]["recovery"]),
             "头校验和失效：块头本身不可信"],
            ["随仓 new_log_1/SYSTEM",
             f"{report['analyses']['shipped_log1']['integrity']['sequence1']}/{report['analyses']['shipped_log1']['integrity']['sequence2']}",
             report["analyses"]["shipped_log1"]["integrity"]["checksum_valid"],
             str(report["analyses"]["shipped_log1"]["integrity"]["recovery"]),
             "真实脏 hive：主文件落后于 LOG1/LOG2；`Registry(path)` 不自动回放，python-registry 另有 RegistryLog.recover_hive()"],
        ],
    ))
    out.append("")
    out.append("**不能直接按这些时间给写入排序的场景：**")
    out.append("")
    out.append("- 资产界面只到秒：同秒内的 NK tick 差异、应用亚秒时间被显示合并；必须取原始 qword tick 比较（本报告第 3 节）。")
    out.append("- 用块头时间（来源①）排序具体键：它是整个 hive 文件的最后刷写时间，一次任意键值提交都会推进，且两份 hive 各有独立块头。")
    out.append("- hive 处于脏关闭/事务日志未回放状态（序号不等、校验和异常、存在 `.LOG1/.LOG2`）：主文件里的 NK/块头时间可能是旧值或中途状态，需先做日志恢复。")
    out.append("- 机器时钟曾被手动调整、NTP 跳变或时区变更：FILETIME 虽以 UTC 存储，但记录的是当时系统时钟读数；时钟回拨会让 tick 序与真实先后相反（时区切换本身不影响 UTC FILETIME）。")
    out.append("- 应用值时间来源未知或编码混用：QWORD 可能是 FILETIME/Unix 秒/Unix 毫秒；字符串可能是本地时间且无时区；不同应用事件与注册表写入并不同刻。")
    out.append("- 本地时间字符串/SYSTEMTIME 缺少机区证据或涉及夏令时：无法唯一映射 UTC（本夹具靠同机 SYSTEM hive 的 Bias 闭环）。")
    out.append("- 零值/哨兵、空数据、值缺失、不可解析内容：分别是 ZERO_EPOCH_PRESENT / EMPTY_DATA / ABSENT / UNPARSEABLE，均不能当作真实事件时刻参与排序。")
    out.append("- 注册表虚拟化/重定向（UAC VirtualStore）、配置单元从别处迁移或备份恢复、工具直接改写 hive：相关写入可能不在被检查的两份文件中，或时间字段被人为改动。")
    out.append("- 跨 hive 比较来源③与来源②时精度不对称：秒级/毫秒级应用时间只能给出时间窗，窗口重叠时不能定先后；100ns 的 NK tick 也只在同一时钟域内可信。")
    out.append("")

    external_hives = report["analyses"].get("external_hives") or []
    if external_hives:
        out.append("## 7. 外部真实 hive 通用提取（命令行位置参数）")
        out.append("")
        out.append("对 `python time_evidence_check.py HIVE_A HIVE_B` 传入的真实 hive，检查器同样提取块头/NK 时间与全部值，"
                   "并对时间形态的值给出**候选编码**（范围/形状匹配，需结合应用约定确认，不能直接当结论）：")
        out.append("")
        ext_rows = []
        for ex in external_hives:
            candidate_values = []
            for v in ex["flat_values"]:
                cands = [c for c in (v.get("time_candidates") or [])
                         if c.get("encoding") != "candidate_scan_error"]
                if cands:
                    candidate_values.append(
                        f'{v["key_path"].split(chr(92))[-1]}::{v["name"]}({v["type_str"]})={",".join(c["encoding"] for c in cands)}'
                    )
            preview = candidate_values[:8]
            ext_rows.append([
                ex["file_name"], ex["hive_type"], ex["counts"]["keys"], ex["counts"]["values"],
                f'{ex["integrity"]["sequence1"]}/{ex["integrity"]["sequence2"]}',
                str(ex["integrity"]["recovery"]),
                f"{len(candidate_values)} 个值命中时间形态；例：" + "；".join(preview)
                + (" …" if len(candidate_values) > len(preview) else ""),
            ])
        out.append(_md_table(
            ["文件", "类型", "键", "值", "序号1/2", "recovery", "时间候选（原始证据见 JSON）"],
            ext_rows,
        ))
        out.append("")
        out.append("> 注意：若外部 hive 的 `recovery` 含 `True`（如随仓 `new_log_1/SYSTEM` 的 `[False, True]`），"
                   "未经日志恢复的块头/NK 时间不能用于最终排序。")
        out.append("")

    out.append(f"## {8 if external_hives else 7}. 自动核对结果")
    out.append("")
    out.append(_md_table(
        ["ID", "核对项", "结果", "证据明细"],
        [[c["id"], c["title"], "PASS" if c["passed"] else "FAIL", c["detail"]] for c in checks],
    ))
    out.append("")
    out.append("完整机器可读结果见 `time_evidence/output/time_evidence_report.json`（含每个键/值的原始 hex、类型与候选解码）。")
    out.append("")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Three-source registry time evidence check")
    parser.add_argument("--out", default=str(DEFAULT_OUT), help="输出目录（默认 time_evidence/output）")
    parser.add_argument("hives", nargs="*", help="可选：真实两份 hive 路径，追加通用提取")
    args = parser.parse_args(argv)

    report = build_and_check(args.out, external_hives=args.hives or None)
    md_path = Path(args.out) / REPORT_MD
    md_path.write_text(render_markdown(report), encoding="utf-8")

    print("=" * 72)
    print("Registry three-time-source evidence check")
    print(f"checks: {report['checks_passed_count']}/{report['checks_total']} passed -> "
          f"{'ALL PASS' if report['all_checks_passed'] else 'FAILURES'}")
    for c in report["checks"]:
        print(f"  [{'PASS' if c['passed'] else 'FAIL'}] {c['id']:<22} {c['title']}")
    print("-" * 72)
    print(f"JSON report: {Path(args.out) / REPORT_JSON}")
    print(f"Markdown report: {md_path}")
    print(f"Fixture hives: {report['fixture_paths']['hive_a']}")
    print(f"                {report['fixture_paths']['hive_b']}")
    return 0 if report["all_checks_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
