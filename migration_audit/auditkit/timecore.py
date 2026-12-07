"""独立时间计算核心。

本模块刻意不导入 XlsxWriter：Excel 序列与本地日期/时区之间的换算在这里用
Python 标准库（datetime / zoneinfo）重新实现，作为迁移核对中的“独立时间计算”。

两套 Excel 日期纪元（对现代日期的有效锚点）：
- 1900 系统：序列 n 对应 ``date(1899, 12, 30) + n 天``。Excel 虚构了 1900-02-29
  闰日，因此对 1900-03-01 及以后的日期，该锚点公式与 Excel 显示一致
  （2024-01-01 => 45292）。
- 1904 系统：序列 0 对应 ``date(1904, 01, 01)``（2024-01-01 => 43830）。
同一表面时间在两套纪元中的序列差恒为 1462 天（本场景全部落在现代日期范围）。
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from typing import Any, Optional

try:  # Python 3.9+ 标准库；本机为 3.12，系统 tzdata 可用
    from zoneinfo import ZoneInfo
except ImportError:  # pragma: no cover
    ZoneInfo = None  # type: ignore[assignment]

EPOCH_1900_ANCHOR = date(1899, 12, 30)
EPOCH_1904_ANCHOR = date(1904, 1, 1)
# 同一表面时间：serial_1900 - serial_1904 = 1462 天。
SERIAL_EPOCH_DELTA_DAYS = (EPOCH_1904_ANCHOR - EPOCH_1900_ANCHOR).days
# 兼容旧引用（锚点相减的原始符号，值为 -1462）。
EPOCH_OFFSET_DAYS = (EPOCH_1900_ANCHOR - EPOCH_1904_ANCHOR).days


class MissingTimezoneEvidence(Exception):
    """记录没有可靠的地区/偏移时区来源，禁止猜测保留结论。"""


@dataclass(frozen=True)
class ResolvedTime:
    """表面时间结合批准证据后解析出的时间事实。"""

    surface_naive: datetime
    basis_type: str
    region: Optional[str]
    offset_minutes: Optional[int]
    instant_utc: datetime
    local_datetime: datetime
    local_date: date
    offset_text: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "surface": self.surface_naive.isoformat(sep=" "),
            "basis_type": self.basis_type,
            "region": self.region,
            "offset_minutes": self.offset_minutes,
            "offset_text": self.offset_text,
            "instant_utc": self.instant_utc.isoformat(),
            "local_datetime": self.local_datetime.isoformat(sep=" "),
            "local_date": self.local_date.isoformat(),
        }


def epoch_anchor(epoch: int) -> date:
    if epoch == 1900:
        return EPOCH_1900_ANCHOR
    if epoch == 1904:
        return EPOCH_1904_ANCHOR
    raise ValueError(f"不支持的工作簿纪元: {epoch!r}（只支持 1900 / 1904）")


def serial_to_naive(serial: float, epoch: int) -> datetime:
    """把从 xlsx XML 读回的原始序列独立解码为无时区表面 datetime。"""
    if serial is None or (isinstance(serial, float) and math.isnan(serial)):
        raise ValueError("空序列无法解码")
    anchor = epoch_anchor(epoch)
    whole_days = int(math.floor(serial + 1e-12))
    fraction = serial - whole_days
    base_day = anchor + timedelta(days=whole_days)
    return datetime.combine(base_day, datetime.min.time()) + timedelta(
        days=fraction
    )


def naive_to_serial(surface: datetime, epoch: int) -> float:
    """把无时区表面 datetime 独立编码为 Excel 序列（与 XlsxWriter 产物对账用）。"""
    anchor = epoch_anchor(epoch)
    if surface.tzinfo is not None:
        raise ValueError("纪元编码只接受无时区表面时间；时区绑定在证据层处理")
    day_count = surface.date().toordinal() - anchor.toordinal()
    day_fraction = (
        surface.hour * 3600
        + surface.minute * 60
        + surface.second
        + surface.microsecond / 1_000_000
    ) / 86_400
    return float(day_count) + day_fraction


def round_to_second(value: datetime) -> datetime:
    """把浮点往返误差造成的微秒噪声四舍五入到秒，仅用于展示。"""
    if value.microsecond >= 500_000:
        value += timedelta(seconds=1)
    return value.replace(microsecond=0)


def parse_iso_naive(text: str) -> datetime:
    """解析输入中的 ``YYYY-MM-DDTHH:MM:SS`` 表面时间（不带时区）。"""
    parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    if parsed.tzinfo is not None:
        raise ValueError(f"此处需要无时区表面时间: {text}")
    return parsed


def parse_utc(text: str) -> datetime:
    """解析规范 UTC 瞬间（允许结尾 Z），返回 aware UTC datetime。"""
    parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _tzinfo_for_evidence(evidence: dict[str, Any]) -> tuple[Any, str]:
    """按批准证据构造时区对象与偏移说明；依据不足时抛 MissingTimezoneEvidence。"""
    basis = evidence.get("basis_type")
    if basis == "NONE" or evidence.get("status") == "MISSING_SOURCE":
        raise MissingTimezoneEvidence(
            f"证据 {evidence.get('evidence_id')} 没有可靠的地区或偏移来源"
        )
    if basis == "FIXED_OFFSET":
        minutes = evidence.get("offset_minutes_at_event")
        if minutes is None:
            raise MissingTimezoneEvidence(
                f"偏移证据 {evidence.get('evidence_id')} 缺少 offset_minutes_at_event"
            )
        tz = timezone(timedelta(minutes=int(minutes)))
        sign = "+" if minutes >= 0 else "-"
        abs_minutes = abs(int(minutes))
        text = f"UTC{sign}{abs_minutes // 60:02d}:{abs_minutes % 60:02d}"
        hint = evidence.get("region_hint")
        if hint:
            text = f"{text}（偏移证据；地区提示 {hint}，不单独作为裁决依据）"
        return tz, text
    if basis == "IANA_REGION":
        region = evidence.get("region")
        if not region or ZoneInfo is None:
            raise MissingTimezoneEvidence(
                f"地区证据 {evidence.get('evidence_id')} 缺少可用 IANA 时区 {region!r}"
            )
        tz = ZoneInfo(region)
        return tz, f"IANA {region}"
    raise MissingTimezoneEvidence(
        f"证据 {evidence.get('evidence_id')} 的 basis_type={basis!r} 不可用"
    )


def surface_to_resolved(
    surface_naive: datetime, evidence: dict[str, Any]
) -> ResolvedTime:
    """把工作簿中保存的表面时间按批准证据解释为唯一时刻与本地日期。

    对 IANA 地区的回拨歧义，证据中的 ``fold`` 用于选择第一次/第二次出现；
    本场景的回拨两行使用显式 FIXED_OFFSET，因此序列相同也能落到两个时刻。
    """
    tz, offset_text = _tzinfo_for_evidence(evidence)
    fold = int(evidence.get("fold") or 0)
    aware_surface = surface_naive.replace(tzinfo=tz, fold=fold)
    instant_utc = aware_surface.astimezone(timezone.utc)
    local = instant_utc.astimezone(tz)
    offset = local.utcoffset() or timedelta(0)
    offset_minutes = int(offset.total_seconds() // 60)
    return ResolvedTime(
        surface_naive=surface_naive,
        basis_type=evidence.get("basis_type", "UNKNOWN"),
        region=evidence.get("region") or evidence.get("region_hint"),
        offset_minutes=offset_minutes,
        instant_utc=instant_utc,
        local_datetime=local,
        local_date=local.date(),
        offset_text=offset_text,
    )


def resolve_utc_stripped(surface_naive: datetime, evidence: dict[str, Any]) -> ResolvedTime:
    """旧表谱系 utc_stripped：序列表面是被剥离时区的 UTC 墙钟分量。

    先把表面当作 UTC 瞬间，再按批准的地区/偏移证据换算业务本地日期。
    """
    tz, offset_text = _tzinfo_for_evidence(evidence)
    instant_utc = surface_naive.replace(tzinfo=timezone.utc)
    local = instant_utc.astimezone(tz)
    offset = local.utcoffset() or timedelta(0)
    offset_minutes = int(offset.total_seconds() // 60)
    return ResolvedTime(
        surface_naive=surface_naive,
        basis_type=evidence.get("basis_type", "UNKNOWN"),
        region=evidence.get("region") or evidence.get("region_hint"),
        offset_minutes=offset_minutes,
        instant_utc=instant_utc,
        local_datetime=local,
        local_date=local.date(),
        offset_text=offset_text + "（旧序列按 UTC 分量解释）",
    )


def instant_to_approved_surface(
    instant_utc: datetime, evidence: dict[str, Any]
) -> datetime:
    """从规范 UTC 瞬间按批准证据反推应写入新表的业务本地表面时间（naive）。"""
    tz, _ = _tzinfo_for_evidence(evidence)
    if instant_utc.tzinfo is None:
        instant_utc = instant_utc.replace(tzinfo=timezone.utc)
    local = instant_utc.astimezone(tz)
    return local.replace(tzinfo=None)


def add_years_inclusive_end(local_day: date, years: int) -> date:
    """本地事件日期加整数年；处理 2 月 29 日（落到 2 月 28 日）。"""
    try:
        return local_day.replace(year=local_day.year + years)
    except ValueError:
        return local_day.replace(year=local_day.year + years, day=28)


def retention_decision(
    as_of: date, local_day: Optional[date], retention_years: int
) -> tuple[str, Optional[date]]:
    """返回 (决定, 保留至日期)。local_day 为 None 表示依据不足。"""
    if local_day is None:
        return "HOLD_FOR_AUDIT", None
    until = add_years_inclusive_end(local_day, retention_years)
    return ("RETAIN" if as_of <= until else "DISPOSE_ELIGIBLE"), until


def decision_label(decision: str) -> str:
    return {
        "RETAIN": "保留（未过边界）",
        "DISPOSE_ELIGIBLE": "到期可处置",
        "HOLD_FOR_AUDIT": "依据不足·留内审核对",
    }.get(decision, decision)
