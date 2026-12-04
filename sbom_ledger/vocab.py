"""词表加载、表面索引与 license-expression Licensing 构造。"""

from __future__ import annotations

import json
from pathlib import Path

from license_expression import LicenseSymbol, Licensing

from .model import EXCEPTION, LICENSE, SurfaceHit, Vocab, VocabEntry, normalize_surface


def load_vocab(path: str | Path) -> Vocab:
    path = Path(path)
    data = json.loads(path.read_text(encoding="utf-8"))
    licenses = [VocabEntry.from_dict(LICENSE, item) for item in data.get("licenses", [])]
    exceptions = [VocabEntry.from_dict(EXCEPTION, item) for item in data.get("exceptions", [])]
    return Vocab(
        vocab_id=str(data["vocab_id"]),
        version=str(data["version"]),
        released=str(data.get("released", "")),
        path=path.resolve(),
        licenses=licenses,
        exceptions=exceptions,
        maintainer=str(data.get("maintainer", "")),
        description=str(data.get("description", "")),
        raw=data,
    )


def build_surface_index(vocab: Vocab) -> dict[str, list[SurfaceHit]]:
    """表面文本（小写折叠） -> 命中列表。

    正常词表内表面唯一；若同一表面被多个符号注册，保留全部命中以便上层判定歧义。
    """
    index: dict[str, list[SurfaceHit]] = {}
    for entry in vocab.entries():
        for surface, via in entry.surfaces():
            key = normalize_surface(surface)
            index.setdefault(key, []).append(
                SurfaceHit(
                    surface=" ".join(surface.split()),
                    surface_norm=key,
                    kind=entry.kind,
                    canonical=entry.key,
                    via=via,
                )
            )
    return index


def primary_hit(index: dict[str, list[SurfaceHit]], surface: str) -> SurfaceHit | None:
    hits = index.get(normalize_surface(surface))
    if not hits:
        return None
    # 同一表面重复注册时优先规范主键自身，其次取第一条（词表校验应已阻止冲突）。
    for hit in hits:
        if hit.via == "key":
            return hit
    return hits[0]


def build_licensing(vocab: Vocab) -> Licensing:
    """用词表构造真正参与解析的 license-expression Licensing。

    每个规范符号携带其全部别名；分词器会把主键与别名一并装入 Aho-Corasick 自动机，
    这与 ``Vocab.registry_records()`` 指纹覆盖的集合一致。
    """
    symbols: list[LicenseSymbol] = []
    for entry in vocab.entries():
        symbols.append(
            LicenseSymbol(
                key=entry.key,
                aliases=list(entry.aliases),
                is_deprecated=entry.deprecated,
                is_exception=entry.kind == EXCEPTION,
            )
        )
    return Licensing(symbols, quiet=True)


def build_overlay_licensing(base: Vocab, extra_aliases: dict[str, list[str]]) -> Licensing:
    """在当前词表基础上构造审批覆盖层。

    ``extra_aliases`` 以规范键为目标，把已移除的历史表面作为经审批的遗留别名注入，
    用于 ``legacy_bridge`` 审批后的可重做解析。
    """
    symbols: list[LicenseSymbol] = []
    for entry in base.entries():
        aliases = list(entry.aliases)
        for surface in extra_aliases.get(entry.key, []):
            if normalize_surface(surface) not in {normalize_surface(a) for a in aliases}:
                aliases.append(surface)
        symbols.append(
            LicenseSymbol(
                key=entry.key,
                aliases=aliases,
                is_deprecated=entry.deprecated,
                is_exception=entry.kind == EXCEPTION,
            )
        )
    return Licensing(symbols, quiet=True)
