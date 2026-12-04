"""两份词表之间的映射差异计算与稳定变更 ID。"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from .model import KIND_LABEL, Vocab, canonical_json, short_id
from .vocab import build_surface_index

CHANGE_MAPPING_CHANGED = "mapping_changed"
CHANGE_ALIAS_REMOVED = "alias_removed"
CHANGE_SURFACE_ADDED = "surface_added"
CHANGE_UNCHANGED = "unchanged"


@dataclass(frozen=True)
class Change:
    change_id: str
    type: str
    surface: str
    surface_norm: str
    kind: str
    old_canonical: str | None
    new_canonical: str | None
    old_via: str | None
    new_via: str | None
    group_id: str | None
    group_title: str | None
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class VocabDiff:
    old_ref: str
    new_ref: str
    changes: list[Change] = field(default_factory=list)
    groups: list[dict[str, Any]] = field(default_factory=list)

    def by_surface(self) -> dict[str, Change]:
        return {c.surface_norm: c for c in self.changes if c.type != CHANGE_UNCHANGED}

    def by_id(self) -> dict[str, Change]:
        return {c.change_id: c for c in self.changes}

    def counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for change in self.changes:
            counts[change.type] = counts.get(change.type, 0) + 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "sbom-vocab-diff/1",
            "old_vocab": self.old_ref,
            "new_vocab": self.new_ref,
            "change_counts": self.counts(),
            "groups": self.groups,
            "changes": [c.to_dict() for c in self.changes],
        }


def _change_id(old_ref: str, new_ref: str, surface_norm: str, old_canonical: str | None,
               new_canonical: str | None) -> str:
    return short_id(
        "chg",
        {
            "old": old_ref,
            "new": new_ref,
            "surface": surface_norm,
            "old_canonical": old_canonical or "",
            "new_canonical": new_canonical or "",
        },
        length=12,
    )


def _group_id(old_ref: str, new_ref: str, kind: str, old_canonical: str,
              new_canonical: str) -> str:
    return short_id(
        "grp",
        {
            "old": old_ref,
            "new": new_ref,
            "kind": kind,
            "old_canonical": old_canonical,
            "new_canonical": new_canonical,
        },
        length=12,
    )


def compute_diff(old: Vocab, new: Vocab, include_unchanged: bool = False) -> VocabDiff:
    """比较表面 -> 规范符号映射。

    分类：
    - ``mapping_changed``：同一表面在两版都存在，但规范去向（或许可证/例外类别）变化；
    - ``alias_removed``：旧版注册的表面在新版完全消失（别名移除或条目删除）；
    - ``surface_added``：新版新增表面（新主键或新别名）；
    - ``unchanged``：映射一致（默认不输出，仅计数可选）。
    """
    old_index = build_surface_index(old)
    new_index = build_surface_index(new)

    changes: list[Change] = []
    group_members: dict[str, list[Change]] = {}
    group_meta: dict[str, dict[str, str]] = {}

    for surface_norm, old_hits in sorted(old_index.items()):
        old_hit = old_hits[0]
        new_hits = new_index.get(surface_norm)
        if not new_hits:
            change = Change(
                change_id=_change_id(old.ref, new.ref, surface_norm, old_hit.canonical, None),
                type=CHANGE_ALIAS_REMOVED,
                surface=old_hit.surface,
                surface_norm=surface_norm,
                kind=old_hit.kind,
                old_canonical=old_hit.canonical,
                new_canonical=None,
                old_via=old_hit.via,
                new_via=None,
                group_id=None,
                group_title=None,
                detail=(
                    f"{KIND_LABEL[old_hit.kind]}表面 {old_hit.surface!r} 在 {old.version} "
                    f"映射到 {old_hit.canonical}（{old_hit.via}），但在 {new.version} 中已不存在；"
                    "历史原文若使用该表面，需维护人核验。"
                ),
            )
            changes.append(change)
            continue

        new_hit = new_hits[0]
        same = (
            old_hit.canonical == new_hit.canonical
            and old_hit.kind == new_hit.kind
        )
        if same:
            if include_unchanged:
                changes.append(
                    Change(
                        change_id=_change_id(old.ref, new.ref, surface_norm,
                                             old_hit.canonical, new_hit.canonical),
                        type=CHANGE_UNCHANGED,
                        surface=old_hit.surface,
                        surface_norm=surface_norm,
                        kind=old_hit.kind,
                        old_canonical=old_hit.canonical,
                        new_canonical=new_hit.canonical,
                        old_via=old_hit.via,
                        new_via=new_hit.via,
                        group_id=None,
                        group_title=None,
                        detail="映射未变化。",
                    )
                )
            continue

        gid = _group_id(old.ref, new.ref, old_hit.kind, old_hit.canonical, new_hit.canonical)
        title = (
            f"{KIND_LABEL[old_hit.kind]}规范映射迁移：{old_hit.canonical} -> "
            f"{new_hit.canonical}"
        )
        change = Change(
            change_id=_change_id(old.ref, new.ref, surface_norm,
                                 old_hit.canonical, new_hit.canonical),
            type=CHANGE_MAPPING_CHANGED,
            surface=old_hit.surface,
            surface_norm=surface_norm,
            kind=old_hit.kind,
            old_canonical=old_hit.canonical,
            new_canonical=new_hit.canonical,
            old_via=old_hit.via,
            new_via=new_hit.via,
            group_id=gid,
            group_title=title,
            detail=(
                f"表面 {old_hit.surface!r} 在 {old.version} 映射到 "
                f"{old_hit.canonical}（{old_hit.via}），在 {new.version} 映射到 "
                f"{new_hit.canonical}（{new_hit.via}）；属于同一规范迁移组 {gid}，"
                "需维护人审批后决定历史清单采用新映射还是保留旧判断。"
            ),
        )
        changes.append(change)
        group_members.setdefault(gid, []).append(change)
        group_meta[gid] = {
            "group_id": gid,
            "title": title,
            "kind": old_hit.kind,
            "old_canonical": old_hit.canonical,
            "new_canonical": new_hit.canonical,
            "change_ids": [],
        }

    for surface_norm, new_hits in sorted(new_index.items()):
        if surface_norm in old_index:
            continue
        new_hit = new_hits[0]
        changes.append(
            Change(
                change_id=_change_id(old.ref, new.ref, surface_norm, None, new_hit.canonical),
                type=CHANGE_SURFACE_ADDED,
                surface=new_hit.surface,
                surface_norm=surface_norm,
                kind=new_hit.kind,
                old_canonical=None,
                new_canonical=new_hit.canonical,
                old_via=None,
                new_via=new_hit.via,
                group_id=None,
                group_title=None,
                detail=(
                    f"{KIND_LABEL[new_hit.kind]}表面 {new_hit.surface!r} 是 {new.version} "
                    f"新增的注册表面，指向 {new_hit.canonical}（{new_hit.via}）。"
                ),
            )
        )

    groups = []
    for gid, members in sorted(group_members.items()):
        meta = group_meta[gid]
        meta["change_ids"] = [m.change_id for m in sorted(members, key=lambda c: c.surface_norm)]
        meta["surfaces"] = [m.surface for m in sorted(members, key=lambda c: c.surface_norm)]
        groups.append(meta)

    changes.sort(key=lambda c: ({"mapping_changed": 0, "alias_removed": 1,
                                "surface_added": 2, "unchanged": 3}[c.type],
                               c.kind, c.surface_norm))
    return VocabDiff(old_ref=old.ref, new_ref=new.ref, changes=changes, groups=groups)


def diff_canonical_bytes(diff: VocabDiff) -> bytes:
    return canonical_json(diff.to_dict()).encode("utf-8")
