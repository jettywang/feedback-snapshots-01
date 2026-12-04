"""用两份词表对历史清单做真实解析、映射对账与审批应用。"""

from __future__ import annotations

import importlib.metadata
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from license_expression import ExpressionError, ExpressionParseError, Keyword, LicenseSymbol

from .approvals import ApprovalIndex, LEGACY_BRIDGE, MAPPING_APPROVAL
from .diff import (
    CHANGE_ALIAS_REMOVED,
    CHANGE_MAPPING_CHANGED,
    VocabDiff,
    compute_diff,
)
from . import REPORT_SCHEMA
from .model import Vocab, display_path, normalize_surface, sha256_file
from .vocab import build_licensing, build_overlay_licensing, primary_hit

try:  # 记录实际参与解析的库版本，便于跨环境复现
    LE_VERSION = importlib.metadata.version("license-expression")
except importlib.metadata.PackageNotFoundError:  # pragma: no cover
    LE_VERSION = "unknown"


def engine_info() -> dict[str, str]:
    """记录实际执行解析的 license-expression 来源（发行版版本/模块路径/git 提交）。"""
    import license_expression

    info: dict[str, str] = {
        "package": "license-expression",
        "distribution_version": LE_VERSION,
        "module_file": license_expression.__file__,
    }
    try:
        import subprocess

        repo_root = Path(license_expression.__file__).parents[2]
        head = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=5,
        )
        if head.returncode == 0:
            info["git_commit"] = head.stdout.strip()
    except Exception:
        pass
    return info


@dataclass
class ParseResult:
    vocab_ref: str
    symbol_set_id: str
    parse_ok: bool
    rendered: str | None
    unknown_keys: list[str]
    error: dict[str, Any] | None
    leaves: list[dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        return {
            "vocab_ref": self.vocab_ref,
            "symbol_set_id": self.symbol_set_id,
            "license_expression_version": LE_VERSION,
            "parse_ok": self.parse_ok,
            "rendered": self.rendered,
            "unknown_keys": self.unknown_keys,
            "error": self.error,
            "leaf_tokens": self.leaves,
        }


def parse_with_vocab(licensing: Any, vocab: Vocab, raw: str) -> ParseResult:
    """调用 license-expression 真实解析，并采集逐表面的解析证据。"""
    error: dict[str, Any] | None = None
    rendered: str | None = None
    unknown_keys: list[str] = []
    parse_ok = True

    try:
        parsed = licensing.parse(raw)
        if parsed is not None:
            rendered = parsed.render("{symbol.key}")
            unknown_keys = list(licensing.unknown_license_keys(parsed))
    except ExpressionParseError as exc:
        parse_ok = False
        error = {
            "code": getattr(exc, "error_code", "ExpressionParseError"),
            "type": type(exc).__name__,
            "message": str(exc),
            "token_string": getattr(exc, "token_string", None),
            "position": getattr(exc, "position", None),
        }
    except ExpressionError as exc:
        parse_ok = False
        error = {"code": "ExpressionError", "type": type(exc).__name__, "message": str(exc)}

    leaves: list[dict[str, Any]] = []
    try:
        tokenizer = licensing.get_advanced_tokenizer()
        for token in tokenizer.tokenize(raw):
            value = token.value
            if isinstance(value, LicenseSymbol):
                leaves.append(
                    {
                        "surface": token.string,
                        "start": token.start,
                        "end": token.end,
                        "resolution": value.key,
                        "kind": "exception" if value.is_exception else "license",
                        "registered": True,
                    }
                )
            elif isinstance(value, Keyword):
                leaves.append(
                    {
                        "surface": token.string,
                        "start": token.start,
                        "end": token.end,
                        "resolution": None,
                        "kind": "keyword",
                        "registered": True,
                    }
                )
            else:
                leaves.append(
                    {
                        "surface": token.string,
                        "start": token.start,
                        "end": token.end,
                        "resolution": None,
                        "kind": "unmatched",
                        "registered": False,
                    }
                )
    except Exception as exc:  # 证据采集不应掩盖主解析结果
        leaves.append({"evidence_error": f"{type(exc).__name__}: {exc}"})

    return ParseResult(
        vocab_ref=vocab.ref,
        symbol_set_id=vocab.symbol_set_id(),
        parse_ok=parse_ok,
        rendered=rendered,
        unknown_keys=unknown_keys,
        error=error,
        leaves=leaves,
    )


def _review_item(code: str, severity: str, message: str, **extra: Any) -> dict[str, Any]:
    item = {"code": code, "severity": severity, "message": message}
    item.update(extra)
    return item


def analyze_record(
    record: dict[str, Any],
    old_vocab: Vocab,
    new_vocab: Vocab,
    old_licensing: Any,
    new_licensing: Any,
    diff: VocabDiff,
    approval_index: ApprovalIndex,
) -> dict[str, Any]:
    raw = str(record["raw_expression"])
    record_id = str(record["record_id"])

    historical = parse_with_vocab(old_licensing, old_vocab, raw)
    current = parse_with_vocab(new_licensing, new_vocab, raw)

    from .vocab import build_surface_index

    old_surface_index = build_surface_index(old_vocab)
    new_surface_index = build_surface_index(new_vocab)
    changes_by_surface = diff.by_surface()

    # 历史解析中每个被识别的符号表面，构成该记录“真正参与解析”的出现集合。
    occurrences: list[dict[str, Any]] = []
    review_diffs: list[dict[str, Any]] = []
    applied_approvals: list[dict[str, Any]] = []
    bridge_extras: dict[str, list[str]] = {}
    bridged_norms: set[str] = set()
    governance_modes: list[str] = []

    hist_symbols: list[dict[str, str]] = []
    cur_symbols: list[dict[str, str]] = []
    for leaf in historical.leaves:
        if leaf.get("kind") not in ("license", "exception"):
            continue
        surface = leaf["surface"]
        norm = normalize_surface(surface)
        old_hit = primary_hit(old_surface_index, surface)
        new_hit = primary_hit(new_surface_index, surface)
        change = changes_by_surface.get(norm)

        if change is None:
            classification = "unchanged" if new_hit is not None and (
                new_hit.canonical == (old_hit.canonical if old_hit else leaf["resolution"])
                and new_hit.kind == leaf["kind"]
            ) else "unconfirmed"
        else:
            classification = change.type

        occurrence = {
            "surface": surface,
            "position": [leaf.get("start"), leaf.get("end")],
            "kind": leaf["kind"],
            "historical": {
                "canonical": old_hit.canonical if old_hit else leaf["resolution"],
                "via": old_hit.via if old_hit else "unknown-token",
                "symbol_set_id": old_vocab.symbol_set_id(),
            },
            "current": (
                {
                    "canonical": new_hit.canonical,
                    "via": new_hit.via,
                    "symbol_set_id": new_vocab.symbol_set_id(),
                }
                if new_hit
                else None
            ),
            "classification": classification,
            "change_id": change.change_id if change else None,
            "group_id": change.group_id if change else None,
        }
        occurrences.append(occurrence)
        hist_symbols.append({"kind": leaf["kind"], "canonical": occurrence["historical"]["canonical"]})
        if new_hit:
            cur_symbols.append({"kind": new_hit.kind, "canonical": new_hit.canonical})

        if classification == CHANGE_MAPPING_CHANGED and change is not None:
            decision = approval_index.mapping_by_group.get(change.group_id or "")
            if decision is None:
                decision = approval_index.mapping_by_change.get(change.change_id)
            if decision is None:
                review_diffs.append(
                    _review_item(
                        "MAPPING_CHANGED_UNAPPROVED",
                        "verify",
                        f"表面 {surface!r} 的映射在词表升级中由 "
                        f"{change.old_canonical} 变为 {change.new_canonical}，但台账中没有维护人审批。",
                        record_id=record_id,
                        surface=surface,
                        kind=change.kind,
                        change_id=change.change_id,
                        group_id=change.group_id,
                        historical_canonical=change.old_canonical,
                        current_canonical=change.new_canonical,
                        expected_action="维护人对变更组审批 adopt_target 或 pin_source 后重跑 resolve",
                    )
                )
            else:
                applied_approvals.append(
                    {
                        "decision_id": decision["decision_id"],
                        "record_type": decision["record_type"],
                        "decision": decision["decision"],
                        "approver": decision["approver"],
                        "rationale": decision["rationale"],
                        "decided_at": decision.get("decided_at"),
                        "group_id": decision.get("group_id"),
                        "change_id": change.change_id,
                        "surface": surface,
                    }
                )
                if decision["decision"] == "adopt_target":
                    governance_modes.append("adopt_current_mapping")
                elif decision["decision"] == "pin_source":
                    governance_modes.append("pin_historical_mapping")
                    review_diffs.append(
                        _review_item(
                            "MAPPING_PINNED_HISTORICAL",
                            "info",
                            f"维护人 {decision['approver']} 审批决定对历史记录保留旧映射 "
                            f"{change.old_canonical}（决策 {decision['decision_id']}），"
                            "当前词表的新映射不覆盖该历史判断。",
                            record_id=record_id,
                            surface=surface,
                            change_id=change.change_id,
                            decision_id=decision["decision_id"],
                        )
                    )

        elif classification == CHANGE_ALIAS_REMOVED and change is not None:
            bridge = approval_index.bridge_by_surface.get(norm)
            if bridge is not None:
                target = bridge["target_canonical"]
                bridge_extras.setdefault(target, []).append(surface)
                bridged_norms.add(norm)
                applied_approvals.append(
                    {
                        "decision_id": bridge["decision_id"],
                        "record_type": LEGACY_BRIDGE,
                        "decision": "legacy_bridge",
                        "approver": bridge["approver"],
                        "rationale": bridge["rationale"],
                        "decided_at": bridge.get("decided_at"),
                        "surface": surface,
                        "target_canonical": target,
                    }
                )
                governance_modes.append("approved_legacy_bridge")
            else:
                review_diffs.append(
                    _review_item(
                        "ALIAS_REMOVED",
                        "verify",
                        f"别名/表面 {surface!r} 在 {new_vocab.version} 中已移除或无法确认："
                        f"历史上它解析为 {change.old_canonical}（{old_vocab.version}）。"
                        "保留原文不改写，需维护人核验后决定是补审批桥接还是更正清单。",
                        record_id=record_id,
                        surface=surface,
                        kind=change.kind,
                        change_id=change.change_id,
                        historical_canonical=change.old_canonical,
                        historical_via=change.old_via,
                        vocab_from=old_vocab.ref,
                        vocab_to=new_vocab.ref,
                        expected_action="核验上游词表/组件真实许可证；必要时录入 legacy_bridge 审批",
                    )
                )

    # 库层面的未知符号与解析错误作为独立证据进入核验队列；
    # 已由 legacy_bridge 审批覆盖的表面以覆盖层重解析结果为准，不再重复报未知。
    for unknown in current.unknown_keys:
        if normalize_surface(unknown) in bridged_norms:
            continue
        if not any(d.get("surface") == unknown and d["code"] == "ALIAS_REMOVED" for d in review_diffs):
            review_diffs.append(
                _review_item(
                    "UNKNOWN_SYMBOL_IN_CURRENT_VOCAB",
                    "verify",
                    f"当前词表 {new_vocab.ref} 解析时存在未知符号 {unknown!r}。",
                    record_id=record_id,
                    unknown_key=unknown,
                    vocab_ref=new_vocab.ref,
                )
            )
    if current.error is not None:
        review_diffs.append(
            _review_item(
                "CURRENT_PARSE_ERROR",
                "verify",
                f"当前词表解析失败：{current.error['type']}: {current.error['message']}",
                record_id=record_id,
                parse_error=current.error,
            )
        )
    if historical.error is not None:
        review_diffs.append(
            _review_item(
                "HISTORICAL_PARSE_ERROR",
                "error",
                f"历史词表 {old_vocab.ref} 无法解析该原文：{historical.error['message']}",
                record_id=record_id,
                parse_error=historical.error,
            )
        )

    stored = record.get("stored_normalized")
    stored_reproduced = bool(historical.parse_ok and historical.rendered == stored)
    if stored is not None and not stored_reproduced:
        review_diffs.append(
            _review_item(
                "HISTORICAL_REPLAY_MISMATCH",
                "error",
                f"用绑定词表 {old_vocab.ref} 重放得到 {historical.rendered!r}，"
                f"与清单留存的规范化判断 {stored!r} 不一致。",
                record_id=record_id,
                stored_normalized=stored,
                replay_rendered=historical.rendered,
            )
        )

    # 经 legacy_bridge 审批的表面需要用覆盖层词表再做一次真实解析。
    bridge_reparse: dict[str, Any] | None = None
    bridge_sanctioned: str | None = None
    if bridge_extras:
        overlay_vocab = new_vocab  # 指纹主体仍是当前词表，覆盖层别名单独留痕
        overlay_licensing = build_overlay_licensing(overlay_vocab, bridge_extras)
        overlay_result = parse_with_vocab(overlay_licensing, new_vocab, raw)
        bridge_reparse = {
            "extra_aliases": bridge_extras,
            "parse_ok": overlay_result.parse_ok,
            "rendered": overlay_result.rendered,
            "unknown_keys": overlay_result.unknown_keys,
            "error": overlay_result.error,
        }
        if overlay_result.parse_ok and not overlay_result.unknown_keys:
            bridge_sanctioned = overlay_result.rendered

    has_error = any(d["severity"] == "error" for d in review_diffs)
    has_verify = any(d["severity"] == "verify" for d in review_diffs)
    if has_error:
        status = "historical_unreproducible"
    elif has_verify:
        status = "needs_verification"
    elif applied_approvals:
        status = "resolved_with_approval"
    elif current.parse_ok and not current.unknown_keys:
        status = "resolved"
    else:
        status = "needs_verification"

    # 只有不存在未闭环核验项时才给出“审批治理后的采信渲染”：
    # 桥接审批用覆盖层重解析结果；pin_source 保留历史重放判断；其余采用当前词表直解析。
    sanctioned_rendered: str | None = None
    if status in ("resolved", "resolved_with_approval"):
        if any(m == "pin_historical_mapping" for m in governance_modes):
            sanctioned_rendered = historical.rendered
        elif bridge_sanctioned is not None:
            sanctioned_rendered = bridge_sanctioned
        elif current.parse_ok:
            sanctioned_rendered = current.rendered

    return {
        "record_id": record_id,
        "component": record.get("component"),
        "raw_expression": raw,
        "original_note": record.get("original_note", ""),
        "stored_normalized": stored,
        "historical_replay": {
            **historical.to_dict(),
            "stored_normalized_reproduced": stored_reproduced,
            "effective_symbols": hist_symbols,
        },
        "current_reparse": {
            **current.to_dict(),
            "effective_symbols": cur_symbols,
        },
        "occurrences": occurrences,
        "applied_approvals": applied_approvals,
        "bridge_reparse": bridge_reparse,
        "sanctioned_rendered": sanctioned_rendered,
        "review_diffs": review_diffs,
        "status": status,
        "symbol_sets_used": {
            "historical": old_vocab.symbol_set_id(),
            "current": new_vocab.symbol_set_id(),
        },
    }


def build_report(
    *,
    inventory_path: str | Path,
    inventory: dict[str, Any],
    old_vocab: Vocab,
    new_vocab: Vocab,
    ledger_path: str | Path | None,
    ledger_records: list[dict[str, Any]],
    diff: VocabDiff | None = None,
) -> dict[str, Any]:
    diff = diff or compute_diff(old_vocab, new_vocab)
    approval_index = ApprovalIndex.build(ledger_records)
    ledger_issues = []
    if ledger_records:
        from .approvals import verify_ledger

        ledger_issues = verify_ledger(ledger_records, diff, new_vocab=new_vocab)

    old_licensing = build_licensing(old_vocab)
    new_licensing = build_licensing(new_vocab)

    records_out = [
        analyze_record(
            record,
            old_vocab,
            new_vocab,
            old_licensing,
            new_licensing,
            diff,
            approval_index,
        )
        for record in inventory["records"]
    ]

    status_counts: dict[str, int] = {}
    review_count = 0
    for rec in records_out:
        status_counts[rec["status"]] = status_counts.get(rec["status"], 0) + 1
        review_count += len(rec["review_diffs"])

    ledger_sha = None
    if ledger_path is not None and Path(ledger_path).exists():
        from .approvals import ledger_sha256

        ledger_sha = ledger_sha256(ledger_path)

    return {
        "schema": REPORT_SCHEMA,
        "engine": engine_info(),
        "inventory": {
            "inventory_id": inventory.get("inventory_id"),
            "path": display_path(inventory_path),
            "sha256": sha256_file(inventory_path),
            "pinned_vocab": inventory.get("pinned_vocab"),
            "record_count": len(inventory["records"]),
        },
        "vocabularies": {
            "historical": old_vocab.manifest(),
            "current": new_vocab.manifest(),
        },
        "approval_ledger": {
            "path": display_path(ledger_path) if ledger_path else None,
            "sha256": ledger_sha,
            "decision_count": len(ledger_records),
            "decision_ids": [r["decision_id"] for r in ledger_records],
            "verification_issues": ledger_issues,
        },
        "mapping_diff": diff.to_dict(),
        "records": records_out,
        "summary": {
            "record_count": len(records_out),
            "status_counts": status_counts,
            "review_diff_count": review_count,
            "ledger_issue_count": len(ledger_issues),
            "symbol_sets": {
                "historical": old_vocab.symbol_set_id(),
                "current": new_vocab.symbol_set_id(),
            },
        },
    }


def build_parse_transcript(
    inventory: dict[str, Any], old_vocab: Vocab, new_vocab: Vocab
) -> str:
    """生成三条表达式 × 两份词表的真实解析记录（纯文本证据）。"""
    lines: list[str] = []
    lines.append("license-expression 实际解析记录（合成表达式 × 两份小词表）")
    engine = engine_info()
    lines.append(
        f"license-expression: 发行版 {engine['distribution_version']}；"
        f"源码 {engine['module_file']}"
        + (f"；git {engine['git_commit'][:12]}" if engine.get("git_commit") else "")
    )
    lines.append(
        f"词表 A（历史）: {old_vocab.ref}  symbol_set={old_vocab.symbol_set_id()}  "
        f"文件 sha256={old_vocab.content_sha256()[:16]}…"
    )
    lines.append(
        f"词表 B（当前）: {new_vocab.ref}  symbol_set={new_vocab.symbol_set_id()}  "
        f"文件 sha256={new_vocab.content_sha256()[:16]}…"
    )
    lines.append("=" * 78)

    for record in inventory["records"]:
        raw = record["raw_expression"]
        lines.append(f"\n[{record['record_id']}] {record.get('component', '')}")
        lines.append(f"原文（逐字保留）: {raw}")
        lines.append(f"清单留存规范化 : {record.get('stored_normalized')}")
        for label, vocab in (("A 历史词表", old_vocab), ("B 当前词表", new_vocab)):
            licensing = build_licensing(vocab)
            result = parse_with_vocab(licensing, vocab, raw)
            lines.append(f"  -- {label} {vocab.ref} / {vocab.symbol_set_id()} --")
            for leaf in result.leaves:
                if "evidence_error" in leaf:
                    lines.append(f"     证据错误: {leaf['evidence_error']}")
                    continue
                if leaf["kind"] == "keyword":
                    lines.append(f"     运算符 {leaf['surface']!r}")
                else:
                    lines.append(
                        f"     表面 {leaf['surface']!r:>28} -> "
                        f"{leaf.get('resolution')} "
                        f"({leaf['kind']}, registered={leaf['registered']})"
                    )
            if result.parse_ok:
                lines.append(f"     解析渲染: {result.rendered}")
                lines.append(f"     未知符号: {result.unknown_keys or '无'}")
            else:
                lines.append(f"     解析失败: {result.error}")
        lines.append("-" * 78)
    return "\n".join(lines) + "\n"
