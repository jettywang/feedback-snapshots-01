"""发布复核管线的场景不变量测试。

覆盖任务的关键验收点：
- tinycss2 真实解析 @import 并保留行/列/规则路径/原文；
- 两个同名资料目录中逐字相同的导入文本，经各自母样式绑定到不同记录；
- catalog-alpha 的 2.1.0 新版本复核通过并出具回执；
- catalog-beta 同名资料仍 only 声明，绝不被串绑到 alpha 的批准内容；
- 缺件/未绑定/授权外导入只保留预览线索；
- 内容哈希漂移可被检出；
- declared -> approved 的资料升级转换；
- 回执台账、签名校验与 CLI 查询可用。
"""

from __future__ import annotations

import json
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path

from release_review.cli import main as cli_main
from release_review.css_imports import extract_imports
from release_review.pipeline import run_pipeline
from release_review.receipts import ReceiptStore, filter_receipts
from release_review.scenario import write_scenario

REPO_ROOT = Path(__file__).resolve().parents[1]
COMMITTED_SCENE = REPO_ROOT / "scenario"
CST = timezone(timedelta(hours=8))
FIXED_NOW = datetime(2026, 12, 8, 9, 0, 0, tzinfo=CST)


def run_scene(scene: Path, out: Path):
    return run_pipeline(scene, out, fresh=True, issued_at=FIXED_NOW)


def receipts_by_key(result) -> dict[tuple[str, str], dict]:
    index = {}
    for receipt in result.receipts:
        imp = receipt["import"]
        index[(imp["main_stylesheet"], imp["import_url"])] = receipt
    return index


def test_extract_imports_keeps_positions_and_nested_paths():
    css = (
        '@import "top.css";\n'
        "@media screen { @import \"nested.css\" print; }\n"
        "@import url(\"url-form.css\");\n"
    )
    occurrences = extract_imports(css, "site-synthetic.css")
    assert [o.import_url for o in occurrences] == ["top.css", "nested.css", "url-form.css"]

    nested = occurrences[1]
    assert nested.line == 2
    assert css.splitlines()[nested.line - 1][nested.column - 1] == "@"
    assert nested.rule_path == "rules[1].content[1]"
    assert nested.parent_chain == ["@media screen"]
    assert nested.prelude_suffix == "print"
    assert nested.rule_text == '@import "nested.css" print;'

    url_form = occurrences[2]
    assert url_form.url_syntax == "url"
    assert url_form.url_line == 3
    assert url_form.rule_text == '@import url("url-form.css");'


def test_committed_scene_positions_point_at_real_at_sign():
    for main_path in sorted((COMMITTED_SCENE / "site_styles").glob("*.css")):
        text = main_path.read_text(encoding="utf-8")
        main_rel = main_path.relative_to(COMMITTED_SCENE).as_posix()
        for occ in extract_imports(text, main_rel):
            line = text.splitlines()[occ.line - 1]
            assert line[occ.column - 1] == "@"
            assert occ.rule_text in text
            assert occ.rule_text.startswith("@import")
            assert occ.occurrence_id.startswith("IMP-")


def test_same_text_imports_bind_to_different_named_records(tmp_path):
    result = run_scene(COMMITTED_SCENE, tmp_path / "out")
    by_key = receipts_by_key(result)

    home = by_key[("site_styles/home.css", "tokens.css")]
    campaign = by_key[("site_styles/campaign.css", "tokens.css")]

    assert home["verdict"] == "verified_approved"
    assert home["binding"]["record_id"] == "MAT-TOKENS-ALPHA"
    assert home["confirmed_material"]["local_path"] == "materials/catalog-alpha/tokens.css"
    assert home["confirmed_material"]["version"] == "2.1.0"
    alpha_bytes = (COMMITTED_SCENE / "materials/catalog-alpha/tokens.css").read_bytes()
    import hashlib

    assert home["confirmed_material"]["sha256"] == hashlib.sha256(alpha_bytes).hexdigest()
    assert home["confirmed_material"]["approval_status"] == "approved_release"

    assert campaign["verdict"] == "declared_only"
    assert campaign["binding"]["binding_id"] == "BND-CAMPAIGN-BETA-TOKENS"
    assert campaign["binding"]["record_id"] == "MAT-TOKENS-BETA"
    assert campaign["confirmed_material"] is None
    assert campaign["material_check"]["resolved_path"] == "materials/catalog-beta/tokens.css"
    beta_bytes = (COMMITTED_SCENE / "materials/catalog-beta/tokens.css").read_bytes()
    assert campaign["material_check"]["actual_sha256"] == hashlib.sha256(beta_bytes).hexdigest()
    assert campaign["material_record"]["approval_status"] == "declaration_only"

    # 关键反例：beta 回执的任何结构化字段与完整 JSON 都不得出现 alpha 记录/哈希/路径。
    campaign_blob = json.dumps(campaign, ensure_ascii=False)
    assert "MAT-TOKENS-ALPHA" not in campaign_blob
    assert home["confirmed_material"]["sha256"] not in campaign_blob
    assert "materials/catalog-alpha/tokens.css" not in campaign_blob

    assert result.summary["cross_binding_guard_ok"] is True
    same_group = result.summary["same_name_import_occurrences"]["tokens.css"]
    assert {item["record_id"] for item in same_group} == {
        "MAT-TOKENS-ALPHA", "MAT-TOKENS-BETA"
    }
    assert {item["verdict"] for item in same_group} == {
        "verified_approved", "declared_only"
    }


def test_missing_widget_import_keeps_preview_clues_only(tmp_path):
    result = run_scene(COMMITTED_SCENE, tmp_path / "out")
    receipt = receipts_by_key(result)[("site_styles/legacy.css", "widget-kit.css")]
    assert receipt["verdict"] == "missing_material"
    assert receipt["confirmed_material"] is None
    assert receipt["material_check"]["exists"] is False
    assert receipt["material_check"]["resolved_path"] == "materials/catalog-alpha/widget-kit.css"
    assert not (COMMITTED_SCENE / "materials/catalog-alpha/widget-kit.css").exists()

    clue_kinds = {clue["kind"] for clue in receipt["preview_clues"]}
    assert {"rule_position", "binding", "manifest_record_declaration",
            "material_unavailable", "declared_preview_clue"} <= clue_kinds
    position_clue = next(c for c in receipt["preview_clues"] if c["kind"] == "rule_position")
    assert position_clue["source_line"] == 8 and position_clue["source_column"] == 1
    assert position_clue["rule_text"] == '@import "widget-kit.css";'
    # 缺材料时不得伪造任何文件内容指纹。
    assert receipt["material_check"]["actual_sha256"] is None


def test_unbound_and_out_of_scope_imports_are_preview_only(tmp_path):
    result = run_scene(COMMITTED_SCENE, tmp_path / "out")
    by_key = receipts_by_key(result)

    mystery = by_key[("site_styles/unregistered-page.css", "mystery-kit.css")]
    assert mystery["verdict"] == "unbound_import"
    assert mystery["binding"] is None
    assert mystery["confirmed_material"] is None
    assert any(c["kind"] == "no_binding" for c in mystery["preview_clues"])

    extras = by_key[("site_styles/legacy.css", "site-extras.css")]
    assert extras["verdict"] == "binding_target_mismatch"
    assert extras["confirmed_material"] is None
    mismatch_clue = next(c for c in extras["preview_clues"]
                         if c["kind"] == "import_spec_not_authorized")
    assert mismatch_clue["authorized_import_specs"] == ["widget-kit.css"]


def test_hash_drift_is_rejected_not_path_bound(tmp_path):
    drifted_scene = tmp_path / "drift-scene"
    shutil.copytree(COMMITTED_SCENE, drifted_scene)
    alpha_file = drifted_scene / "materials/catalog-alpha/tokens.css"
    alpha_file.write_text(alpha_file.read_text(encoding="utf-8") + "\n/* 事后改动 */\n",
                          encoding="utf-8")

    result = run_scene(drifted_scene, tmp_path / "out-drift")
    home = receipts_by_key(result)[("site_styles/home.css", "tokens.css")]
    assert home["verdict"] == "content_drift"
    assert home["confirmed_material"] is None
    assert home["material_check"]["sha_match"] is False
    assert home["material_check"]["actual_sha256"] != home["material_check"]["manifest_sha256"]


def test_promote_alpha_to_approved_new_version_leaves_beta_declared(tmp_path):
    scene = tmp_path / "transition-scene"

    write_scenario(scene, state="declared")
    first = run_pipeline(scene, tmp_path / "out-declared", fresh=True, issued_at=FIXED_NOW)
    first_by_key = receipts_by_key(first)
    alpha_before = first_by_key[("site_styles/home.css", "tokens.css")]
    beta_before = first_by_key[("site_styles/campaign.css", "tokens.css")]
    assert alpha_before["verdict"] == "declared_only"
    assert alpha_before["material_record"]["version"] == "1.0.0-declared"
    assert alpha_before["binding"]["record_id"] == "MAT-TOKENS-ALPHA"
    assert beta_before["verdict"] == "declared_only"
    assert beta_before["binding"]["record_id"] == "MAT-TOKENS-BETA"

    # 把 catalog-alpha 的同名资料换成获准发布的新版本（清单与哈希同步更新）。
    write_scenario(scene, state="approved")
    alpha_css = (scene / "materials/catalog-alpha/tokens.css").read_text(encoding="utf-8")
    assert "2.1.0" in alpha_css and "approved-for-release" in alpha_css

    second = run_pipeline(scene, tmp_path / "out-approved", fresh=True, issued_at=FIXED_NOW)
    second_by_key = receipts_by_key(second)
    alpha_after = second_by_key[("site_styles/home.css", "tokens.css")]
    beta_after = second_by_key[("site_styles/campaign.css", "tokens.css")]

    assert alpha_after["verdict"] == "verified_approved"
    assert alpha_after["confirmed_material"]["version"] == "2.1.0"
    assert alpha_after["confirmed_material"]["local_path"] == "materials/catalog-alpha/tokens.css"
    assert beta_after["verdict"] == "declared_only"
    assert beta_after["confirmed_material"] is None
    assert beta_after["material_check"]["resolved_path"] == "materials/catalog-beta/tokens.css"


def test_ledger_files_signatures_and_filters(tmp_path):
    out = tmp_path / "out"
    result = run_scene(COMMITTED_SCENE, out)
    store = ReceiptStore(out)
    ledger = store.read_ledger()
    assert len(ledger) == len(result.receipts) == 5
    for receipt in ledger:
        assert (store.receipts_dir / f"{receipt['receipt_id']}.json").is_file()
        assert receipt["signature"]["algorithm"] == "HMAC-SHA256"
    ok, messages = store.verify()
    assert ok, messages

    alpha_hits = filter_receipts(ledger, record="MAT-TOKENS-ALPHA")
    assert len(alpha_hits) == 1
    assert alpha_hits[0]["verdict"] == "verified_approved"

    campaign_hits = filter_receipts(ledger, main="campaign.css")
    assert len(campaign_hits) == 1
    assert campaign_hits[0]["verdict"] == "declared_only"

    verified = filter_receipts(ledger, verdict="verified_approved")
    assert len(verified) == 1
    assert verified[0]["confirmed_material"]["record_id"] == "MAT-TOKENS-ALPHA"


def test_cli_query_and_verify_end_to_end(tmp_path, capsys):
    out = tmp_path / "cli-out"
    run_scene(COMMITTED_SCENE, out)

    rc = cli_main(["query", "--out", str(out), "--record", "MAT-TOKENS-ALPHA"])
    assert rc == 0
    captured = capsys.readouterr()
    assert "MAT-TOKENS-ALPHA" in captured.out
    assert "catalog-alpha/tokens.css" in captured.out

    rc = cli_main(["verify-ledger", "--out", str(out)])
    assert rc == 0
    assert "校验通过" in capsys.readouterr().out

    ledger = ReceiptStore(out).read_ledger()
    alpha_id = next(r["receipt_id"] for r in ledger if r["verdict"] == "verified_approved")
    rc = cli_main(["query", "--out", str(out), "--receipt", alpha_id])
    assert rc == 0
    detail = json.loads(capsys.readouterr().out)
    assert detail["receipt_id"] == alpha_id
    assert detail["confirmed_material"]["version"] == "2.1.0"


def test_audit_summary_separates_reviewed_from_name_only(tmp_path):
    result = run_scene(COMMITTED_SCENE, tmp_path / "out")
    summary = result.summary
    assert summary["total_imports"] == 5
    assert len(summary["reviewed_imports"]) == 1
    reviewed = summary["reviewed_imports"][0]
    assert reviewed["import_url"] == "tokens.css"
    assert reviewed["material"]["record_id"] == "MAT-TOKENS-ALPHA"
    assert reviewed["material"]["local_path"] == "materials/catalog-alpha/tokens.css"

    name_only = summary["name_only_or_preview_imports"]
    assert {item["verdict"] for item in name_only} == {
        "declared_only", "missing_material", "unbound_import", "binding_target_mismatch"
    }
    campaign = next(item for item in name_only
                    if item["main_stylesheet"] == "site_styles/campaign.css")
    assert campaign["binding_record_id"] == "MAT-TOKENS-BETA"
    assert campaign["bound_local_path"] == "materials/catalog-beta/tokens.css"

    audit = json.loads((tmp_path / "out" / "audit-result.json").read_text(encoding="utf-8"))
    assert audit["reviewed_imports"][0]["material"]["version"] == "2.1.0"
    assert len(audit["name_only_or_preview_imports"]) == 4


def test_cli_query_missing_ledger_returns_error(tmp_path, capsys):
    rc = cli_main(["query", "--out", str(tmp_path / "never"), "--json"])
    assert rc == 1
    assert "台账为空或不存在" in capsys.readouterr().err
