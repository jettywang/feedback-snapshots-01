"""构造任务场景：两个本地样式目录中的同名共享资料 + 主样式 + 本地清单。

目录布局（``scenario/`` 由本模块确定性生成，也可用
``python -m release_review.scenario`` 重建）::

    scenario/
      registry/materials-manifest.json     # 团队本地清单：记录身份、哈希、批准状态、主样式绑定
      site_styles/home.css                 # 主样式 A：@import "tokens.css" → 绑定 catalog-alpha
      site_styles/campaign.css             # 主样式 B：同一导入文本 → 绑定 catalog-beta
      site_styles/legacy.css               # 主样式 C：缺件导入 + 授权范围外导入
      site_styles/unregistered-page.css    # 主样式 D：清单中无任何绑定（未授权导入）
      materials/catalog-alpha/tokens.css   # 同名资料①：state=approved 时为获准发布的新版本 2.1.0
      materials/catalog-alpha/APPROVAL-RECORD.json
      materials/catalog-beta/tokens.css    # 同名资料②：始终只有声明 1.0.0-declared
      materials/catalog-beta/DECLARATION-RECORD.json

``state='declared'`` 时 catalog-alpha 的同名资料也还是旧声明稿，用于演示
“把其中一份改成获准发布的新版本，另一份仍只记录声明”的状态转换。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
from pathlib import Path
from typing import Any

from . import TASK_ID

SCENARIO_DIRNAME = "scenario"
MANIFEST_REL = Path("registry/materials-manifest.json")

ALPHA_CATALOG = "materials/catalog-alpha"
BETA_CATALOG = "materials/catalog-beta"

ALPHA_TOKENS_APPROVED = """\
/*
 * 团队共享资料 team-tokens —— 同名文件 tokens.css（目录 catalog-alpha）
 * 登记记录：MAT-TOKENS-ALPHA
 * 版本：2.1.0（获准发布的新版本，取代 1.0.0-declared 旧声明稿）
 * 批准：团队样式审核委员会 2026-12-01，见 APPROVAL-RECORD.json
 * 本文件字节 sha256 已登记于 registry/materials-manifest.json，
 * 任何改动都会使清单哈希校验失败，必须重新复核。
 */
:root {
  --tt-color-primary: #1d4ed8;
  --tt-color-primary-strong: #1e40af;
  --tt-color-accent: #0ea5e9;
  --tt-color-surface: #f8fafc;
  --tt-radius-sm: 6px;
  --tt-radius-md: 12px;
  --tt-space-2: 8px;
  --tt-space-4: 16px;
  --tt-space-6: 24px;
  --tt-font-family: "Inter", "PingFang SC", "Microsoft YaHei", sans-serif;
  --tt-shadow-card: 0 8px 24px rgba(15, 23, 42, 0.12);
}

.tt-approved-marker::before {
  content: "catalog-alpha tokens v2.1.0 approved-for-release";
}
"""

ALPHA_TOKENS_DECLARED = """\
/*
 * 团队共享资料 team-tokens —— 同名文件 tokens.css（目录 catalog-alpha）
 * 登记记录：MAT-TOKENS-ALPHA
 * 版本：1.0.0-declared（旧声明稿，尚未获准发布）
 * 状态：declaration_only —— 仅团队登记了名称与声明值，未完成本地批准复核。
 */
:root {
  --tt-color-primary: #2563eb;
  --tt-radius-md: 8px;
  --tt-space-4: 16px;
}
"""

BETA_TOKENS_DECLARED = """\
/*
 * 团队共享资料 team-tokens —— 与 catalog-alpha 同名的 tokens.css
 * 登记记录：MAT-TOKENS-BETA（目录 catalog-beta）
 * 版本：1.0.0-declared
 * 状态：仍只记录声明（declaration_only），未用本地批准资料复核，
 *       不得作为发布依据；即使 catalog-alpha 的同名文件已获批准，
 *       本目录这份也不会因此被报告为已复核。
 * 声明片段：主色 #7c3aed；圆角 6px（beta 活动组 2026-11-20 登记）。
 */
:root {
  --tt-color-primary: #7c3aed; /* DECLARED ONLY - NOT APPROVED */
  --tt-radius-md: 6px;
  --tt-space-4: 12px;
}
"""

HOME_CSS = """\
/*
 * 站点主样式：官网首页（发布后台解析入口之一）
 * 引用授权：BND-HOME-ALPHA-TOKENS -> MAT-TOKENS-ALPHA
 * 本主样式只允许引用 catalog-alpha 登记的 tokens.css 记录；
 * catalog-beta 下存在同名文件，但不在本主样式的绑定范围内。
 */
@charset "UTF-8";

@import "tokens.css";

.home-hero {
  color: var(--tt-color-primary);
  border-radius: var(--tt-radius-md);
  font-family: var(--tt-font-family);
}
"""

CAMPAIGN_CSS = """\
/*
 * 站点主样式：活动落地页（发布后台解析入口之一）
 * 引用授权：BND-CAMPAIGN-BETA-TOKENS -> MAT-TOKENS-BETA
 * 与 home.css 的导入文本逐字相同（同为 @import "tokens.css";），
 * 但母样式绑定的是另一个本地目录的同名记录，复核结论必须不同。
 */
@import "tokens.css";

.campaign-banner {
  color: var(--tt-color-primary);
  border-radius: var(--tt-radius-md);
}
"""

LEGACY_CSS = """\
/*
 * 站点主样式：旧版活动页（计划下线）
 * 绑定 BND-LEGACY-WIDGET -> MAT-WIDGET-GAMMA：
 *   widget-kit.css 只有登记声明，catalog-alpha 目录下没有实际文件。
 * 下面另一条 @import "site-extras.css"; 未在本地清单登记任何绑定，
 * 审核时只能保留名字与规则位置等预览线索。
 */
@import "widget-kit.css";

.legacy-panel {
  border: 1px solid #d0d7de;
  padding: var(--tt-space-4, 16px);
}

@import "site-extras.css";
"""

UNREGISTERED_CSS = """\
/*
 * 站点主样式：临时活动页（发布后台自动发现）
 * 该主样式没有在本地清单 bindings 中登记任何引用授权；
 * 其中的导入只能被看到名字与规则位置，审核结论为未绑定、仅预览线索。
 */
@import "mystery-kit.css";
"""


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _write_json(path: Path, payload: dict[str, Any]) -> None:
    _write_text(path, json.dumps(payload, ensure_ascii=False, indent=2) + "\n")


def repo_root() -> Path:
    return Path(__file__).resolve().parents[1]


def write_scenario(scene_root: str | Path, state: str = "approved") -> Path:
    """生成（或重建）完整场景目录。

    ``state`` 为 ``approved`` 时 catalog-alpha 的同名资料是获准发布的
    2.1.0 新版本；为 ``declared`` 时它仍是 1.0.0 声明稿。catalog-beta
    在两种状态下都只记录声明。
    """
    if state not in ("approved", "declared"):
        raise ValueError(f"未知场景状态: {state!r}（支持 approved / declared）")
    root = Path(scene_root)
    for managed in ("site_styles", "materials", "registry"):
        target = root / managed
        if target.exists():
            shutil.rmtree(target)

    _write_text(root / "site_styles/home.css", HOME_CSS)
    _write_text(root / "site_styles/campaign.css", CAMPAIGN_CSS)
    _write_text(root / "site_styles/legacy.css", LEGACY_CSS)
    _write_text(root / "site_styles/unregistered-page.css", UNREGISTERED_CSS)

    alpha_name = "tokens.css"
    beta_name = "tokens.css"
    alpha_path = root / ALPHA_CATALOG / alpha_name
    beta_path = root / BETA_CATALOG / beta_name

    if state == "approved":
        alpha_css = ALPHA_TOKENS_APPROVED
        alpha_version = "2.1.0"
        alpha_status = "approved_release"
    else:
        alpha_css = ALPHA_TOKENS_DECLARED
        alpha_version = "1.0.0-declared"
        alpha_status = "declaration_only"
    beta_css = BETA_TOKENS_DECLARED
    _write_text(alpha_path, alpha_css)
    _write_text(beta_path, beta_css)

    alpha_bytes = alpha_css.encode("utf-8")
    beta_bytes = beta_css.encode("utf-8")
    alpha_sha = _sha256(alpha_bytes)
    beta_sha = _sha256(beta_bytes)

    if state == "approved":
        _write_json(
            root / ALPHA_CATALOG / "APPROVAL-RECORD.json",
            {
                "record_id": "MAT-TOKENS-ALPHA",
                "approval_id": "APR-20261201-ALPHA-TOKENS-210",
                "decision": "approved_for_release",
                "material_name": "tokens.css",
                "catalog_id": "catalog-alpha",
                "version": alpha_version,
                "reviewed_content_sha256": alpha_sha,
                "approved_by": "团队样式审核委员会（style-review-board）",
                "approvers": ["林岚（样式治理）", "周珩（发布安全）"],
                "approved_at": "2026-12-01T10:30:00+08:00",
                "conditions": [
                    "仅清单中绑定该记录的主样式可以引用",
                    "材料内容或哈希变化后必须重新复核",
                ],
                "scope_note": (
                    "本批准只覆盖 catalog-alpha/tokens.css 2.1.0；"
                    "catalog-beta 下同名文件仍为声明稿，不在批准范围内。"
                ),
            },
        )
    else:
        _write_json(
            root / ALPHA_CATALOG / "DECLARATION-RECORD.json",
            {
                "record_id": "MAT-TOKENS-ALPHA",
                "declaration_id": "DEC-20261118-ALPHA-TOKENS-100",
                "decision": "declaration_only",
                "material_name": "tokens.css",
                "catalog_id": "catalog-alpha",
                "version": alpha_version,
                "declared_content_sha256": alpha_sha,
                "declared_by": "设计基础组",
                "declared_at": "2026-11-18T09:00:00+08:00",
                "status_note": "旧声明稿，尚未提交批准复核。",
            },
        )

    _write_json(
        root / BETA_CATALOG / "DECLARATION-RECORD.json",
        {
            "record_id": "MAT-TOKENS-BETA",
            "declaration_id": "DEC-20261120-BETA-TOKENS",
            "decision": "declaration_only",
            "material_name": "tokens.css",
            "catalog_id": "catalog-beta",
            "version": "1.0.0-declared",
            "declared_content_sha256": beta_sha,
            "declared_by": "beta 活动组（team-beta）",
            "declared_at": "2026-11-20T16:00:00+08:00",
            "status_note": (
                "仅登记资料名称与声明内容；未经过本地批准资料复核，"
                "不产生已复核回执。"
            ),
            "preview_clue": "--tt-color-primary: #7c3aed; --tt-radius-md: 6px",
        },
    )

    alpha_record: dict[str, Any] = {
        "record_id": "MAT-TOKENS-ALPHA",
        "registered_name": "团队共享设计令牌（同名资料 tokens.css）",
        "import_name": "tokens.css",
        "catalog_id": "catalog-alpha",
        "catalog_dir": ALPHA_CATALOG,
        "local_path": f"{ALPHA_CATALOG}/tokens.css",
        "version": alpha_version,
        "content_sha256": alpha_sha,
        "size_bytes": len(alpha_bytes),
        "approval_status": alpha_status,
    }
    if state == "approved":
        alpha_record["approval"] = {
            "decision": "approved_for_release",
            "approved_by": "团队样式审核委员会（style-review-board）",
            "approved_at": "2026-12-01T10:30:00+08:00",
            "approval_record": f"{ALPHA_CATALOG}/APPROVAL-RECORD.json",
            "release_note": "获准发布的新版本 2.1.0，替换旧声明稿。",
        }
    else:
        alpha_record["declaration"] = {
            "declared_by": "设计基础组",
            "declared_at": "2026-11-18T09:00:00+08:00",
            "declaration_record": f"{ALPHA_CATALOG}/DECLARATION-RECORD.json",
            "note": "仅登记声明，尚未批准。",
            "declared_preview": "--tt-color-primary: #2563eb; --tt-radius-md: 8px",
        }

    manifest: dict[str, Any] = {
        "schema": "local-materials-manifest/1",
        "task_id": TASK_ID,
        "title": "发布后台·团队共享资料本地清单与主样式引用绑定",
        "path_convention": "所有路径相对于场景根目录；绑定按主样式与导入名精确授权，禁止按文件名全局匹配同名资料。",
        "checksum_algorithm": "sha256",
        "same_name_guard": (
            "materials/catalog-alpha/tokens.css 与 materials/catalog-beta/tokens.css "
            "同名但属于不同记录；每条导入必须经由其母样式的绑定选择记录，"
            "再用清单哈希确认实际内容，字符串路径/文件名不是批准依据。"
        ),
        "records": [
            alpha_record,
            {
                "record_id": "MAT-TOKENS-BETA",
                "registered_name": "团队共享设计令牌（同名资料 tokens.css）",
                "import_name": "tokens.css",
                "catalog_id": "catalog-beta",
                "catalog_dir": BETA_CATALOG,
                "local_path": f"{BETA_CATALOG}/tokens.css",
                "version": "1.0.0-declared",
                "content_sha256": beta_sha,
                "size_bytes": len(beta_bytes),
                "approval_status": "declaration_only",
                "declaration": {
                    "declared_by": "beta 活动组（team-beta）",
                    "declared_at": "2026-11-20T16:00:00+08:00",
                    "declaration_record": f"{BETA_CATALOG}/DECLARATION-RECORD.json",
                    "note": "仍只记录了声明，未用本地批准资料复核。",
                    "declared_preview": "--tt-color-primary: #7c3aed; --tt-radius-md: 6px",
                },
            },
            {
                "record_id": "MAT-WIDGET-GAMMA",
                "registered_name": "旧版组件包 widget-kit",
                "import_name": "widget-kit.css",
                "catalog_id": "catalog-alpha",
                "catalog_dir": ALPHA_CATALOG,
                "local_path": f"{ALPHA_CATALOG}/widget-kit.css",
                "version": "0.9.0-declared",
                "content_sha256": None,
                "size_bytes": None,
                "approval_status": "declaration_only",
                "material_delivered": False,
                "declaration": {
                    "declared_by": "旧版活动组",
                    "declared_at": "2026-10-12T11:00:00+08:00",
                    "note": "登记了资料名与用途说明，本地目录中没有实际材料文件。",
                    "declared_preview": "widget-kit：按钮、卡片与面板基础样式（登记时仅附名称和用途）。",
                },
            },
        ],
        "bindings": [
            {
                "binding_id": "BND-HOME-ALPHA-TOKENS",
                "main_stylesheet": "site_styles/home.css",
                "import_spec": "tokens.css",
                "record_id": "MAT-TOKENS-ALPHA",
                "scope_note": "首页主样式只允许引用 catalog-alpha 的 tokens 记录。",
            },
            {
                "binding_id": "BND-CAMPAIGN-BETA-TOKENS",
                "main_stylesheet": "site_styles/campaign.css",
                "import_spec": "tokens.css",
                "record_id": "MAT-TOKENS-BETA",
                "scope_note": "活动页主样式只允许引用 catalog-beta 的同名 tokens 记录。",
            },
            {
                "binding_id": "BND-LEGACY-WIDGET",
                "main_stylesheet": "site_styles/legacy.css",
                "import_spec": "widget-kit.css",
                "record_id": "MAT-WIDGET-GAMMA",
                "scope_note": "旧版页面对 widget-kit 的引用仅有登记记录、本地缺件。",
            },
        ],
    }
    _write_json(root / MANIFEST_REL, manifest)
    return root


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="生成样式发布复核场景（两个同名资料目录 + 本地清单 + 主样式）"
    )
    parser.add_argument("--scene", default=str(repo_root() / SCENARIO_DIRNAME),
                        help="场景根目录（默认仓库内 scenario/）")
    parser.add_argument("--state", choices=["approved", "declared"], default="approved",
                        help="catalog-alpha 同名资料的状态：approved=获准新版本（默认），declared=旧声明稿")
    args = parser.parse_args(argv)
    root = write_scenario(args.scene, state=args.state)
    manifest_path = root / MANIFEST_REL
    print(f"场景已生成: {root}（alpha 状态={args.state}）")
    print(f"本地清单: {manifest_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
