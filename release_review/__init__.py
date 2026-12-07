"""发布后台样式导入复核工具。

以 tinycss2 真实解析站点主样式中的 ``@import`` 规则，保留每条导入在原
样式表中的规则位置；再依据团队本地清单（``materials-manifest.json``）的
「主样式 → 材料记录」绑定与内容哈希，把导入判定为：

* ``verified_approved`` —— 已绑定到本地获准发布的真实材料并复核通过；
* ``declared_only`` —— 同名资料只登记了声明，未获批准，只保留名字与预览线索；
* ``missing_material`` —— 清单有记录但本地缺件，只保留预览线索；
* ``content_drift`` —— 本地实际内容与清单登记哈希不一致；
* ``unbound_import`` / ``binding_target_mismatch`` —— 没有授权绑定。

每次判定都会写入带 HMAC 自检签名的复核回执，发布人可按主样式、记录或
回执编号查询「这次确认的到底是哪一份本地材料」。

完整场景与用法见仓库根目录 ``REVIEW_DELIVERY.md`` 与
``release_review/README.md``。
"""

__version__ = "1.0.0"

TASK_ID = "FB-20261208-WORK-58633"

VERDICT_LABELS_ZH = {
    "verified_approved": "已用本地批准资料复核",
    "declared_only": "仅登记声明（只看过名字）",
    "missing_material": "缺材料（仅保留预览线索）",
    "content_drift": "内容与清单哈希不符",
    "unbound_import": "无清单绑定（仅预览线索）",
    "binding_target_mismatch": "导入文本不在该主样式授权范围内",
    "unparseable_import": "导入规则无法解析",
}

VERDICT_ICONS = {
    "verified_approved": "✅",
    "declared_only": "⚠️",
    "missing_material": "🔍",
    "content_drift": "⛔",
    "unbound_import": "❔",
    "binding_target_mismatch": "❔",
    "unparseable_import": "❓",
}
