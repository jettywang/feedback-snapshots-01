#!/usr/bin/env bash
# 发布人查询演示：每次确认了哪份本地材料，都可以按记录/主样式/判定/回执号追溯。
set -euo pipefail
cd "$(dirname "$0")/.."
PY=".venv/bin/python"; [[ -x "$PY" ]] || PY="$(command -v python3)"

echo "===== 1) 查批准记录 MAT-TOKENS-ALPHA 的确认回执 ====="
"$PY" -m release_review query --out out --record MAT-TOKENS-ALPHA

echo
echo "===== 2) 查活动页 campaign.css 的导入复核结论（同名 beta 记录） ====="
"$PY" -m release_review query --out out --main campaign.css

echo
echo "===== 3) 查所有缺材料/仅预览线索的回执 ====="
"$PY" -m release_review query --out out --verdict missing_material
"$PY" -m release_review query --out out --verdict unbound_import

echo
echo "===== 4) 按回执编号查看 alpha 已复核回执的完整内容 ====="
ALPHA_ID=$("$PY" - <<'PYIN'
import json
for line in open('out/ledger/receipts.jsonl', encoding='utf-8'):
    r = json.loads(line)
    if r['verdict'] == 'verified_approved':
        print(r['receipt_id'])
        break
PYIN
)
echo "回执编号: $ALPHA_ID"
"$PY" -m release_review query --out out --receipt "$ALPHA_ID"

echo
echo "===== 5) 台账签名与一致性校验 ====="
"$PY" -m release_review verify-ledger --out out
