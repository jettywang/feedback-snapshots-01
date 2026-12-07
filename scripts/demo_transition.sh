#!/usr/bin/env bash
# 演示任务核心剧情：两个目录的同名资料最初都只是声明；
# 把 catalog-alpha 的同名资料换成获准发布的 2.1.0 新版本后，
# catalog-beta 的同名资料仍只能判定为“仅声明/只看过名字”。
set -euo pipefail
cd "$(dirname "$0")/.."
PY=".venv/bin/python"; [[ -x "$PY" ]] || PY="$(command -v python3)"
WORK="${TMPDIR:-/tmp}/release-review-transition-58633"
rm -rf "$WORK"; mkdir -p "$WORK"

echo "############ 阶段 A：两份同名资料都还是声明 ############"
"$PY" -m release_review.scenario --scene "$WORK/scene" --state declared
"$PY" -m release_review run --scene "$WORK/scene" --out "$WORK/out-declared" --fresh >/dev/null
echo "--- 阶段 A：alpha 记录查询（此时应为 declaration_only）---"
"$PY" -m release_review query --out "$WORK/out-declared" --record MAT-TOKENS-ALPHA
"$PY" - <<'PYIN'
import json
from pathlib import Path
work = Path(__import__('os').environ.get('TMPDIR', '/tmp')) / 'release-review-transition-58633'
rows = [json.loads(line) for line in (work/'out-declared/ledger/receipts.jsonl').read_text(encoding='utf-8').splitlines()]
for r in rows:
    if r['import']['import_url'] == 'tokens.css':
        print(f"[阶段A] {r['import']['main_stylesheet']} -> {r['binding']['record_id']} "
              f"{r['material_record']['version']} status={r['material_record']['approval_status']} verdict={r['verdict']}")
PYIN

echo
echo "############ 阶段 B：catalog-alpha/tokens.css 改为获准发布的 2.1.0 新版本 ############"
"$PY" -m release_review.scenario --scene "$WORK/scene" --state approved
"$PY" -m release_review run --scene "$WORK/scene" --out "$WORK/out-approved" --fresh
"$PY" -m release_review verify-ledger --out "$WORK/out-approved"
"$PY" - <<'PYIN'
import json, os
from pathlib import Path
work = Path(os.environ.get('TMPDIR', '/tmp')) / 'release-review-transition-58633'
rows = [json.loads(line) for line in (work/'out-approved/ledger/receipts.jsonl').read_text(encoding='utf-8').splitlines()]
for r in rows:
    if r['import']['import_url'] == 'tokens.css':
        cm = r.get('confirmed_material')
        confirmed = f"{cm['local_path']} @ {cm['version']} sha={cm['sha256'][:16]}" if cm else 'None（仅预览线索）'
        print(f"[阶段B] {r['import']['main_stylesheet']} ({r['import']['line']}:{r['import']['column']}) "
              f"-> {r['binding']['record_id']} verdict={r['verdict']}")
        print(f"        确认材料: {confirmed}")
assert any(r['verdict']=='verified_approved' and r['confirmed_material']['record_id']=='MAT-TOKENS-ALPHA' for r in rows)
beta = next(r for r in rows if r['binding']['record_id']=='MAT-TOKENS-BETA')
assert beta['verdict']=='declared_only' and beta['confirmed_material'] is None
assert 'MAT-TOKENS-ALPHA' not in json.dumps(beta, ensure_ascii=False)
print('[断言通过] alpha 已复核到 2.1.0 批准版本；beta 同名资料仍为 declaration_only，且回执不含 alpha 身份。')
PYIN
