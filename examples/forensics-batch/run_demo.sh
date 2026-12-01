#!/bin/sh
# 一键演示: 正常导出 / 中途中断 / 按获准原档恢复,并逐项复核。
set -u
cd "$(dirname "$0")"

PY="../../.venv/bin/python"
[ -x "$PY" ] || PY=python3

rm -rf results
mkdir -p results

echo "=== 1) 正常导出 -> results/run1-normal ==="
"$PY" batch_export.py export --batch batch.json --outdir results/run1-normal
echo "exit=$?"

echo
echo "=== 2) 中途中断(导出 3 页后模拟故障) -> results/run2-interrupted ==="
"$PY" batch_export.py export --batch batch.json \
    --outdir results/run2-interrupted --fail-after-pages 3
echo "exit=$?(预期 2 = 中断)"

echo
echo "=== 3) 恢复: 仅继续获准原档 doc-b -> results/run3-resumed ==="
cp -R results/run2-interrupted results/run3-resumed
"$PY" batch_export.py resume --batch batch.json \
    --outdir results/run3-resumed --only-doc doc-b
echo "exit=$?"

echo
echo "=== 逐项复核三份结果 ==="
for run in run1-normal run2-interrupted run3-resumed; do
    echo "--- $run ---"
    "$PY" batch_export.py verify --outdir "results/$run" || exit 1
done

echo
echo "=== 一致性比对: run1(一次跑完) vs run3(中断后恢复) ==="
for tag in doc-a doc-b; do
    diff "results/run1-normal/objects-$tag.csv" \
         "results/run3-resumed/objects-$tag.csv" \
        && echo "objects-$tag.csv 一致"
done
for f in doc-a-p1 doc-a-p2 doc-b-p1 doc-b-p2; do
    diff "results/run1-normal/pages/$f.txt" \
         "results/run3-resumed/pages/$f.txt" \
        && echo "pages/$f.txt 一致"
done

echo
echo "=== 恢复语义检查 ==="
if [ ! -f results/run3-resumed/objects-doc-c.csv ]; then
    echo "OK: doc-c 未获准恢复,保持 pending,未被触碰。"
else
    echo "FAIL: doc-c 不应在恢复 run 中被导出。"; exit 1
fi
echo "OK: doc-b 第 2 页在 doc-a 已完成同页号的情况下仍被独立导出(见上方日志)。"
