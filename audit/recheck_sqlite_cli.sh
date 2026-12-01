#!/bin/sh
# 不经过 Ruby/ActiveRecord/PaperTrail，直接用系统 sqlite3 CLI 复核版本表实际值。
set -eu
cd "$(dirname "$0")/.."
DB=audit/data/approval_attribution.sqlite3

if [ ! -f "$DB" ]; then
  echo "数据库不存在: $DB ; 请先运行 bash audit/run.sh" >&2
  exit 1
fi

echo "== versions 归因列（实际持久化值） =="
/usr/bin/sqlite3 -header -column "$DB" \
  "SELECT id, item_id, event, whodunnit, actor_label, model_meta_tag, request_id, request_channel \
   FROM versions ORDER BY id;"

echo
echo "== approvals 审批记录 =="
/usr/bin/sqlite3 -header -column "$DB" \
  "SELECT id, code, status, approver_id, approver_name FROM approvals ORDER BY id;"

echo
echo "== S3 回滚单 APV-20261120-1003 的版本数（期望 0，状态仍 submitted） =="
/usr/bin/sqlite3 -header -column "$DB" \
  "SELECT a.code, a.status, COUNT(v.id) AS version_count \
   FROM approvals a LEFT JOIN versions v ON v.item_type='Approval' AND v.item_id=a.id \
   WHERE a.code='APV-20261120-1003' GROUP BY a.id;"

echo
echo "== versions 全量 JSON（供独立核对） =="
/usr/bin/sqlite3 -json "$DB" \
  "SELECT id,item_type,item_id,event,whodunnit,actor_label,model_meta_tag,request_id,request_channel,client_ip,created_at FROM versions ORDER BY id;"
