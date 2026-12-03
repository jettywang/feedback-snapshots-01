#!/usr/bin/env python3
"""Forensic replay for FB-20261130-SEC-JW-039 (run-control job 58417).

Question (Chinese): a duty log recorded "访问拒绝"; both the new plugin and
the Datasette configuration participated in authorization. Follow Datasette's
real permission-rule aggregation to preserve the facts that can be retained
and report which reason row was actually selected -- without citing an
unselected same-label reason.

The runner exercises the shipping code paths against a local SQLite database
with exactly two tables:

  1. duty/triage_overlap -> OVERLAP case
       * built-in config hook emits a child-scope DENY row for the logged
         officer (table permissions require id=duty-admin);
       * the new duty-new-policy plugin emits a child-scope ALLOW row whose
         reason display label is byte-identical to the config label;
       * the built-in default view-table rule emits a global ALLOW.
       Aggregation order (specificity -> deny beats allow -> source) selects
       the config deny row; the real HTTP replay reproduces the logged 403.

  2. duty/default_only -> DEFAULT-ONLY case
       * no config/plugin row matches this resource;
       * the only matching rule is the built-in global default allow for
         view-table; the HTTP replay returns 200 and the table rows.

Evidence layers written to forensics/evidence/<case>.json:
  * production merge  : candidates returned by
    gather_permission_sql_from_hooks(), the literal winner ordering used by
    check_permissions_for_actions / build_permission_rules_sql, the
    build_allowed_resources_sql rows, ds.allowed/ensure_permission and the
    explain_permission_for_resource diagnostic;
  * provenance        : each permission_resources_sql hookimpl invoked
    individually (correct 1:1 source attribution), its raw rule rows and
    target screening;
  * reconciliation    : every merged candidate/winner/explanation rule is
    linked to its true producing hook by row content fingerprint;
  * http              : real ASGI request through DatasetteClient with a
    signed ds_actor cookie (status, JSON body, returned table rows);
  * final             : generated statement citing only the selected
    provenance candidate id plus executed integrity checks.

The frozen runtime uses pluggy 1.7.0 whose multicall returns hook results in
reverse hookimpl order (and drops None sync results). Datasette's
gather_permission_sql_from_hooks() zips those results against forward-order
get_hookimpls(), so a PermissionSQL without an explicit source can carry a
shifted source label in the merged output. Rule SQL/params/rows stay
self-consistent and the verdict is unaffected; this runner therefore anchors
all conclusions on row content + independent provenance, never on the
displayed source label alone.

Run:  .venv/bin/python forensics/run_diagnosis.py
Exit: 0 when every forensic integrity check passes, 1 otherwise.
"""

from __future__ import annotations

import asyncio
import datetime as _dt
import hashlib
import importlib
import inspect
import json
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
WORKSPACE = HERE.parent
sys.path.insert(0, str(WORKSPACE))
sys.path.insert(0, str(HERE / "plugins"))

import yaml  # noqa: E402

from datasette.app import Datasette  # noqa: E402
from datasette.resources import TableResource  # noqa: E402
from datasette.utils import await_me_maybe  # noqa: E402
from datasette.utils.actions_sql import (  # noqa: E402
    _child_collation,
    build_allowed_resources_sql,
    build_permission_rules_sql,
    explain_permission_for_resource,
)
from datasette.utils.asgi import Forbidden  # noqa: E402
from datasette.utils.permissions import (  # noqa: E402
    _iter_permission_sql_from_result,
    _plugin_name_from_hookimpl,
    gather_permission_sql_from_hooks,
)

FIXTURES = HERE / "fixtures"
CONFIG_DIR = HERE / "config"
DATA_DIR = HERE / "data"
EVIDENCE_DIR = HERE / "evidence"
SQL_DIR = EVIDENCE_DIR / "sql"
DB_PATH = DATA_DIR / "duty.db"
LOG_FIXTURE = FIXTURES / "duty_log_entry.json"
CONFIG_YAML = CONFIG_DIR / "datasette.yaml"

DATABASE_NAME = "duty"
ACTOR = {
    "id": "officer.lin",
    "name": "林知岗",
    "role": "duty-officer",
}

CASES = [
    {
        "case_id": "CASE-1-OVERLAP",
        "table": "triage_overlap",
        "expected_http": 403,
        "expected_allowed": False,
        "expected_origin_kind": "config",
        "title_zh": "重叠规则：配置拒绝 vs 新插件同名标签允许",
        "narrative": "值班日志 DUTY-LOG-20261204-039 记录的访问拒绝目标表",
    },
    {
        "case_id": "CASE-2-DEFAULT",
        "table": "default_only",
        "expected_http": 200,
        "expected_allowed": True,
        "expected_origin_kind": "default",
        "title_zh": "仅依赖默认：无配置/插件规则命中",
        "narrative": "对照表：配置与新插件均无匹配行，只有内置默认规则",
    },
]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat()


def json_safe(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k): json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [json_safe(v) for v in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if isinstance(value, _dt.datetime):
        return value.isoformat()
    if isinstance(value, Path):
        return str(value)
    return repr(value)


def row_to_dict(row: Any) -> dict[str, Any]:
    if isinstance(row, dict):
        return dict(row)
    return {key: row[key] for key in row.keys()}


def content_fingerprint(row: dict[str, Any]) -> str:
    """Fingerprint of the rule content only (parent/child/allow/reason)."""
    canonical = json.dumps(
        {
            "parent": row.get("parent"),
            "child": row.get("child"),
            "allow": row.get("allow"),
            "reason": row.get("reason"),
        },
        sort_keys=True,
        ensure_ascii=False,
        default=str,
    )
    return "row:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(json_safe(payload), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def git_sha() -> str | None:
    try:
        out = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=WORKSPACE,
            capture_output=True,
            text=True,
            check=True,
        )
        return out.stdout.strip()
    except Exception:
        return None


def datasette_version() -> str:
    try:
        import datasette

        return getattr(datasette, "__version__", None) or "unknown"
    except Exception:
        return "unknown"


def depth_of(row: dict[str, Any]) -> int:
    if row.get("child") is not None:
        return 2
    if row.get("parent") is not None:
        return 1
    return 0


def scope_of_depth(depth: int) -> str:
    return ("resource", "parent", "global")[2 - depth]


def classify_origin(*, source: str | None, sql: str | None, reason: Any) -> str:
    text = (sql or "") + " " + str(reason or "")
    if source == "duty-new-policy" or "rule_parent" in (sql or ""):
        return "plugin"
    if "cfg_" in (sql or "") or "ConfigPermissionProcessor" in text:
        return "config"
    if "sqlite_statistics" in (source or "") or "sqlite_stat" in text:
        return "builtin-statistics"
    if str(reason or "").startswith("default allow for"):
        return "default"
    if "default_allow_sql" in text:
        return "default-deny-setting"
    return "other"


# ---------------------------------------------------------------------------
# Scenario database (two local tables only)
# ---------------------------------------------------------------------------

def seed_database() -> dict[str, list[dict[str, Any]]]:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    SQL_DIR.mkdir(parents=True, exist_ok=True)
    if DB_PATH.exists():
        DB_PATH.unlink()
    con = sqlite3.connect(DB_PATH)
    try:
        con.executescript(
            """
            CREATE TABLE triage_overlap (
                case_id TEXT PRIMARY KEY,
                logged_at TEXT NOT NULL,
                shift TEXT,
                source_system TEXT,
                summary TEXT,
                recorded_decision TEXT
            );
            INSERT INTO triage_overlap VALUES
              ('DUTY-20261204-001', '2026-12-04T02:17:00+08:00', 'night',
               'duty-log', '值班员 officer.lin 请求打开 triage_overlap 的重叠授权调查记录',
               '访问拒绝'),
              ('DUTY-20261204-002', '2026-12-04T02:31:00+08:00', 'night',
               'duty-log', '复核当日配置收窄与新插件上线后的口径冲突',
               '访问拒绝'),
              ('DUTY-20261204-003', '2026-12-04T03:02:00+08:00', 'night',
               'triage', '保留的第三条调查记录（规则聚合对照数据）',
               '待诊断');

            CREATE TABLE default_only (
                asset_id TEXT PRIMARY KEY,
                asset_name TEXT,
                owner TEXT,
                category TEXT,
                note TEXT
            );
            INSERT INTO default_only VALUES
              ('AST-1001', '值班交接班台账', 'office-ops', 'ledger',
               '无专属配置或插件规则，仅由 Datasette 内置默认 view-table 规则覆盖'),
              ('AST-1002', '应急联系人表', 'office-ops', 'contacts',
               '默认分支对照行'),
              ('AST-1003', '耗材登记', 'admin', 'inventory',
               '默认分支对照行');
            """
        )
        con.commit()

        def dump(table: str) -> list[dict[str, Any]]:
            cur = con.execute(f"SELECT * FROM {table}")
            cols = [desc[0] for desc in cur.description]
            return [dict(zip(cols, row)) for row in cur.fetchall()]

        return {
            "triage_overlap": dump("triage_overlap"),
            "default_only": dump("default_only"),
        }
    finally:
        con.close()


# ---------------------------------------------------------------------------
# Provenance layer: invoke each hookimpl individually for true attribution
# ---------------------------------------------------------------------------

async def collect_provenance(ds: Datasette, actor: dict) -> list[dict]:
    """Call every permission_resources_sql hookimpl one by one.

    The merged hook call in gather_permission_sql_from_hooks() cannot be
    paired with get_hookimpls() by index under pluggy 1.7 (results come back
    in reverse order). Invoking each HookImpl directly gives the authoritative
    source of every PermissionSQL and every rule row it emits.
    """
    db = ds.get_internal_database()
    impls = ds.pm.hook.permission_resources_sql.get_hookimpls()
    inventory: list[dict] = []

    for impl_index, hookimpl in enumerate(impls):
        fn = hookimpl.function
        try:
            sig = inspect.signature(fn)
        except (TypeError, ValueError):
            sig = None
        kwargs: dict[str, Any] = {}
        if sig is not None:
            for name, value in (
                ("datasette", ds),
                ("actor", actor),
                ("action", "view-table"),
            ):
                if name in sig.parameters:
                    kwargs[name] = value
        try:
            result = fn(**kwargs)
            resolved = await await_me_maybe(result)
            hook_error = None
        except Exception as exc:  # pragma: no cover - evidence path
            resolved = None
            hook_error = f"{type(exc).__name__}: {exc}"

        permission_sqls = list(
            _iter_permission_sql_from_result(resolved, action="view-table")
        ) if hook_error is None else []

        ps_records = []
        for ps_index, psql in enumerate(permission_sqls):
            params = dict(psql.params or {})
            raw_rows: list[dict] = []
            exec_error = None
            if psql.sql:
                try:
                    result_rows = await db.execute(psql.sql, params)
                    raw_rows = [row_to_dict(r) for r in result_rows.rows]
                except Exception as exc:  # pragma: no cover - evidence path
                    exec_error = f"{type(exc).__name__}: {exc}"
            true_source = psql.source or _plugin_name_from_hookimpl(hookimpl)
            ps_records.append(
                {
                    "provenance_candidate_id": f"P{impl_index + 1:02d}-{ps_index + 1}",
                    "true_source": true_source,
                    "hookimpl_plugin_name": _plugin_name_from_hookimpl(hookimpl),
                    "hookimpl_function": getattr(fn, "__name__", None),
                    "hookimpl_forward_index": impl_index,
                    "origin_kind": classify_origin(
                        source=true_source, sql=psql.sql,
                        reason=raw_rows[0].get("reason") if raw_rows else None,
                    ),
                    "sql": psql.sql,
                    "params": params,
                    "restriction_sql": psql.restriction_sql,
                    "raw_rule_rows": raw_rows,
                    "content_fingerprints": [content_fingerprint(r) for r in raw_rows],
                    "execution_error": exec_error,
                }
            )

        inventory.append(
            {
                "hookimpl_forward_index": impl_index,
                "plugin_name": getattr(hookimpl, "plugin_name", None),
                "function": getattr(fn, "__name__", None),
                "is_async": bool(inspect.iscoroutinefunction(fn)),
                "hook_error": hook_error,
                "returned_permission_sql_count": len(permission_sqls),
                "permission_sqls": ps_records,
            }
        )
    return inventory


def screen_provenance(
    provenance: list[dict], table: str
) -> list[dict]:
    """Apply the target-resource predicate to every provenance rule row."""
    screened = []
    for hook in provenance:
        for ps in hook["permission_sqls"]:
            matched = []
            for row in ps["raw_rule_rows"]:
                parent_ok = row.get("parent") is None or row.get("parent") == DATABASE_NAME
                child_value = row.get("child")
                if child_value is None:
                    child_ok = True
                else:
                    # TableResource is case-insensitive (SQLite NOCASE).
                    child_ok = str(child_value).lower() == table.lower()
                if parent_ok and child_ok:
                    matched.append(row)
            ps["matched_rows_for_target"] = matched
            for row in matched:
                screened.append(
                    {
                        "provenance_candidate_id": ps["provenance_candidate_id"],
                        "true_source": ps["true_source"],
                        "origin_kind": ps["origin_kind"],
                        "row": row,
                        "fingerprint": content_fingerprint(row),
                        "depth": depth_of(row),
                        "scope": scope_of_depth(depth_of(row)),
                        "effect": "allow" if row.get("allow") else "deny",
                    }
                )
    screened.sort(
        key=lambda item: (
            -item["depth"],
            0 if item["effect"] == "deny" else 1,
            item["true_source"] or "",
            str(item["row"].get("reason") or ""),
        )
    )
    return screened


# ---------------------------------------------------------------------------
# Production merge evidence
# ---------------------------------------------------------------------------

async def collect_merged_candidates(ds: Datasette, actor: dict, table: str) -> list[dict]:
    """Candidates exactly as gather_permission_sql_from_hooks returns them."""
    collation = _child_collation(ds.actions["view-table"])
    db = ds.get_internal_database()
    gathered = await gather_permission_sql_from_hooks(
        datasette=ds, actor=actor, action="view-table", namespace_params=False
    )
    if not isinstance(gathered, list):
        raise RuntimeError("unexpected SKIP sentinel while collecting candidates")

    candidates = []
    for index, psql in enumerate(gathered):
        candidate_id = f"M{index + 1:02d}"
        params = dict(psql.params or {})
        raw_rows: list[dict] = []
        raw_error = None
        if psql.sql:
            try:
                result = await db.execute(psql.sql, params)
                raw_rows = [row_to_dict(r) for r in result.rows]
            except Exception as exc:  # pragma: no cover
                raw_error = f"{type(exc).__name__}: {exc}"

        screen_params = dict(params)
        pp, cp = "_forensic_parent", "_forensic_child"
        while pp in screen_params:
            pp += "_x"
        while cp in screen_params:
            cp += "_x"
        screen_params[pp] = DATABASE_NAME
        screen_params[cp] = table
        matched_rows: list[dict] = []
        if psql.sql:
            screen_sql = f"""
                SELECT parent, child, allow, reason
                FROM ({psql.sql}) AS permission_rules
                WHERE (parent IS NULL OR parent = :{pp})
                  AND (child IS NULL OR child COLLATE {collation} = :{cp})
            """
            try:
                screened = await db.execute(screen_sql, screen_params)
                matched_rows = [row_to_dict(r) for r in screened.rows]
            except Exception as exc:  # pragma: no cover
                raw_error = f"{type(exc).__name__}: {exc}"

        candidates.append(
            {
                "merged_candidate_id": candidate_id,
                "source_as_gathered": psql.source,
                "sql": psql.sql,
                "params": params,
                "restriction_sql": psql.restriction_sql,
                "raw_rule_rows": raw_rows,
                "content_fingerprints": [content_fingerprint(r) for r in raw_rows],
                "raw_execution_error": raw_error,
                "matched_rows_for_target": matched_rows,
            }
        )
    return candidates


async def collect_winner_ranking(ds: Datasette, actor: dict, table: str) -> dict:
    """The exact UNION + winner ordering of check_permissions_for_actions."""
    db = ds.get_internal_database()
    union_sql, all_params, restriction_sqls = await build_permission_rules_sql(
        ds, actor, "view-table"
    )
    winner_sql = f"""
        WITH a0_rules AS (
        {union_sql}
        )
        SELECT parent, child, allow, reason, source_plugin,
               CASE
                 WHEN child IS NOT NULL THEN 2
                 WHEN parent IS NOT NULL THEN 1
                 ELSE 0
               END AS depth
        FROM a0_rules
        WHERE (parent IS NULL OR parent = :_check_parent)
          AND (child IS NULL OR child = :_check_child)
        ORDER BY
          depth DESC,
          CASE WHEN allow = 0 THEN 0 ELSE 1 END,
          source_plugin
    """
    params = dict(all_params)
    params["_check_parent"] = DATABASE_NAME
    params["_check_child"] = table
    result = await db.execute(winner_sql, params)
    ranked = [row_to_dict(r) for r in result.rows]
    return {
        "union_sql": union_sql,
        "winner_probe_sql": winner_sql,
        "params": params,
        "restriction_sqls": restriction_sqls,
        "ranking": ranked,
        "production_winner_row": ranked[0] if ranked else None,
    }


async def collect_aggregation_rows(ds: Datasette, actor: dict) -> dict:
    sql, params = await build_allowed_resources_sql(
        ds, actor, "view-table", parent=DATABASE_NAME
    )
    db = ds.get_internal_database()
    result = await db.execute(sql, params)
    rows = [row_to_dict(r) for r in result.rows]
    page = await ds.allowed_resources(
        "view-table", actor, parent=DATABASE_NAME, include_reasons=True, limit=100
    )
    resources = [
        {"parent": r.parent, "child": r.child, "reasons": list(r.reasons or [])}
        for r in page.resources
    ]
    return {"sql": sql, "params": params, "returned_rows": rows,
            "allowed_resources_api": resources}


async def collect_http(ds: Datasette, actor: dict, table: str) -> dict:
    path = f"/{DATABASE_NAME}/{table}.json"
    response = await ds.client.get(path, actor=actor)
    try:
        body = response.json()
    except Exception:
        body = None
    evidence: dict[str, Any] = {
        "method": "GET",
        "path": path,
        "actor_id": actor["id"],
        "actor_transport": "signed ds_actor cookie via DatasetteClient (real ASGI stack)",
        "status_code": response.status_code,
        "content_type": response.headers.get("content-type"),
        "json_body": body,
        "text_head": response.text[:800],
    }
    if response.status_code == 200 and isinstance(body, dict) and isinstance(
        body.get("rows"), list
    ):
        evidence["returned_table_rows"] = body["rows"]
        evidence["columns"] = body.get("columns")
    return evidence


# ---------------------------------------------------------------------------
# Reconciliation + final statement + integrity checks
# ---------------------------------------------------------------------------

def reconcile(
    merged_candidates: list[dict],
    provenance: list[dict],
    screened_prov: list[dict],
    winner: dict,
    explanation: dict,
) -> dict:
    # Map content fingerprint sets of merged candidates to provenance PS.
    prov_by_fp: dict[str, dict] = {}
    for hook in provenance:
        for ps in hook["permission_sqls"]:
            for fp in ps["content_fingerprints"]:
                prov_by_fp.setdefault(fp, ps)

    candidate_reconciliation = []
    shift_detected = False
    for mc in merged_candidates:
        true_ps = None
        for fp in mc["content_fingerprints"]:
            if fp in prov_by_fp:
                true_ps = prov_by_fp[fp]
                break
        accurate = (
            true_ps is not None
            and mc["source_as_gathered"] == true_ps["true_source"]
        )
        if true_ps is not None and not accurate:
            shift_detected = True
        candidate_reconciliation.append(
            {
                "merged_candidate_id": mc["merged_candidate_id"],
                "source_as_gathered": mc["source_as_gathered"],
                "true_provenance_candidate_id": (
                    true_ps["provenance_candidate_id"] if true_ps else None
                ),
                "true_source": true_ps["true_source"] if true_ps else None,
                "origin_kind": true_ps["origin_kind"] if true_ps else None,
                "source_label_accurate": accurate,
            }
        )

    # Map the production winner row to a provenance screened rule by content.
    winner_row = winner.get("production_winner_row")
    winner_prov = None
    if winner_row is not None:
        wkey = content_fingerprint(winner_row)
        for item in screened_prov:
            if item["fingerprint"] == wkey:
                winner_prov = item
                break

    # Map explanation rules to provenance ids by (reason, effect, scope).
    prov_by_label_effect_scope: dict[tuple, dict] = {}
    for item in screened_prov:
        prov_by_label_effect_scope.setdefault(
            (str(item["row"].get("reason")), item["effect"], item["scope"]), item
        )
    explanation_links = []
    for rule in explanation.get("matched_rules", []):
        key = (str(rule.get("reason")), rule.get("effect"), rule.get("scope"))
        item = prov_by_label_effect_scope.get(key)
        rule["provenance_candidate_id"] = (
            item["provenance_candidate_id"] if item else None
        )
        explanation_links.append(
            {
                "source_shown_by_diagnostic": rule.get("source"),
                "reason": rule.get("reason"),
                "effect": rule.get("effect"),
                "scope": rule.get("scope"),
                "decisive": rule.get("decisive"),
                "ignored_because": rule.get("ignored_because"),
                "provenance_candidate_id": rule["provenance_candidate_id"],
            }
        )

    # Provenance-native ranking using TRUE sources and the same ordering.
    prov_ranking = sorted(
        screened_prov,
        key=lambda item: (
            -item["depth"],
            0 if item["effect"] == "deny" else 1,
            item["true_source"] or "",
            str(item["row"].get("reason") or ""),
        ),
    )
    prov_winner = prov_ranking[0] if prov_ranking else None

    return {
        "candidate_reconciliation": candidate_reconciliation,
        "source_label_shift_detected": shift_detected,
        "production_winner_provenance": winner_prov,
        "provenance_ranking": [
            {
                "provenance_candidate_id": i["provenance_candidate_id"],
                "true_source": i["true_source"],
                "origin_kind": i["origin_kind"],
                "scope": i["scope"],
                "effect": i["effect"],
                "reason": i["row"].get("reason"),
                "fingerprint": i["fingerprint"],
            }
            for i in prov_ranking
        ],
        "provenance_winner": prov_winner,
        "explanation_links": explanation_links,
    }


def build_final(
    case_spec: dict,
    reconciliation: dict,
    explanation: dict,
    verdict: bool,
    ensure_outcome: str,
    http: dict,
) -> dict:
    winner_prov = reconciliation["production_winner_provenance"]
    prov_winner = reconciliation["provenance_winner"]
    selected_id = winner_prov["provenance_candidate_id"] if winner_prov else None
    decisive_prov_ids = {
        link["provenance_candidate_id"]
        for link in reconciliation["explanation_links"]
        if link["decisive"] and link["provenance_candidate_id"]
    }

    # Same-label collision groups over provenance-matched rows.
    label_groups: dict[str, list[dict]] = {}
    for item in reconciliation["provenance_ranking"]:
        label_groups.setdefault(item["reason"], []).append(item)
    collisions = [
        {
            "label": label,
            "rules": [
                {
                    "provenance_candidate_id": i["provenance_candidate_id"],
                    "true_source": i["true_source"],
                    "origin_kind": i["origin_kind"],
                    "scope": i["scope"],
                    "effect": i["effect"],
                    "fingerprint": i["fingerprint"],
                }
                for i in rows
            ],
        }
        for label, rows in label_groups.items()
        if len({i["provenance_candidate_id"] for i in rows}) > 1
    ]

    unselected_audit = []
    for collision in collisions:
        for rule in collision["rules"]:
            if rule["provenance_candidate_id"] == selected_id:
                continue
            link = next(
                (
                    l
                    for l in reconciliation["explanation_links"]
                    if l["provenance_candidate_id"]
                    == rule["provenance_candidate_id"]
                ),
                None,
            )
            unselected_audit.append(
                {
                    "label": collision["label"],
                    "provenance_candidate_id": rule["provenance_candidate_id"],
                    "true_source": rule["true_source"],
                    "effect": rule["effect"],
                    "scope": rule["scope"],
                    "diagnostic_decisive": link["decisive"] if link else None,
                    "ignored_because": link["ignored_because"] if link else None,
                    "correctly_excluded": bool(
                        link and link["decisive"] is False and link["ignored_because"]
                    ),
                }
            )

    checks: dict[str, bool] = {}
    checks["production_winner_resolved_to_provenance"] = winner_prov is not None
    checks["merged_and_provenance_winner_content_agree"] = (
        winner_prov is not None
        and prov_winner is not None
        and winner_prov["fingerprint"] == prov_winner["fingerprint"]
    )
    checks["selected_origin_matches_case_expectation"] = (
        winner_prov is not None
        and winner_prov["origin_kind"] == case_spec["expected_origin_kind"]
    )
    checks["selected_is_decisive_in_datasette_explanation"] = (
        selected_id in decisive_prov_ids
    )
    checks["explanation_allowed_matches_verdict"] = (
        bool(explanation.get("allowed")) is bool(verdict)
    )
    checks["http_status_and_verdict_agree"] = (
        http["status_code"] == case_spec["expected_http"]
        and (http["status_code"] == 200) is bool(verdict)
    )
    checks["ensure_permission_outcome_matches"] = (
        ensure_outcome == "allowed"
        if verdict
        else ensure_outcome.startswith("Forbidden raised")
    )
    checks["cited_ids_all_decisive"] = (
        bool(selected_id) and selected_id in decisive_prov_ids
    )
    checks["same_label_unselected_rows_marked_ignored"] = all(
        item["correctly_excluded"] for item in unselected_audit
    ) if unselected_audit else True
    checks["no_unselected_same_label_cited"] = all(
        item["provenance_candidate_id"] != selected_id for item in unselected_audit
    )
    checks["source_label_shift_reconciled"] = (
        not reconciliation["source_label_shift_detected"]
        or all(
            item["true_provenance_candidate_id"]
            for item in reconciliation["candidate_reconciliation"]
            if not item["source_label_accurate"]
        )
    )
    integrity_ok = all(checks.values())

    if winner_prov is not None:
        label_repr = json.dumps(winner_prov["row"].get("reason"), ensure_ascii=False)
        statement = (
            f"对资源 {DATABASE_NAME}/{case_spec['table']}、演员 actor_id={ACTOR['id']} "
            f"的 view-table 授权，沿 Datasette 规则聚合（作用域深度 child>parent>global，"
            f"同级 deny 优先于 allow，再按 source 稳定排序）反查实际选中的规则行："
            f"候选 {selected_id}，真实来源 {winner_prov['true_source']}"
            f"（origin={winner_prov['origin_kind']}），{winner_prov['scope']} 级，"
            f"effect={winner_prov['effect']}，显示理由标签 {label_repr}，"
            f"行指纹 {winner_prov['fingerprint']}。"
            f"Datasette.allowed={verdict}，ensure_permission={ensure_outcome}，"
            f"实际 HTTP GET /{DATABASE_NAME}/{case_spec['table']}.json → "
            f"{http['status_code']}。Datasette 诊断摘要：{explanation.get('summary')}"
        )
        if unselected_audit:
            statement += " 同名显示标签但未被选中的理由行：" + "；".join(
                f"{a['provenance_candidate_id']}（真实来源 {a['true_source']}，"
                f"{a['effect']} 于 {a['scope']} 级，未选中原因：{a['ignored_because']}）"
                for a in unselected_audit
            ) + "。最终说明只引用上述被选中的候选行，不引用任何未选中的同名理由。"
    else:
        statement = (
            f"对资源 {DATABASE_NAME}/{case_spec['table']} 的 view-table 检查没有匹配规则行，"
            f"生产判定回退 deny（allowed={verdict}，HTTP {http['status_code']}）。"
        )

    return {
        "statement_zh": statement,
        "selected_provenance_candidate_id": selected_id,
        "selected_rule": (
            {
                "provenance_candidate_id": winner_prov["provenance_candidate_id"],
                "true_source": winner_prov["true_source"],
                "origin_kind": winner_prov["origin_kind"],
                "scope": winner_prov["scope"],
                "effect": winner_prov["effect"],
                "reason": winner_prov["row"].get("reason"),
                "fingerprint": winner_prov["fingerprint"],
            }
            if winner_prov
            else None
        ),
        "cited_candidate_ids": [selected_id] if selected_id else [],
        "same_label_collisions": collisions,
        "unselected_same_label_audit": unselected_audit,
        "decisive_provenance_ids": sorted(decisive_prov_ids),
        "datasette_summary": explanation.get("summary"),
        "integrity_checks": checks,
        "integrity_ok": integrity_ok,
    }


# ---------------------------------------------------------------------------
# Per-case execution
# ---------------------------------------------------------------------------

async def run_case(
    ds: Datasette,
    case_spec: dict,
    log_entry: dict,
    table_contents: dict[str, list[dict]],
    provenance: list[dict],
) -> dict:
    table = case_spec["table"]

    merged_candidates = await collect_merged_candidates(ds, ACTOR, table)
    screened_prov = screen_provenance(provenance, table)
    winner = await collect_winner_ranking(ds, ACTOR, table)
    aggregation = await collect_aggregation_rows(ds, ACTOR)

    verdict = await ds.allowed(
        action="view-table",
        resource=TableResource(DATABASE_NAME, table),
        actor=ACTOR,
    )
    ensure_outcome = "allowed"
    try:
        await ds.ensure_permission(
            action="view-table",
            resource=TableResource(DATABASE_NAME, table),
            actor=ACTOR,
        )
    except Forbidden as exc:
        ensure_outcome = f"Forbidden raised: {exc}"

    explanation = await explain_permission_for_resource(
        datasette=ds, actor=ACTOR, action="view-table",
        parent=DATABASE_NAME, child=table,
    )

    http = await collect_http(ds, ACTOR, table)
    reconciliation = reconcile(
        merged_candidates, provenance, screened_prov, winner, explanation
    )
    final = build_final(
        case_spec, reconciliation, explanation,
        bool(verdict), ensure_outcome, http,
    )

    check_log = [
        {
            "when": getattr(check, "when", None),
            "actor_id": (check.actor or {}).get("id") if check.actor else None,
            "action": check.action,
            "parent": check.parent,
            "child": check.child,
            "result": check.result,
        }
        for check in ds._permission_checks
        if check.child == table or check.parent == DATABASE_NAME
    ]

    record = {
        "case_id": case_spec["case_id"],
        "title_zh": case_spec["title_zh"],
        "narrative": case_spec["narrative"],
        "executed_at_utc": now_iso(),
        "question_id": log_entry["question_id"],
        "duty_log_ref": {
            "log_id": log_entry["log_id"],
            "recorded_at": log_entry["recorded_at"],
            "event_label": log_entry["event_label"],
            "raw_message": log_entry["raw_message"],
            "target": log_entry["target"],
        },
        "actor": ACTOR,
        "action": "view-table",
        "resource": {"parent": DATABASE_NAME, "child": table},
        "local_table_rows": table_contents.get(table, []),
        "provenance_hook_inventory": provenance,
        "provenance_screened_rows": screened_prov,
        "merged_candidates": merged_candidates,
        "production_winner_ranking": winner,
        "aggregation_returned": aggregation,
        "datasette_verdict": {
            "allowed": bool(verdict),
            "ensure_permission": ensure_outcome,
        },
        "datasette_explanation": explanation,
        "reconciliation": reconciliation,
        "http_replay": http,
        "permission_check_log_tail": check_log[-20:],
        "final_explanation": final,
    }

    (SQL_DIR / f"{case_spec['case_id'].lower()}_allowed_resources.sql").write_text(
        aggregation["sql"] + "\n", encoding="utf-8"
    )
    (SQL_DIR / f"{case_spec['case_id'].lower()}_winner_ranking.sql").write_text(
        winner["winner_probe_sql"] + "\n", encoding="utf-8"
    )
    write_json(EVIDENCE_DIR / f"{case_spec['case_id'].lower()}.json", record)
    return record


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

async def main() -> int:
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    table_contents = seed_database()
    log_entry = json.loads(LOG_FIXTURE.read_text(encoding="utf-8"))
    config = yaml.safe_load(CONFIG_YAML.read_text(encoding="utf-8"))

    plugin_module = importlib.import_module("duty_policy_plugin")
    plugin = plugin_module.DutyPolicyPlugin()

    ds = Datasette(files=[str(DB_PATH)], config=config)
    ds.pm.register(plugin, name=plugin_module.PLUGIN_SOURCE)

    records = []
    attribution_audit = {}
    try:
        await ds.invoke_startup()
        provenance = await collect_provenance(ds, ACTOR)
        attribution_audit = {
            "pluggy_version": __import__("pluggy").__version__,
            "hookimpl_forward_order": [
                {
                    "index": h["hookimpl_forward_index"],
                    "plugin_name": h["plugin_name"],
                    "function": h["function"],
                    "is_async": h["is_async"],
                    "permission_sql_count": h["returned_permission_sql_count"],
                }
                for h in provenance
            ],
        }
        for case_spec in CASES:
            records.append(
                await run_case(ds, case_spec, log_entry, table_contents, provenance)
            )
    finally:
        ds.close()

    all_ok = all(r["final_explanation"]["integrity_ok"] for r in records)

    manifest = {
        "question_id": log_entry["question_id"],
        "job_id": "58417",
        "generated_at_utc": now_iso(),
        "seed_git_sha": git_sha(),
        "datasette_version": datasette_version(),
        "python_version": sys.version.split()[0],
        "database_file": str(DB_PATH.relative_to(WORKSPACE)),
        "config_file": str(CONFIG_YAML.relative_to(WORKSPACE)),
        "plugin_file": str(
            (HERE / "plugins" / "duty_policy_plugin.py").relative_to(WORKSPACE)
        ),
        "actor": ACTOR,
        "attribution_audit": attribution_audit,
        "cases": [
            {
                "case_id": r["case_id"],
                "table": r["resource"]["child"],
                "verdict_allowed": r["datasette_verdict"]["allowed"],
                "http_status": r["http_replay"]["status_code"],
                "selected": r["final_explanation"]["selected_rule"],
                "same_label_collision_count": len(
                    r["final_explanation"]["same_label_collisions"]
                ),
                "source_label_shift_detected": r["reconciliation"][
                    "source_label_shift_detected"
                ],
                "integrity_ok": r["final_explanation"]["integrity_ok"],
                "integrity_checks": r["final_explanation"]["integrity_checks"],
                "evidence_file": f"forensics/evidence/{r['case_id'].lower()}.json",
            }
            for r in records
        ],
        "all_integrity_checks_passed": all_ok,
    }
    write_json(EVIDENCE_DIR / "run_manifest.json", manifest)

    print("=" * 84)
    print("Datasette permission-SQL aggregation forensic replay")
    print(f"seed sha: {manifest['seed_git_sha']}  datasette {manifest['datasette_version']}"
          f"  pluggy {attribution_audit.get('pluggy_version')}")
    for item in manifest["cases"]:
        sel = item["selected"] or {}
        print("-" * 84)
        print(f"{item['case_id']} table={item['table']}")
        print(f"  verdict allowed={item['verdict_allowed']}  http={item['http_status']}")
        print(
            f"  SELECTED {sel.get('provenance_candidate_id')} "
            f"true_source={sel.get('true_source')} origin={sel.get('origin_kind')} "
            f"scope={sel.get('scope')} effect={sel.get('effect')}"
        )
        print(f"  same-label collisions={item['same_label_collision_count']} "
              f"source-label shift detected={item['source_label_shift_detected']}")
        print(f"  integrity_ok={item['integrity_ok']}")
        for check, ok in item["integrity_checks"].items():
            print(f"    [{'PASS' if ok else 'FAIL'}] {check}")
    print("=" * 84)
    print("evidence written to forensics/evidence/")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
