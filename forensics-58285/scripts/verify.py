#!/usr/bin/env python3
"""
Independent cross-checks for task 58285 forensic package.

Reads only delivered artifacts (never invokes pip-compile) and produces:
  analysis/verification-report.json   machine-readable findings
  analysis/hash-crosscheck.csv        every lock hash vs the wheel in its index
  analysis/reconciliation.md          Chinese reconciliation tables

Checks
  1. evidence integrity: materials/ + case/ sha256 vs evidence-manifest.json
  2. candidate manifests: wheel sha256 vs MANIFEST.json
  3. lock hash lines vs actual wheel bytes in the run's local index
  4. depcache edges vs each wheel's METADATA Requires-Dist
  5. the record-only ghost pin small-fake-a==0.2 across old lock / seed
     fixture / T1 rebuilt artifact / R1-R3 outputs
"""
from __future__ import annotations

import csv
import hashlib
import json
import re
import zipfile
from pathlib import Path

from packaging.utils import canonicalize_name

PKG = Path(__file__).resolve().parent.parent
WS = PKG.parent
ANALYSIS = PKG / "analysis"
ANALYSIS.mkdir(exist_ok=True)

OLD_LOCK = PKG / "case" / "requirements.old.lock"
SEED_A02 = WS / "tests" / "test_data" / "minimal_wheels" / "small_fake_a-0.2-py2.py3-none-any.whl"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_lock(text: str) -> list[dict]:
    """Parse pip-compile output into entries (handles backslash continuations)."""
    entries: list[dict] = []
    # Join continuation lines so a pin+hash block becomes one logical block.
    logical = text.replace("\\\n", " ")
    for m in re.finditer(
        r"(?m)^(small-fake-[a-z0-9.-]+)==([A-Za-z0-9.!+_-]+)\s*(.*?)(?=^small-fake-|\Z)",
        logical,
        re.S,
    ):
        name, version, body = m.group(1), m.group(2), m.group(3)
        hashes = re.findall(r"--hash=sha256:([0-9a-f]{64})", body)
        vias = re.findall(r"#\s*via\s+(.+)", body)
        entries.append({
            "name": name,
            "version": version,
            "hashes": sorted(set(hashes)),
            "via": [v.strip() for v in vias],
        })
    find_links = re.findall(r"(?m)^--find-links\s+(.+)$", text)
    return entries, find_links


def wheel_map(index_dir: Path) -> dict[str, dict]:
    """Map (canonical name, version) -> wheel info for flat wheelhouse."""
    out: dict[tuple[str, str], dict] = {}
    if not index_dir.exists():
        return out
    for whl in index_dir.glob("*.whl"):
        m = re.match(r"(.+)-(\d[^-]*)-[^-]+-[^-]+-[^-]+\.whl$", whl.name)
        if not m:
            continue
        raw_name, version = m.group(1), m.group(2)
        key = (canonicalize_name(raw_name.replace("_", "-")), version)
        out[key] = {"file": whl.name, "sha256": sha256_file(whl), "path": str(whl)}
    return out


def wheel_requires_dist(whl_path: Path) -> list[str]:
    with zipfile.ZipFile(whl_path) as zf:
        meta_name = next(n for n in zf.namelist() if n.endswith(".dist-info/METADATA"))
        meta = zf.read(meta_name).decode("utf-8", errors="replace")
    reqs = []
    for line in meta.splitlines():
        if line.startswith("Requires-Dist:"):
            reqs.append(line.split(":", 1)[1].strip())
    return reqs


def dep_names(req_strings: list[str]) -> set[str]:
    names = set()
    for s in req_strings:
        m = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)", s)
        if m:
            names.add(canonicalize_name(m.group(1)))
    return names


def load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def main() -> int:
    report: dict = {"checks": {}}

    # ---- 1. evidence integrity ----
    manifest = load_json(PKG / "evidence-manifest.json")
    integrity = []
    for rel, want in manifest["files"].items():
        p = PKG / rel
        got = sha256_file(p) if p.exists() else None
        integrity.append({"file": rel, "manifest_sha256": want, "current_sha256": got,
                          "ok": got == want})
    report["checks"]["evidence_integrity"] = {
        "files": len(integrity),
        "all_ok": all(i["ok"] for i in integrity),
        "mismatches": [i for i in integrity if not i["ok"]],
    }

    # ---- 2. material manifests vs bytes ----
    manifest_checks = []
    for mat_id in ("local-then-2026-11-23", "local-now-2026-12-02"):
        mm = load_json(PKG / "materials" / mat_id / "MANIFEST.json")
        for c in mm["candidates"]:
            p = PKG / "materials" / mat_id / "index" / c["file"]
            got = sha256_file(p) if p.exists() else None
            manifest_checks.append({
                "material": mat_id, "file": c["file"],
                "manifest_sha256": c["sha256"], "actual_sha256": got,
                "ok": got == c["sha256"],
            })
    report["checks"]["material_manifests"] = {
        "all_ok": all(c["ok"] for c in manifest_checks), "items": manifest_checks,
    }

    # ---- 3/4. per-run hash + cache cross checks ----
    matrix = load_json(ANALYSIS / "matrix-summary.json")
    csv_rows = []
    run_reports = {}
    for run in matrix:
        rid = run["id"]
        rdir = PKG / "runs" / rid
        index_dir = Path(run["index"])
        wmap = wheel_map(index_dir)
        lock_path = PKG / run["output_lock"] if run["output_lock"] else None
        lock_entries, lock_findlinks = ([], [])
        if lock_path and lock_path.exists():
            lock_entries, lock_findlinks = parse_lock(lock_path.read_text(encoding="utf-8"))

        hash_checks = []
        for e in lock_entries:
            key = (canonicalize_name(e["name"]), e["version"])
            w = wmap.get(key)
            for h in e["hashes"]:
                row = {
                    "run": rid, "lock": run["output_lock"], "package": e["name"],
                    "version": e["version"], "lock_hash": h,
                    "wheel_file": w["file"] if w else None,
                    "wheel_sha256": w["sha256"] if w else None,
                    "match": bool(w and h == w["sha256"]),
                    "status": "MATCH" if (w and h == w["sha256"])
                    else ("HASH-MISMATCH" if w else "NO-CANDIDATE-IN-INDEX"),
                }
                hash_checks.append(row)
                csv_rows.append(row)

        cache_checks = []
        cache_files = [rdir / "cache" / "depcache-cp3.12.json", rdir / "cache" / "depcache.after.json"]
        seen_cache = set()
        for cf in cache_files:
            if not cf.exists() or cf.name in seen_cache:
                continue
            seen_cache.add(cf.name)
            try:
                doc = load_json(cf)
                deps = doc.get("dependencies", {})
            except Exception as exc:  # noqa: BLE001
                cache_checks.append({"cache_file": str(cf.relative_to(PKG)), "error": str(exc)})
                continue
            for pkg, versions in deps.items():
                for ver, dep_strings in versions.items():
                    key = (canonicalize_name(pkg), ver)
                    w = wmap.get(key)
                    if not w:
                        cache_checks.append({
                            "cache_file": str(cf.relative_to(PKG)), "package": pkg,
                            "version": ver, "status": "NO-WHEEL-IN-RUN-INDEX",
                            "cached_deps": dep_strings,
                        })
                        continue
                    meta_names = dep_names(wheel_requires_dist(Path(w["path"])))
                    cached_names = dep_names(dep_strings)
                    cache_checks.append({
                        "cache_file": str(cf.relative_to(PKG)), "package": pkg,
                        "version": ver, "wheel": w["file"],
                        "cached_dep_names": sorted(cached_names),
                        "metadata_dep_names": sorted(meta_names),
                        "edge_match": cached_names == meta_names,
                        "status": "EDGE-MATCH" if cached_names == meta_names else "EDGE-DIFF",
                    })

        err_tail = ""
        err_log = rdir / "stderr.log"
        if err_log.exists():
            err_tail = err_log.read_text(encoding="utf-8", errors="replace")[-1600:]
        run_reports[rid] = {
            "title_zh": run["title_zh"], "kind": run["kind"],
            "exit_code": run["exit_code"],
            "index_rel": run["index_rel"],
            "lock_entries": lock_entries,
            "lock_findlinks_active": lock_findlinks,
            "hash_checks": hash_checks,
            "cache_checks": cache_checks,
            "stderr_tail": err_tail,
        }
    report["runs"] = run_reports

    with (ANALYSIS / "hash-crosscheck.csv").open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=[
            "run", "lock", "package", "version", "lock_hash", "wheel_file",
            "wheel_sha256", "match", "status"])
        writer.writeheader()
        writer.writerows(csv_rows)

    # ---- 5. ghost pin attribution ----
    old_entries, _ = parse_lock(OLD_LOCK.read_text(encoding="utf-8"))
    old_by_key = {(e["name"], e["version"]): e for e in old_entries}
    ghost = old_by_key.get(("small-fake-a", "0.2"))
    t0_saved_map = wheel_map(PKG / "materials" / "local-then-2026-11-23" / "index")
    t1_map = wheel_map(PKG / "materials" / "local-now-2026-12-02" / "index")
    ghost_report = {
        "old_lock_entry": ghost,
        "old_lock_sha256": sha256_file(OLD_LOCK),
        "seed_fixture_a02": {
            "path": str(SEED_A02.relative_to(WS)),
            "sha256": sha256_file(SEED_A02) if SEED_A02.exists() else None,
        },
        "t0_saved_index_has_a02": ("small-fake-a", "0.2") in t0_saved_map,
        "t1_index_a02": t1_map.get(("small-fake-a", "0.2")),
        "saved_depcache_has_a02_branch": (
            "0.2" in load_json(PKG / "materials/local-then-2026-11-23/depcache/depcache-cp3.12.json")
            ["dependencies"].get("small-fake-a", {})
        ),
    }
    if ghost and ghost["hashes"]:
        h = ghost["hashes"][0]
        ghost_report["lock_hash_equals_seed_fixture"] = h == ghost_report["seed_fixture_a02"]["sha256"]
        t1a = ghost_report["t1_index_a02"]
        ghost_report["lock_hash_equals_t1_rebuilt"] = bool(t1a and h == t1a["sha256"])
    report["ghost_path"] = ghost_report

    (ANALYSIS / "verification-report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )

    # ---- reconciliation.md ----
    lines = ["# 对账表（由 scripts/verify.py 生成）", ""]
    lines += ["## 证据完整性", ""]
    lines.append(
        f"- evidence-manifest 覆盖 {report['checks']['evidence_integrity']['files']} 个证据文件，"
        f"哈希全部一致: **{report['checks']['evidence_integrity']['all_ok']}**"
    )
    lines.append(
        f"- 两份资料 MANIFEST 候选哈希与磁盘 wheel 一致: "
        f"**{report['checks']['material_manifests']['all_ok']}**"
    )
    lines.append("")
    lines += ["## 旧锁条目在各路径中的命运", ""]
    lines.append("| 旧锁条目 | 旧锁哈希前12 | R1 残缺T0重放 | R1b 完整T0重放 | R2 锁反馈 | R3a-BT(T1) | R3a-LG(T1) | R3b 干净当前 |")
    lines.append("| --- | --- | --- | --- | --- | --- | --- | --- |")

    def entry_map(rid: str) -> dict[tuple[str, str], dict]:
        return {(e["name"], e["version"]): e for e in run_reports[rid]["lock_entries"]}

    r1, r1b, r3alg, r3b = (entry_map("R1-replay-t0-saved"), entry_map("R1b-replay-t0-full"),
                            entry_map("R3a-naive-lg-t1"), entry_map("R3b-fresh-current-t1"))
    r2 = run_reports["R2-lockfeedback-t0"]
    r3abt = run_reports["R3a-naive-bt-t1"]

    def cell(mapping, key, hash_match_run=None):
        e = mapping.get(key)
        if not e:
            return "—"
        h = e["hashes"][0][:12] if e["hashes"] else "nohash"
        return f"{e['name']}=={e['version']} `{h}`"

    for e in old_entries:
        key = (e["name"], e["version"])
        h12 = e["hashes"][0][:12] if e["hashes"] else "-"
        r1cell = cell(r1, key)
        # R1 may select a different version for the same package
        if key not in r1:
            alt = {k: v for k, v in r1.items() if k[0] == key[0]}
            r1cell = ("版本漂移→ " + next(iter(alt.values()))["version"]) if alt else "无候选"
        r1bcell = cell(r1b, key)
        r2cell = f"exit={r2['exit_code']} 失败" if r2["exit_code"] != 0 else cell(entry_map("R2-lockfeedback-t0"), key)
        r3abtcell = f"exit={r3abt['exit_code']} HashMismatch" if r3abt["exit_code"] != 0 else cell(entry_map("R3a-naive-bt-t1"), key)
        r3algcell = cell(r3alg, key)
        r3bcell = cell(r3b, key)
        lines.append(f"| `{e['name']}=={e['version']}` | `{h12}` | {r1cell} | {r1bcell} | {r2cell} | {r3abtcell} | {r3algcell} | {r3bcell} |")

    lines += ["", "## 哈希对照明细（锁内哈希 vs 运行索引中的实际 wheel）", ""]
    lines.append("| 运行 | 包 | 版本 | 锁内哈希前16 | wheel | 实际 sha256 前16 | 结论 |")
    lines.append("| --- | --- | --- | --- | --- | --- | --- |")
    for row in csv_rows:
        lines.append(
            f"| {row['run']} | {row['package']} | {row['version']} | "
            f"`{row['lock_hash'][:16]}` | `{row['wheel_file'] or '—'}` | "
            f"`{(row['wheel_sha256'] or '—')[:16]}` | **{row['status']}** |"
        )

    lines += ["", "## 缓存边 vs wheel METADATA 对照", ""]
    for rid, rr in run_reports.items():
        edge_rows = [c for c in rr["cache_checks"] if "edge_match" in c]
        if not edge_rows:
            continue
        lines.append(f"### {rid}")
        lines.append("")
        lines.append("| 缓存文件 | 包 | 版本 | 缓存依赖名 | METADATA 依赖名 | 一致 |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for c in edge_rows:
            lines.append(
                f"| `{Path(c['cache_file']).name}` | {c['package']} | {c['version']} | "
                f"{', '.join(c['cached_dep_names']) or '∅'} | {', '.join(c['metadata_dep_names']) or '∅'} | "
                f"{'✅' if c['edge_match'] else '❌'} |"
            )
        lines.append("")

    g = report["ghost_path"]
    lines += ["## 幽灵路径归因（small-fake-a==0.2）", ""]
    lines.append(f"- 旧锁记录哈希: `{g['old_lock_entry']['hashes'][0] if g['old_lock_entry'] else '缺失'}`")
    lines.append(f"- 种子夹具原始 a-0.2 sha256: `{g['seed_fixture_a02']['sha256']}` "
                 f"（与旧锁一致: **{g.get('lock_hash_equals_seed_fixture')}**）")
    lines.append(f"- T0 找回候选索引含 a-0.2: **{g['t0_saved_index_has_a02']}**；"
                 f"保存缓存含 a/0.2 分支: **{g['saved_depcache_has_a02_branch']}**")
    t1a = g["t1_index_a02"]
    lines.append(f"- T1 重建 a-0.2 sha256: `{t1a['sha256'] if t1a else '缺失'}`"
                 f"（与旧锁一致: **{g.get('lock_hash_equals_t1_rebuilt')}**）")
    lines.append("")
    (ANALYSIS / "reconciliation.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    # console summary
    print("[verify] evidence integrity:", report["checks"]["evidence_integrity"]["all_ok"])
    print("[verify] material manifests:", report["checks"]["material_manifests"]["all_ok"])
    mismatches = [r for r in csv_rows if r["status"] != "MATCH"]
    print(f"[verify] hash rows={len(csv_rows)} non-matching/unresolved={len(mismatches)}")
    for r in mismatches:
        print(f"  - {r['run']} {r['package']}=={r['version']}: {r['status']}")
    print("[verify] ghost lock==seed fixture:", g.get("lock_hash_equals_seed_fixture"),
          "| ghost lock==T1 rebuilt:", g.get("lock_hash_equals_t1_rebuilt"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
