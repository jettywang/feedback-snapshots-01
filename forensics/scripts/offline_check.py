#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
FB-20261202-WORK-58252 离线核对脚本（无网络）。

输入：
  forensics/evidence/links.json                      事故归档链接登记册（含核心四条）
  forensics/evidence/observations.json               两次 ref 采集的观察元数据
  forensics/evidence/refs-observation-01-*.tsv      第一次采集 ref->commit 映射
  forensics/evidence/refs-observation-02-*.tsv      第二次采集 ref->commit 映射

动作：
  1. 用本仓库 src/ 下 packageurl-python 的真实 url2purl 规则转换每条链接；
  2. 用 purl2url 的 repo/download 反向规则生成推断 URL，并再次正向转换，记录往返损失；
  3. 把转换结果与两份按时间排序的 ref 表逐行 join，执行可机器复核的取证断言；
  4. 写出 out/conversion-results.json、out/conversion-table.md、out/ref-tables.md、
     out/traceability-checks.json、out/run-meta.json。

用法：
  .venv/bin/python forensics/scripts/offline_check.py
  或：python3 forensics/scripts/offline_check.py
退出码：全部断言通过为 0，否则为 1。
"""

from __future__ import annotations

import csv
import hashlib
import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
FORENSICS_DIR = SCRIPT_DIR.parent
REPO_ROOT = FORENSICS_DIR.parent
EVIDENCE_DIR = FORENSICS_DIR / "evidence"
OUT_DIR = FORENSICS_DIR / "out"

# 强制使用本工作区 src/ 下的 packageurl-python 实际转换规则。
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from packageurl.contrib.url2purl import url2purl  # noqa: E402
from packageurl.contrib.purl2url import get_repo_url  # noqa: E402
from packageurl.contrib.purl2url import get_download_url  # noqa: E402

SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_links() -> list[dict]:
    data = json.loads((EVIDENCE_DIR / "links.json").read_text(encoding="utf-8"))
    return data["links"]


def load_observations() -> dict:
    return json.loads((EVIDENCE_DIR / "observations.json").read_text(encoding="utf-8"))


def load_ref_rows() -> list[dict]:
    rows: list[dict] = []
    for obs in sorted(
        (EVIDENCE_DIR).glob("refs-observation-*.tsv"),
        key=lambda p: p.name,
    ):
        with obs.open(encoding="utf-8", newline="") as fh:
            reader = csv.DictReader(fh, delimiter="\t")
            for row in reader:
                row["_table_file"] = obs.name
                rows.append(row)
    return rows


def purl_fields(purl) -> dict:
    if purl is None:
        return None
    return {
        "purl": purl.to_string(),
        "type": purl.type,
        "namespace": purl.namespace,
        "name": purl.name,
        "version": purl.version,
        "subpath": purl.subpath,
        "qualifiers": dict(purl.qualifiers or {}),
    }


def convert_link(link: dict) -> dict:
    url = link["url"]
    purl = url2purl(url)
    fields = purl_fields(purl)

    repo_url = get_repo_url(fields["purl"]) if fields else None
    download_url = get_download_url(fields["purl"]) if fields else None

    # 反向推断 URL 再走一次正向转换，检验普通坐标往返能恢复什么。
    roundtrip = {}
    if repo_url:
        rt_purl = url2purl(repo_url)
        roundtrip["repo_url"] = repo_url
        roundtrip["repo_url_reconverted_purl"] = rt_purl.to_string() if rt_purl else None
    if download_url:
        dl_purl = url2purl(download_url)
        roundtrip["download_url"] = download_url
        roundtrip["download_url_reconverted_purl"] = dl_purl.to_string() if dl_purl else None

    return {
        "link_id": link["link_id"],
        "core_four": link["core_four"],
        "host": link["host"],
        "url_shape": link["url_shape"],
        "url": url,
        "incident_role": link["incident_role"],
        "url_to_purl": fields,
        "purl2url_repo": repo_url,
        "purl2url_download": download_url,
        "roundtrip": roundtrip,
    }


def row_index(rows: list[dict]) -> dict:
    idx: dict[tuple[str, str, str], dict] = {}
    for row in rows:
        key = (row["observation_id"], row["host"], row["ref_name"])
        idx[key] = row
    return idx


def short(sha: str) -> str:
    return sha[:8] if sha else sha


def build_checks(conv: dict[str, dict], rows: list[dict], idx: dict) -> list[dict]:
    checks: list[dict] = []

    def add(check_id: str, title: str, passed: bool, detail: str, evidence: list[dict]):
        checks.append(
            {
                "check_id": check_id,
                "title": title,
                "passed": bool(passed),
                "detail": detail,
                "evidence": evidence,
            }
        )

    p = {lid: conv[lid]["url_to_purl"]["purl"] for lid in conv}
    f = {lid: conv[lid]["url_to_purl"] for lid in conv}

    def ref_row(obs: str, host: str, ref: str) -> dict:
        return idx[(obs, host, ref)]

    gh_tag_o1 = ref_row("OBS-1", "github.com", "refs/tags/release")
    gh_br_o1 = ref_row("OBS-1", "github.com", "refs/heads/release")
    gh_tag_o2 = ref_row("OBS-2", "github.com", "refs/tags/release")
    gh_br_o2 = ref_row("OBS-2", "github.com", "refs/heads/release")
    gl_tag_o2 = ref_row("OBS-2", "gitlab.com", "refs/tags/release")
    gl_br_o1 = ref_row("OBS-1", "gitlab.com", "refs/heads/release")
    gl_br_o2 = ref_row("OBS-2", "gitlab.com", "refs/heads/release")

    tag_sha = gh_tag_o2["object_sha"]
    br_old = gh_br_o1["object_sha"]
    br_new = gh_br_o2["object_sha"]
    gl_br = gl_br_o2["object_sha"]

    add(
        "CHK-01",
        "核心四条链接全部可由 url2purl 确定性转换",
        all(f[lid] is not None for lid in ("L1", "L2", "L3", "L4")),
        "L1-L4 均返回非空 PackageURL；结果见 conversion-results.json。",
        [{"kind": "conversion", "link_ids": ["L1", "L2", "L3", "L4"], "artifact": "out/conversion-results.json"}],
    )

    add(
        "CHK-02",
        "L1(标签归档) 与 L2(分支归档) 显示为逐字相同的 PURL",
        p["L1"] == p["L2"] == "pkg:github/forge-relay/relay-service@release",
        f"L1 -> {p['L1']}；L2 -> {p['L2']}。转换规则丢弃 /archive/refs/tags 与 /archive/refs/heads 的 ref 类别限定。",
        [
            {"kind": "conversion", "link_id": "L1", "purl": p["L1"], "rule": "url2purl.build_github_purl archive_tags_pattern (src/packageurl/contrib/url2purl.py:505-509)"},
            {"kind": "conversion", "link_id": "L2", "purl": p["L2"], "rule": "url2purl.build_github_purl archive_pattern (src/packageurl/contrib/url2purl.py:512-517)"},
        ],
    )

    add(
        "CHK-03",
        "同一观察 OBS-2 下，同名 release 的标签对象与分支对象是不同提交",
        tag_sha != br_new and tag_sha == gh_tag_o1["object_sha"],
        f"OBS-2 GitHub refs/tags/release -> {short(tag_sha)}…（行 {gh_tag_o2['row_id']}）；"
        f"OBS-2 GitHub refs/heads/release -> {short(br_new)}…（行 {gh_br_o2['row_id']}）。"
        f"两条相同 PURL 在同一时刻指向不同仓库对象。",
        [
            {"kind": "ref_row", "row_id": gh_tag_o2["row_id"], "observation_id": "OBS-2", "table_file": gh_tag_o2["_table_file"], "commit_sha": tag_sha},
            {"kind": "ref_row", "row_id": gh_br_o2["row_id"], "observation_id": "OBS-2", "table_file": gh_br_o2["_table_file"], "commit_sha": br_new},
            {"kind": "conclusion", "maps_to": ["C2"]},
        ],
    )

    add(
        "CHK-04",
        "GitHub 分支 release 在两次采集之间已移动，而 PURL 坐标不变",
        br_old != br_new,
        f"R-GH-BR-REL-O1: {short(br_old)}…（{gh_br_o1['collected_at']}）→ "
        f"R-GH-BR-REL-O2: {short(br_new)}…（{gh_br_o2['collected_at']}）；L2 的 PURL 始终是 {p['L2']}。",
        [
            {"kind": "ref_row", "row_id": gh_br_o1["row_id"], "observation_id": "OBS-1", "table_file": gh_br_o1["_table_file"], "commit_sha": br_old},
            {"kind": "ref_row", "row_id": gh_br_o2["row_id"], "observation_id": "OBS-2", "table_file": gh_br_o2["_table_file"], "commit_sha": br_new},
            {"kind": "conclusion", "maps_to": ["C3", "C9"]},
        ],
    )

    add(
        "CHK-05",
        "标签 release 两次观察稳定，且其对象就是 L4 直接引用的固定提交",
        tag_sha == f["L4"]["version"] and SHA_RE.match(f["L4"]["version"]) is not None
        and gh_tag_o1["object_sha"] == tag_sha
        and gl_tag_o2["object_sha"] == tag_sha,
        f"L4 PURL version = {f['L4']['version']}；GitHub/GitLab 两份表的 refs/tags/release 行均为 {short(tag_sha)}…。"
        "固定提交记录无需 ref 表即可单独解释，ref 表提供名称↔对象旁证。",
        [
            {"kind": "conversion", "link_id": "L4", "purl": p["L4"], "rule": "commit_pattern (src/packageurl/contrib/url2purl.py:547-550)"},
            {"kind": "ref_row", "row_id": gh_tag_o2["row_id"], "observation_id": "OBS-2", "table_file": gh_tag_o2["_table_file"], "commit_sha": tag_sha},
            {"kind": "ref_row", "row_id": gh_tag_o1["row_id"], "observation_id": "OBS-1", "table_file": gh_tag_o1["_table_file"], "commit_sha": gh_tag_o1["object_sha"]},
        ],
    )

    add(
        "CHK-06",
        "L3(GitLab) 与 L6(GitHub) 保留相同源码目录 relay-core，但坐标类型/来源定位各自独立",
        f["L3"]["subpath"] == "relay-core"
        and f["L6"]["subpath"] == "relay-core"
        and f["L3"]["type"] == "gitlab" and f["L6"]["type"] == "github"
        and p["L3"] != p["L6"],
        f"L3 -> {p['L3']}；L6 -> {p['L6']}。目录串相同且都进入 PURL subpath，但 type 与 namespace 定位不同托管站。",
        [
            {"kind": "conversion", "link_id": "L3", "purl": p["L3"], "rule": "build_gitlab_purl tree/subpath (src/packageurl/contrib/url2purl.py:714-716)"},
            {"kind": "conversion", "link_id": "L6", "purl": p["L6"], "rule": "build_github_purl tree/subpath (src/packageurl/contrib/url2purl.py:588-590)"},
        ],
    )

    add(
        "CHK-07",
        "OBS-2 跨站同名 release 分支指向不同提交（GitLab 镜像未跟随 GitHub 移动）",
        gl_br == br_old and gl_br != br_new and gl_br_o1["object_sha"] == gl_br,
        f"OBS-2 GitLab refs/heads/release -> {short(gl_br)}…（行 {gl_br_o2['row_id']}，与 OBS-1 相同）；"
        f"OBS-2 GitHub refs/heads/release -> {short(br_new)}…（行 {gh_br_o2['row_id']}）。",
        [
            {"kind": "ref_row", "row_id": gl_br_o2["row_id"], "observation_id": "OBS-2", "table_file": gl_br_o2["_table_file"], "commit_sha": gl_br},
            {"kind": "ref_row", "row_id": gh_br_o2["row_id"], "observation_id": "OBS-2", "table_file": gh_br_o2["_table_file"], "commit_sha": br_new},
        ],
    )

    l3_rt = conv["L3"]["roundtrip"]
    l6_rt = conv["L6"]["roundtrip"]
    add(
        "CHK-08",
        "PURL→purl2url→url2purl 往返不能恢复源码目录（subpath 在反向规则中被丢弃）",
        l3_rt.get("repo_url_reconverted_purl") == "pkg:gitlab/forge-relay/relay-service"
        and l6_rt.get("repo_url_reconverted_purl") == "pkg:github/forge-relay/relay-service@release",
        f"L3 {p['L3']} 的 repo 回推为 {l3_rt.get('repo_url')}，再转换得 {l3_rt.get('repo_url_reconverted_purl')}（version 与目录均丢失）；"
        f"L6 {p['L6']} 的 repo 回推为 {l6_rt.get('repo_url')}，再转换得 {l6_rt.get('repo_url_reconverted_purl')}（目录丢失，ref 保留）。",
        [
            {"kind": "roundtrip", "link_id": "L3", "record": "out/conversion-results.json#/conversions/L3/roundtrip"},
            {"kind": "roundtrip", "link_id": "L6", "record": "out/conversion-results.json#/conversions/L6/roundtrip"},
            {"kind": "rule", "reference": "src/packageurl/contrib/purl2url.py:137-158 (github repo url 不使用 subpath) 与 :161-172 (gitlab repo url 不使用 version/subpath)"},
        ],
    )

    l5_rt = conv["L5"]["roundtrip"]
    add(
        "CHK-09",
        "GitLab 归档 PURL 的 download 推断 URL 可原样往返",
        l5_rt.get("download_url_reconverted_purl") == p["L5"] == "pkg:gitlab/forge-relay/relay-service@release",
        f"L5 -> {p['L5']}；get_download_url -> {l5_rt.get('download_url')}；再 url2purl -> {l5_rt.get('download_url_reconverted_purl')}。",
        [
            {"kind": "conversion", "link_id": "L5", "purl": p["L5"], "rule": "gitlab_archive_pattern (src/packageurl/contrib/url2purl.py:728-735); purl2url download mapping (src/packageurl/contrib/purl2url.py:44-49)"},
        ],
    )

    add(
        "CHK-10",
        "L4 固定提交 PURL 的 repo 回推使用 /tree/<sha> 而非原始 /commit/<sha> 形态",
        conv["L4"]["purl2url_repo"] == f"https://github.com/forge-relay/relay-service/tree/{tag_sha}"
        and conv["L4"]["purl2url_download"] == f"https://github.com/forge-relay/relay-service/archive/{tag_sha}.tar.gz",
        f"repo_url={conv['L4']['purl2url_repo']}；download_url={conv['L4']['purl2url_download']}。推断 URL 可辅助复查，但对象身份仍由 PURL 中的 SHA 本身确定。",
        [
            {"kind": "roundtrip", "link_id": "L4", "record": "out/conversion-results.json#/conversions/L4"},
            {"kind": "rule", "reference": "src/packageurl/contrib/purl2url.py:154-158, 44-49"},
        ],
    )

    return checks


def build_conclusion_traceability(idx: dict) -> list[dict]:
    """结论 C1-C10 -> 链接转换记录 / ref 映射行 / 观察 / 断言 / 规则 的显式追溯。"""

    def r(obs: str, host: str, ref: str) -> dict:
        row = idx[(obs, host, ref)]
        return {
            "row_id": row["row_id"],
            "observation_id": row["observation_id"],
            "collected_at": row["collected_at"],
            "table_file": row["_table_file"],
            "host": row["host"],
            "ref_name": row["ref_name"],
            "ref_kind": row["ref_kind"],
            "commit_sha": row["object_sha"],
        }

    return [
        {
            "conclusion_id": "C1",
            "statement": "核心四条链接 L1-L4 均被工作区 packageurl-python 的 url2purl 确定性转换为有效 PURL。",
            "conversion_links": ["L1", "L2", "L3", "L4"],
            "ref_rows": [],
            "observations": [],
            "checks": ["CHK-01"],
            "rule_references": ["src/packageurl/contrib/route.py:197-208"],
        },
        {
            "conclusion_id": "C2",
            "statement": "PURL 保留托管站类型、仓库 namespace/name、ref 名字符串或 SHA、源码目录 subpath。",
            "conversion_links": ["L1", "L2", "L3", "L4", "L6"],
            "ref_rows": [],
            "observations": [],
            "checks": ["CHK-01", "CHK-05", "CHK-06"],
            "rule_references": [
                "spec/purl-specification.md:43",
                "spec/types/github-definition.json (version: commit or tag)",
                "src/packageurl/contrib/url2purl.py:588-590",
                "src/packageurl/contrib/url2purl.py:714-716",
            ],
        },
        {
            "conclusion_id": "C3",
            "statement": "转换丢弃 refs/heads 与 refs/tags 类别限定、观察时间与名字背后的对象 SHA，归档形态被压平为同名 version。",
            "conversion_links": ["L1", "L2", "L7"],
            "ref_rows": [],
            "observations": [],
            "checks": ["CHK-02"],
            "rule_references": [
                "src/packageurl/contrib/url2purl.py:505-509",
                "src/packageurl/contrib/url2purl.py:512-517",
            ],
        },
        {
            "conclusion_id": "C4",
            "statement": "L1 与 L2 得到逐字相同的 PURL pkg:github/forge-relay/relay-service@release；OBS-2 下标签行与分支行指向不同提交，故相同显示坐标对应不同仓库对象。",
            "conversion_links": ["L1", "L2"],
            "ref_rows": [
                r("OBS-2", "github.com", "refs/tags/release"),
                r("OBS-2", "github.com", "refs/heads/release"),
            ],
            "observations": ["OBS-2"],
            "checks": ["CHK-02", "CHK-03"],
            "rule_references": [
                "src/packageurl/contrib/url2purl.py:505-517",
                "forensics/evidence/refs-observation-02-20261201.tsv",
            ],
        },
        {
            "conclusion_id": "C5",
            "statement": "GitHub refs/heads/release 在 OBS-1 与 OBS-2 之间移动（7a1c9e2f... -> d4e7b2a9...），L2 的 PURL 不变而对象变化；无工件时间戳时归因保留两个候选行。",
            "conversion_links": ["L2", "L7"],
            "ref_rows": [
                r("OBS-1", "github.com", "refs/heads/release"),
                r("OBS-2", "github.com", "refs/heads/release"),
            ],
            "observations": ["OBS-1", "OBS-2"],
            "checks": ["CHK-04"],
            "rule_references": ["forensics/evidence/refs-observation-01-20261124.tsv", "forensics/evidence/refs-observation-02-20261201.tsv"],
        },
        {
            "conclusion_id": "C6",
            "statement": "L4 的 PURL 以完整 40 位 SHA 为 version，固定对象记录可单独解释；两张表的标签行证明 release 标签窗口内稳定指向同一 SHA，将 L1 旁证锚定到 L4。",
            "conversion_links": ["L4", "L1"],
            "ref_rows": [
                r("OBS-1", "github.com", "refs/tags/release"),
                r("OBS-2", "github.com", "refs/tags/release"),
                r("OBS-1", "gitlab.com", "refs/tags/release"),
                r("OBS-2", "gitlab.com", "refs/tags/release"),
            ],
            "observations": ["OBS-1", "OBS-2"],
            "checks": ["CHK-05", "CHK-10"],
            "rule_references": [
                "src/packageurl/contrib/url2purl.py:547-550",
                "src/packageurl/contrib/purl2url.py:154-158",
            ],
        },
        {
            "conclusion_id": "C7",
            "statement": "相同目录 relay-core 在 L3(GitLab) 与 L6(GitHub) 各有独立来源定位；OBS-2 两站 release 分支对象不同，同名同目录坐标不得合并。",
            "conversion_links": ["L3", "L6"],
            "ref_rows": [
                r("OBS-2", "gitlab.com", "refs/heads/release"),
                r("OBS-2", "github.com", "refs/heads/release"),
            ],
            "observations": ["OBS-2"],
            "checks": ["CHK-06", "CHK-07"],
            "rule_references": [
                "src/packageurl/contrib/url2purl.py:714-716",
                "src/packageurl/contrib/url2purl.py:588-590",
            ],
        },
        {
            "conclusion_id": "C8",
            "statement": "PURL->purl2url->url2purl 往返不能恢复 subpath；GitLab repo 反推连 version 都丢失；推断 URL 仅可辅助复查。",
            "conversion_links": ["L3", "L6", "L5", "L4"],
            "ref_rows": [],
            "observations": [],
            "checks": ["CHK-08", "CHK-09", "CHK-10"],
            "rule_references": [
                "src/packageurl/contrib/purl2url.py:137-158",
                "src/packageurl/contrib/purl2url.py:161-172",
                "src/packageurl/contrib/purl2url.py:44-49",
            ],
        },
        {
            "conclusion_id": "C9",
            "statement": "证据充分性分级：仅 L4 的 SHA 坐标自足；L1 可由稳定标签行窗口内锚定；L2/L3/L5/L6/L7 的名字/目录坐标必须附观察行与采集时间补证。",
            "conversion_links": ["L1", "L2", "L3", "L4", "L5", "L6", "L7"],
            "ref_rows": [
                r("OBS-2", "github.com", "refs/tags/release"),
                r("OBS-2", "github.com", "refs/heads/release"),
                r("OBS-1", "github.com", "refs/heads/release"),
                r("OBS-2", "gitlab.com", "refs/heads/release"),
            ],
            "observations": ["OBS-1", "OBS-2"],
            "checks": ["CHK-03", "CHK-04", "CHK-05", "CHK-07"],
            "rule_references": ["forensics/AUDIT-REPORT.md#6-证据充分性分级哪些-purl-足以定位调查时源码版本c9"],
        },
        {
            "conclusion_id": "C10",
            "statement": "坐标登记应双轨保存原始 URL/link_id/引擎版本/observation_id/row_id/采集时间/证据哈希；同名 ref 与同目录逐次留痕。",
            "conversion_links": ["L1", "L2", "L3", "L4", "L5", "L6", "L7"],
            "ref_rows": [row for row in (r(o, h, ref) for o in ("OBS-1", "OBS-2") for h in ("github.com", "gitlab.com") for ref in ("refs/heads/main", "refs/heads/release", "refs/tags/release"))],
            "observations": ["OBS-1", "OBS-2"],
            "checks": [],
            "rule_references": ["forensics/out/run-meta.json#evidence_file_sha256"],
        },
    ]


def write_conversion_table(conv: dict[str, dict], links: list[dict]) -> str:
    lines = [
        "# 四条核心链接的真实转换结果（由 offline_check.py 调用工作区 packageurl-python 生成）",
        "",
        "| 链接 | 角色 | 输入 URL | url2purl 输出 PURL | version | subpath | purl2url repo 推断 |",
        "|---|---|---|---|---|---|---|",
    ]
    for link in links:
        if not link["core_four"]:
            continue
        c = conv[link["link_id"]]
        f = c["url_to_purl"]
        lines.append(
            "| {lid} | {shape} | `{url}` | `{purl}` | `{ver}` | `{sub}` | `{repo}` |".format(
                lid=link["link_id"],
                shape=link["url_shape"],
                url=link["url"],
                purl=f["purl"],
                ver=f["version"] or "",
                sub=f["subpath"] or "",
                repo=c["purl2url_repo"] or "",
            )
        )
    lines += [
        "",
        "## 补充链接（同一归档包，同一脚本转换）",
        "",
        "| 链接 | 形态 | 输入 URL | url2purl 输出 PURL | subpath |",
        "|---|---|---|---|---|",
    ]
    for link in links:
        if link["core_four"]:
            continue
        c = conv[link["link_id"]]
        f = c["url_to_purl"]
        lines.append(
            f"| {link['link_id']} | {link['url_shape']} | `{link['url']}` | `{f['purl']}` | `{f['subpath'] or ''}` |"
        )
    return "\n".join(lines) + "\n"


def write_ref_tables_md(rows: list[dict], observations: dict) -> str:
    out = ["# 两份按时间排序的 ref→提交映射表（离线证据）", ""]
    for obs in observations["observations"]:
        out.append(f"## {obs['observation_id']} — {obs['label']}")
        out.append("")
        out.append(f"- 表文件：`evidence/{obs['table_file']}`")
        out.append(f"- 采集时间：{obs['collected_at_start']} ~ {obs['collected_at_end']}（{obs['timezone']}）")
        out.append(f"- 采集方式：{obs['collection_method']}")
        out.append("")
        out.append("| row_id | 采集时间 | host | ref_name | ref_kind | object_sha | 备注 |")
        out.append("|---|---|---|---|---|---|---|")
        for row in rows:
            if row["observation_id"] != obs["observation_id"]:
                continue
            out.append(
                f"| `{row['row_id']}` | {row['collected_at']} | {row['host']} | `{row['ref_name']}` | "
                f"{row['ref_kind']} | `{row['object_sha']}` | {row['evidence_note']} |"
            )
        out.append("")
    return "\n".join(out)


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    links = load_links()
    observations = load_observations()
    rows = load_ref_rows()
    idx = row_index(rows)

    conv = {link["link_id"]: convert_link(link) for link in links}
    checks = build_checks(conv, rows, idx)
    conclusions = build_conclusion_traceability(idx)

    evidence_hashes = {
        rel: sha256_file(EVIDENCE_DIR / rel)
        for rel in ["links.json", "observations.json"]
        + [o["table_file"] for o in observations["observations"]]
    }

    try:
        git_head = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=REPO_ROOT, capture_output=True, text=True, check=True
        ).stdout.strip()
    except Exception as exc:  # pragma: no cover - 环境无 git 时不影响核对
        git_head = f"unavailable: {exc}"

    run_meta = {
        "generated_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
        "python_version": sys.version.split()[0],
        "packageurl_module": str(Path(__import__("packageurl").__file__)),
        "packageurl_version_setup_cfg": "0.17.6",
        "workspace_git_head": git_head,
        "offline": True,
        "network_calls": 0,
        "evidence_file_sha256": evidence_hashes,
    }

    results = {
        "case_id": "FB-20261202-WORK-58252",
        "run_meta": run_meta,
        "conversions": conv,
        "ref_rows": rows,
        "checks": checks,
        "all_checks_passed": all(c["passed"] for c in checks),
    }

    (OUT_DIR / "conversion-results.json").write_text(
        json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    (OUT_DIR / "traceability-checks.json").write_text(
        json.dumps(checks, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    (OUT_DIR / "conclusion-traceability.json").write_text(
        json.dumps(conclusions, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    (OUT_DIR / "run-meta.json").write_text(
        json.dumps(run_meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    (OUT_DIR / "conversion-table.md").write_text(
        write_conversion_table(conv, links), encoding="utf-8"
    )
    (OUT_DIR / "ref-tables.md").write_text(
        write_ref_tables_md(rows, observations), encoding="utf-8"
    )

    print("== 链接转换（真实 packageurl-python 规则） ==")
    for link in links:
        c = conv[link["link_id"]]
        f = c["url_to_purl"]
        flag = "[核心四]" if link["core_four"] else "[补充]"
        print(f"{flag} {link['link_id']} {link['url_shape']:<28} -> {f['purl']}")
    print("\n== 追溯断言 ==")
    failed = 0
    for c in checks:
        mark = "PASS" if c["passed"] else "FAIL"
        if not c["passed"]:
            failed += 1
        print(f"{mark} {c['check_id']} {c['title']}")
        if not c["passed"]:
            print("       ", c["detail"])
    print(f"\n{len(checks) - failed}/{len(checks)} checks passed; outputs in {OUT_DIR.relative_to(REPO_ROOT)}/")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
