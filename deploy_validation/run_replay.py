#!/usr/bin/env python3
"""Orchestrate isolated-process XML-RPC hardening replay matrix.

Runs replay_client.py once per (encoding, initialization mode) combination in
a fresh interpreter, collects the JSON evidence records, applies explicit
coverage/limit/rollback gates, and writes:

  deploy_validation/evidence/summary.json
  deploy_validation/evidence/REPLAY_REPORT.md

Exit code is non-zero if any acceptance gate fails.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
EVIDENCE = HERE / "evidence"
LOGS = EVIDENCE / "logs"
MARKER = "xmlrpc-58428-short-ok"
MAX_DATA_DEFAULT = 30 * 1024 * 1024

MODES = ["baseline", "both", "wrap-only", "parser-only", "rollback"]
ENCODINGS = ["plain", "gzip"]


def fqcn_tail(name: str | None) -> str:
    if not name:
        return "-"
    return name.split(".")[-1]


def load_record(path: Path) -> dict:
    if path.exists():
        return json.loads(path.read_text(encoding="utf-8"))
    return {"fatal": {"error_message": f"evidence file missing: {path}"}}


def call_gate(call: dict, encoding: str) -> list[str]:
    """Return list of failed gate strings for one call record."""
    failures: list[str] = []
    if not call.get("ok"):
        failures.append(f"client call failed: {call.get('error_type')}: {call.get('error_message')}")
    if call.get("result") != MARKER:
        failures.append(f"client result {call.get('result')!r} != marker {MARKER!r}")
    if not call.get("result_matches_marker"):
        failures.append("result_matches_marker flag false")
    callbacks = call.get("server_callback_calls") or []
    if not callbacks:
        failures.append("no real server callback recorded")
    else:
        last = callbacks[-1]
        if not last.get("ok"):
            failures.append(f"server callback raised: {last.get('error')}")
        if last.get("method") != "echo" or last.get("result_repr") != repr(MARKER):
            failures.append(f"callback record mismatch: {last}")
    if call.get("server_thread_errors"):
        failures.append(f"server handler thread errors: {call['server_thread_errors']}")
    parser = call.get("parser") or {}
    if not parser.get("parser_class"):
        failures.append("no parser object observed")
    if encoding == "plain":
        chain = call.get("plain_chain") or {}
        if chain.get("parser_fed_equals_http_body") is not True:
            failures.append(f"plain fed-bytes chain mismatch: {chain}")
        reads = call.get("http_response_reads") or []
        if not reads or all(r.get("asked_bytes") != 1024 for r in reads):
            failures.append(f"expected 1024-chunk reads on plain path, got {reads}")
    else:
        chain = call.get("gzip_chain") or {}
        if chain.get("parser_fed_equals_gunzip") is not True:
            failures.append(f"gzip fed-bytes chain mismatch: {chain}")
    return failures


def coverage_gates(mode: str, encoding: str, record: dict) -> list[str]:
    """Verify the exact layer actually active for the chosen deployment."""
    failures: list[str] = []
    call = record.get("call")
    if call is None:
        return ["non-rollback record has no call"]
    parser_cls = (call.get("parser") or {}).get("parser_class") or ""
    stream = call.get("gzip_stream") or {}
    stream_cls = stream.get("class") or ""
    reads = call.get("http_response_reads") or []
    asked_args = [r.get("asked_bytes") for r in reads]

    def expect_parser(expected: str):
        if parser_cls != expected:
            failures.append(f"parser {parser_cls} != expected {expected}")

    def expect_stdlib_wrapper():
        if stream_cls != "xmlrpc.client.GzipDecodedResponse":
            failures.append(f"gzip stream {stream_cls} != stdlib GzipDecodedResponse")
        if stream.get("limit_attr") != "<no limit attribute>":
            failures.append(f"stdlib wrapper unexpectedly reports limit {stream.get('limit_attr')!r}")

    def expect_defused_wrapper(limit=MAX_DATA_DEFAULT):
        if stream_cls != "defusedxml.xmlrpc.DefusedGzipDecodedResponse":
            failures.append(
                f"gzip stream {stream_cls} != defusedxml.xmlrpc.DefusedGzipDecodedResponse"
            )
        if stream.get("limit_attr") != limit:
            failures.append(f"wrapper limit {stream.get('limit_attr')!r} != {limit}")

    if mode == "baseline":
        expect_parser("xmlrpc.client.ExpatParser")
        if encoding == "gzip":
            expect_stdlib_wrapper()
            if None not in asked_args:
                failures.append(f"stdlib wrapper should issue unbounded read(), args={asked_args}")
        else:
            if stream.get("instantiated"):
                failures.append("plain path must not instantiate a gzip wrapper")
    elif mode == "both":
        expect_parser("defusedxml.xmlrpc.DefusedExpatParser")
        if encoding == "gzip":
            expect_defused_wrapper()
            if MAX_DATA_DEFAULT + 1 not in asked_args:
                failures.append(
                    f"defused wrapper eager read should ask limit+1={MAX_DATA_DEFAULT + 1}, args={asked_args}"
                )
        else:
            if stream.get("instantiated"):
                failures.append("plain path must not instantiate a gzip wrapper")
    elif mode == "wrap-only":
        expect_parser("xmlrpc.client.ExpatParser")
        if encoding == "gzip":
            expect_defused_wrapper()
            if MAX_DATA_DEFAULT + 1 not in asked_args:
                failures.append(f"wrap-only eager read args={asked_args}")
        else:
            if stream.get("instantiated"):
                failures.append("plain path must not instantiate a gzip wrapper")
    elif mode == "parser-only":
        expect_parser("defusedxml.xmlrpc.DefusedExpatParser")
        if encoding == "gzip":
            expect_stdlib_wrapper()
            if None not in asked_args:
                failures.append(f"parser-only gzip must keep stdlib unbounded wrapper, args={asked_args}")
    return failures


def evaluate_scenario(encoding: str, mode: str, record: dict, returncode: int) -> dict:
    result = {
        "encoding": encoding,
        "mode": mode,
        "returncode": returncode,
        "pid": record.get("pid"),
        "python_version": record.get("python_version"),
        "backend": None,
        "pass": False,
        "gate_failures": [],
        "facts": {},
    }
    if returncode != 0:
        result["gate_failures"].append(f"subprocess exit code {returncode}")
    if record.get("fatal"):
        result["gate_failures"].append(f"probe fatal: {record['fatal']}")

    if mode == "rollback":
        checks = record.get("identity_checks") or {}
        result["identity_checks"] = checks
        if not checks.get("all") and not record.get("all_identity_checks_pass"):
            result["gate_failures"].append("rollback identity checks failed")
        for phase_key, label in (("call_patched", "patched phase"), ("call_after_rollback", "post-rollback phase")):
            call = record.get(phase_key) or {}
            result["facts"][label] = summarize_call(call)
            result["gate_failures"].extend(f"[{label}] {f}" for f in call_gate(call, encoding))
        patched = record.get("call_patched") or {}
        post = record.get("call_after_rollback") or {}
        p_parser = (patched.get("parser") or {}).get("parser_class")
        r_parser = (post.get("parser") or {}).get("parser_class")
        if p_parser != "defusedxml.xmlrpc.DefusedExpatParser":
            result["gate_failures"].append(f"patched phase parser {p_parser} not DefusedExpatParser")
        if r_parser != "xmlrpc.client.ExpatParser":
            result["gate_failures"].append(f"post-rollback parser {r_parser} not stdlib ExpatParser")
        p_stream = (patched.get("gzip_stream") or {}).get("class")
        r_stream = (post.get("gzip_stream") or {}).get("class")
        if encoding == "gzip":
            if p_stream != "defusedxml.xmlrpc.DefusedGzipDecodedResponse":
                result["gate_failures"].append(f"patched phase stream {p_stream} not defused wrapper")
            if r_stream != "xmlrpc.client.GzipDecodedResponse":
                result["gate_failures"].append(f"post-rollback stream {r_stream} not stdlib wrapper")
        result["backend"] = (patched.get("server_endpoint") or {}).get("backend")
    else:
        call = record.get("call") or {}
        result["backend"] = (call.get("server_endpoint") or {}).get("backend")
        result["facts"] = summarize_call(call)
        result["gate_failures"].extend(call_gate(call, encoding))
        result["gate_failures"].extend(coverage_gates(mode, encoding, record))

    result["pass"] = not result["gate_failures"]
    return result


def summarize_call(call: dict) -> dict:
    parser = call.get("parser") or {}
    stream = call.get("gzip_stream") or {}
    reads = call.get("http_response_reads") or []
    fact = {
        "client_result": call.get("result"),
        "result_type": call.get("result_type"),
        "elapsed_ms": call.get("elapsed_ms"),
        "parser_class": parser.get("parser_class"),
        "parser_mro": parser.get("parser_mro"),
        "underlying_expat": parser.get("underlying_expat_parser"),
        "feed_chunk_lengths": parser.get("feed_chunk_lengths"),
        "fed_bytes_length": parser.get("feed_bytes_length"),
        "fed_sha256": parser.get("feed_bytes_sha256"),
        "fed_preview_repr": parser.get("feed_preview_repr"),
        "gzip_stream_class": stream.get("class"),
        "gzip_stream_instantiated": stream.get("instantiated"),
        "gzip_wrapper_limit": stream.get("limit_attr"),
        "wrapper_read_calls": stream.get("read_calls"),
        "http_reads": reads,
        "callback": (call.get("server_callback_calls") or [None])[-1],
        "fallback_notes": call.get("server_fallback_notes") or [],
        "plain_chain": call.get("plain_chain"),
        "gzip_chain": call.get("gzip_chain"),
    }
    return fact


def render_report(evaluations: list[dict], records: dict) -> str:
    lines: list[str] = []
    lines.append("# XML-RPC 加固补丁接口 — 隔离进程回放报告")
    lines.append("")
    lines.append(f"- 生成时间(UTC): {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}")
    py = next((e.get("python_version") for e in evaluations if e.get("python_version")), "?")
    exe = next((records[f"{e['encoding']}__{e['mode']}"].get("python_executable") for e in evaluations
                if f"{e['encoding']}__{e['mode']}" in records), "?")
    backends = sorted({e.get("backend") or "?" for e in evaluations})
    lines.append(f"- Python: {py} (`{exe}`)")
    lines.append(f"- 真实回调目标: `echo({MARKER!r})` 与 `add(a,b)`（本矩阵统一回放 echo 短响应）")
    lines.append(f"- 服务端传输后端: {', '.join(backends)}")
    if backends == ["socketpair"]:
        lines.append("- 说明: 本会话沙箱禁止 bind/listen（TCP 回环与 AF_UNIX bind 均 EPERM），"
                     "探针自动改用 `socket.socketpair()` 承载**真实** HTTP/1.1 分帧、"
                     "`SimpleXMLRPCRequestHandler` 与 `SimpleXMLRPCDispatcher` 回调；"
                     "在允许本地绑定的主机上同一脚本会自动使用 `127.0.0.1` TCP。")
    lines.append("")
    total = len(evaluations)
    passed = sum(1 for e in evaluations if e["pass"])
    lines.append(f"## 总览: {passed}/{total} 个隔离进程场景通过门控")
    lines.append("")
    lines.append("| 编码 | 初始化模式 | 后端 | 客户端结果 | 实际解析器 | 响应流/限额 | 回调 | 判定 |")
    lines.append("|---|---|---|---|---|---|---|---|")
    for e in evaluations:
        key = f"{e['encoding']}__{e['mode']}"
        if e["mode"] == "rollback":
            f1 = e["facts"].get("patched phase", {})
            f2 = e["facts"].get("post-rollback phase", {})
            result_txt = f"patched={f1.get('client_result')!r} / rollback={f2.get('client_result')!r}"
            parser_txt = f"{fqcn_tail(f1.get('parser_class'))} → {fqcn_tail(f2.get('parser_class'))}"

            def stream_cell(fact: dict) -> str:
                if not fact.get("gzip_stream_instantiated"):
                    return f"{fqcn_tail(fact.get('gzip_stream_class'))}(未实例化)"
                return f"{fqcn_tail(fact.get('gzip_stream_class'))}/limit={fact.get('gzip_wrapper_limit')}"

            stream_txt = f"{stream_cell(f1)} → {stream_cell(f2)}"
            cb = "ok" if (f1.get("callback") or {}).get("ok") and (f2.get("callback") or {}).get("ok") else "FAIL"
        else:
            f = e["facts"]
            result_txt = repr(f.get("client_result"))
            parser_txt = fqcn_tail(f.get("parser_class"))
            if e["encoding"] == "gzip":
                stream_txt = f"{fqcn_tail(f.get('gzip_stream_class'))} limit={f.get('gzip_wrapper_limit')}"
            else:
                stream_txt = "identity(无包装)"
            cb = "ok" if (f.get("callback") or {}).get("ok") else "FAIL"
        verdict = "✅ PASS" if e["pass"] else "❌ FAIL"
        lines.append(
            f"| {e['encoding']} | `{e['mode']}` | {e.get('backend')} | {result_txt} | "
            f"`{parser_txt}` | {stream_txt} | {cb} | {verdict} |"
        )
    lines.append("")
    lines.append("## 关键观测链（逐场景）")
    lines.append("")
    for e in evaluations:
        key = f"{e['encoding']}__{e['mode']}"
        rec = records[key]
        lines.append(f"### {e['encoding']} / `{e['mode']}` — {'PASS' if e['pass'] else 'FAIL'}")
        if e["gate_failures"]:
            for failure in e["gate_failures"]:
                lines.append(f"- GATE FAIL: {failure}")
        if e["mode"] == "rollback":
            lines.append("- 回退身份校验:")
            for name, ok in (e.get("identity_checks") or {}).items():
                lines.append(f"  - `{name}`: {ok}")
            phases = [("补丁后调用", "call_patched"), ("`unmonkey_patch()` 后调用", "call_after_rollback")]
        else:
            phases = [("调用", "call")]
        for label, pk in phases:
            call = rec.get(pk) or {}
            f = summarize_call(call)
            lines.append(f"- {label}:")
            lines.append(f"  - 客户端返回: `{f['client_result']!r}` ({f['result_type']}, {f['elapsed_ms']} ms)")
            lines.append(f"  - 交给解析器的对象: `{f['parser_class']}`；底层 expat: `{f['underlying_expat']}`")
            lines.append(f"  - MRO: {' → '.join(f'`{c}`' for c in (f['parser_mro'] or []))}")
            lines.append(f"  - parser.feed 分块长度: {f['feed_chunk_lengths']}；喂入总字节: {f['fed_bytes_length']}；sha256: `{f['fed_sha256']}`")
            lines.append(f"  - 喂入 XML 预览: `{f['fed_preview_repr']}`")
            if e["encoding"] == "gzip" or f.get("gzip_stream_instantiated"):
                lines.append(f"  - 响应包装对象: `{f['gzip_stream_class']}`；构造时采用 limit=`{f['gzip_wrapper_limit']}`")
                lines.append(f"  - 包装器 read 统计: `{json.dumps(f['wrapper_read_calls'], ensure_ascii=False)}`")
                chain = f.get("gzip_chain") or {}
                lines.append(
                    f"  - 压缩链核对: 线上 gzip {chain.get('wire_gzip_length')}B → gunzip {chain.get('gunzip_length')}B "
                    f"sha256=`{chain.get('gunzip_sha256')}`；parser 喂入==gunzip: {chain.get('parser_fed_equals_gunzip')}"
                )
            else:
                chain = f.get("plain_chain") or {}
                lines.append(
                    f"  - 普通响应链核对: HTTP 正文 {chain.get('http_body_length')}B sha256=`{chain.get('http_body_sha256')}`；"
                    f"parser 喂入==HTTP 正文: {chain.get('parser_fed_equals_http_body')}"
                )
            lines.append(f"  - 底层 HTTPResponse.read 序列 (asked → returned): "
                         f"{[(r['asked_bytes'], r['returned_bytes']) for r in f['http_reads']]}")
            cb = f.get("callback") or {}
            lines.append(f"  - 真实回调记录: method={cb.get('method')} args={cb.get('args')} "
                         f"ok={cb.get('ok')} result={cb.get('result_repr')} pid={cb.get('pid')}")
        lines.append("")
    lines.append("## 上线证据判定")
    lines.append("")
    if passed == total:
        lines.append(f"全部 {total} 个隔离进程场景通过：原入口、两项均启用、两种单项启用、"
                     f"以及补丁→调用→`unmonkey_patch()`→再调用的完整回退，在普通与压缩短响应下"
                     f"均返回同一可复查结果 `{MARKER}`，解析器对象与读取限额与部署形态一致。")
    else:
        lines.append(f"存在 {total - passed} 个未通过场景，不得据此状态上线；见各场景 GATE FAIL。")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    LOGS.mkdir(parents=True, exist_ok=True)
    python = sys.executable
    records: dict[str, dict] = {}
    evaluations: list[dict] = []

    for encoding in ENCODINGS:
        for mode in MODES:
            key = f"{encoding}__{mode}"
            out_json = EVIDENCE / f"record_{key}.json"
            err_log = LOGS / f"{key}.err.log"
            out_log = LOGS / f"{key}.stdout.log"
            cmd = [python, str(HERE / "replay_client.py"), "--mode", mode,
                   "--encoding", encoding, "--out", str(out_json)]
            env = dict(os.environ)
            env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
            with open(err_log, "w", encoding="utf-8") as err_fh, open(out_log, "w", encoding="utf-8") as out_fh:
                proc = subprocess.run(cmd, cwd=str(ROOT), env=env,
                                      stdout=out_fh, stderr=err_fh, timeout=120)
            record = load_record(out_json)
            record["_runner_returncode"] = proc.returncode
            records[key] = record
            evaluation = evaluate_scenario(encoding, mode, record, proc.returncode)
            evaluations.append(evaluation)
            status = "PASS" if evaluation["pass"] else "FAIL"
            print(f"[{status}] {key:24s} rc={proc.returncode} backend={evaluation.get('backend')} "
                  f"failures={evaluation['gate_failures'] or '-'}")

    summary = {
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "marker": MARKER,
        "max_data_default": MAX_DATA_DEFAULT,
        "total_scenarios": len(evaluations),
        "passed_scenarios": sum(1 for e in evaluations if e["pass"]),
        "all_pass": all(e["pass"] for e in evaluations),
        "evaluations": evaluations,
    }
    (EVIDENCE / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    report = render_report(evaluations, records)
    (EVIDENCE / "REPLAY_REPORT.md").write_text(report, encoding="utf-8")
    print(f"\nSummary: {summary['passed_scenarios']}/{summary['total_scenarios']} passed")
    print(f"Artifacts: {EVIDENCE/'summary.json'}")
    print(f"Report:    {EVIDENCE/'REPLAY_REPORT.md'}")
    return 0 if summary["all_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
