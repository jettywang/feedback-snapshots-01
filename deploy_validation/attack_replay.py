#!/usr/bin/env python3
"""End-to-end attack differential through the REAL xmlrpc.client entry.

Serves crafted malicious XML-RPC *responses* over a socketpair with the real
HTTP framing and drives `xmlrpc.client.ServerProxy` exactly like the functional
matrix. Each worker is a fresh isolated process:

  worker --patch baseline     : pristine stdlib entry
  worker --patch both         : defusedxml.xmlrpc.monkey_patch()
  worker --patch parser-only  : DefusedExpatParser selected only

Payloads:
  entity : short XML-RPC response containing one internal entity; the
           unpatched parser expands it (observable result PWNED-58428),
           the defused parser raises EntitiesForbidden at the entity decl.
  bomb   : repository fixture xmltestdata/xmlbomb.xml (billion laughs shape),
           served as the response body; both-patch must reject immediately.

The parent (no --worker) spawns the isolated workers, writes
evidence/attack_summary.json and evidence/ATTACK_REPORT.md.
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import sys
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
EVIDENCE = HERE / "evidence"

ENTITY_PAYLOAD = (
    b"<?xml version='1.0'?>\n"
    b"<!DOCTYPE methodResponse [\n"
    b'  <!ENTITY evil "PWNED-58428">\n'
    b"]>\n"
    b"<methodResponse><params><param><value><string>&evil;</string></value></param></params>"
    b"</methodResponse>\n"
)
BOMB_PAYLOAD = (ROOT / "xmltestdata" / "xmlbomb.xml").read_bytes()


def fqcn(obj) -> str:
    module = getattr(obj, "__module__", "") or ""
    return f"{module}.{getattr(obj, '__qualname__', getattr(obj, '__name__', repr(obj)))}"


def serve_raw(payload: bytes):
    client_sock, server_sock = socket.socketpair()
    client_sock.settimeout(30)

    class RawResponseHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        disable_nagle_algorithm = False

        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length:
                self.rfile.read(length)
            self.send_response(200)
            self.send_header("Content-Type", "text/xml")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            self.wfile.flush()

        def log_message(self, *args):  # noqa: ANN002
            pass

    server_shim = SimpleNamespace(logRequests=False)
    thread = threading.Thread(
        target=lambda: RawResponseHandler(server_sock, ("socketpair", 0), server_shim),
        daemon=True,
    )
    thread.start()
    return client_sock, server_sock, thread


def run_worker(patch: str, payload_name: str, out_path: Path) -> int:
    sys.path.insert(0, str(HERE))
    import xmlrpc.client as xc
    from replay_client import ObservedTransport  # reused observation transport

    payload = ENTITY_PAYLOAD if payload_name == "entity" else BOMB_PAYLOAD
    record: dict = {
        "kind": "attack-differential",
        "patch": patch,
        "payload": payload_name,
        "payload_bytes": len(payload),
        "pid": os.getpid(),
        "python_version": sys.version.split()[0],
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    try:
        import xmlrpc.server as xs

        if patch == "both":
            import defusedxml.xmlrpc as dx

            dx.monkey_patch()
            record["interface"] = {
                "FastParser": fqcn(xc.FastParser),
                "GzipDecodedResponse": fqcn(xc.GzipDecodedResponse),
            }
        elif patch == "wrap-only":
            import defusedxml.xmlrpc as dx

            xc.GzipDecodedResponse = dx.DefusedGzipDecodedResponse
            xc.gzip_decode = dx.defused_gzip_decode
            xs.gzip_decode = dx.defused_gzip_decode
            record["interface"] = {
                "FastParser": fqcn(xc.FastParser),
                "GzipDecodedResponse": fqcn(xc.GzipDecodedResponse),
            }
        elif patch == "parser-only":
            import defusedxml.xmlrpc as dx

            xc.FastParser = dx.DefusedExpatParser
            record["interface"] = {"FastParser": fqcn(xc.FastParser)}
        elif patch == "baseline":
            record["interface"] = {"FastParser": fqcn(xc.FastParser)}
        else:
            raise ValueError(patch)

        client_sock, server_sock, server_thread = serve_raw(payload)
        recorder: dict = {}
        transport = ObservedTransport(client_sock, recorder)
        proxy = xc.ServerProxy(
            "http://xmlrpc-pair/RPC2", transport=transport, allow_none=True
        )
        started = time.time()
        try:
            result = proxy.echo("attack-probe")
            record.update(
                outcome="returned",
                result=result,
                result_repr=repr(result),
                elapsed_ms=round((time.time() - started) * 1000, 2),
                parser_class=(recorder.get("parser") or {}).get("parser_class"),
            )
        except BaseException as exc:  # noqa: BLE001
            record.update(
                outcome="raised",
                error_type=fqcn(type(exc)),
                error_message=str(exc),
                elapsed_ms=round((time.time() - started) * 1000, 2),
                parser_class=(recorder.get("parser") or {}).get("parser_class"),
                traceback=traceback.format_exc(),
            )
        finally:
            try:
                transport.close()
            except Exception:  # noqa: BLE001
                pass
            for sock in (client_sock, server_sock):
                try:
                    sock.close()
                except Exception:  # noqa: BLE001
                    pass
            server_thread.join(timeout=2)
        record["pass"] = evaluate_expectation(record)
    except BaseException as exc:  # noqa: BLE001
        record.update(
            outcome="worker-fatal",
            error_type=fqcn(type(exc)),
            error_message=str(exc),
            traceback=traceback.format_exc(),
        )
        record["pass"] = False

    out_path.write_text(json.dumps(record, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    print(json.dumps(record, ensure_ascii=False, indent=2, default=str))
    return 0 if record.get("pass") else 1


def evaluate_expectation(record: dict) -> bool:
    patch = record["patch"]
    payload = record["payload"]
    if payload == "entity":
        if patch in ("baseline", "wrap-only"):
            # Unhardened parser expands the declared internal entity; the
            # gzip wrapper layer never touches an identity-encoded response.
            return record.get("outcome") == "returned" and record.get("result") == "PWNED-58428"
        # Both hardened selections must reject at the entity declaration.
        return record.get("outcome") == "raised" and record.get("error_type") == (
            "defusedxml.common.EntitiesForbidden"
        )
    if payload == "bomb":
        # The defused parser aborts on the first entity declaration.
        return record.get("outcome") == "raised" and record.get("error_type") in (
            "defusedxml.common.EntitiesForbidden",
            "defusedxml.common.DTDForbidden",
        )
    return False


SCENARIOS = [
    ("baseline", "entity"),
    ("wrap-only", "entity"),
    ("both", "entity"),
    ("parser-only", "entity"),
    ("both", "bomb"),
]


def run_parent() -> int:
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    logs = EVIDENCE / "logs"
    logs.mkdir(exist_ok=True)
    results = []
    all_pass = True
    for patch, payload in SCENARIOS:
        name = f"attack_{payload}_{patch}"
        out_json = EVIDENCE / f"record_{name}.json"
        err_log = logs / f"{name}.err.log"
        cmd = [sys.executable, str(HERE / "attack_replay.py"),
               "--worker", "--patch", patch, "--payload", payload, "--out", str(out_json)]
        with open(err_log, "w", encoding="utf-8") as err_fh:
            proc = subprocess.run(cmd, cwd=str(ROOT), stdout=subprocess.PIPE,
                                  stderr=err_fh, timeout=90)
        record = json.loads(out_json.read_text(encoding="utf-8")) if out_json.exists() else {
            "pass": False, "fatal": f"no record; rc={proc.returncode}",
        }
        record["_returncode"] = proc.returncode
        results.append(record)
        all_pass = all_pass and bool(record.get("pass"))
        print(f"[{'PASS' if record.get('pass') else 'FAIL'}] {name:28s} "
              f"outcome={record.get('outcome')} result/error={record.get('result_repr') or record.get('error_type')}")

    summary = {
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "all_pass": all_pass,
        "scenarios": results,
    }
    (EVIDENCE / "attack_summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2, default=str), encoding="utf-8"
    )

    md = ["# 恶意响应端到端差分回放", "",
          f"- 生成时间(UTC): {summary['generated_utc']}",
          "- 路径: 真实 `xmlrpc.client.ServerProxy` 入口 → 真实 HTTP 分帧(socketpair) → 恶意 XML-RPC 响应体",
          "",
          "| 载荷 | 初始化 | 观测结果 | 解析器 | 预期 | 判定 |",
          "|---|---|---|---|---|---|"]
    expectations = {
        ("entity", "baseline"): "未补丁 expat 展开内部实体，返回 `PWNED-58428`",
        ("entity", "wrap-only"): "只装 gzip 包装层；普通响应不经过包装，解析器仍为 stdlib，实体被展开",
        ("entity", "both"): "DefusedExpatParser 在实体声明处抛 `EntitiesForbidden`",
        ("entity", "parser-only"): "仅选 DefusedExpatParser 同样抛 `EntitiesForbidden`",
        ("bomb", "both"): "billion-laughs 夹具在首个实体声明处即被拒",
    }
    for rec in results:
        key = (rec["payload"], rec["patch"])
        observed = rec.get("result_repr") or f"{rec.get('error_type')}: {rec.get('error_message')}"
        md.append(f"| `{rec['payload']}` | `{rec['patch']}` | {observed} | "
                  f"`{rec.get('parser_class') or '-'}` | {expectations[key]} | "
                  f"{'✅ PASS' if rec.get('pass') else '❌ FAIL'} |")
    md.append("")
    md.append("结论: 正常短响应在四种初始化下结果完全一致（见 REPLAY_REPORT.md）；"
             "同一真实入口面对实体攻击响应时，补丁层按设计拒绝，未补丁入口则会展开实体。")
    (EVIDENCE / "ATTACK_REPORT.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print(f"\nAttack differential: {'ALL PASS' if all_pass else 'HAS FAILURES'}")
    print(f"Artifacts: {EVIDENCE/'attack_summary.json'} / {EVIDENCE/'ATTACK_REPORT.md'}")
    return 0 if all_pass else 1


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--worker", action="store_true")
    parser.add_argument("--patch", choices=["baseline", "both", "parser-only", "wrap-only"])
    parser.add_argument("--payload", choices=["entity", "bomb"])
    parser.add_argument("--out")
    args = parser.parse_args(argv)
    if args.worker:
        if not (args.patch and args.payload and args.out):
            parser.error("--worker requires --patch, --payload, --out")
        return run_worker(args.patch, args.payload, Path(args.out))
    return run_parent()


if __name__ == "__main__":
    raise SystemExit(main())
