#!/usr/bin/env python3
"""Isolated-process replay probe for the defusedxml.xmlrpc patch interface.

Each invocation is a fresh OS process that replays exactly one initialization
mode against one wire representation of the same normal short response:

  --mode baseline     : pristine stdlib xmlrpc.client entry (no defused patch)
  --mode both         : defusedxml.xmlrpc.monkey_patch() (parser + wrapper)
  --mode wrap-only    : only the gzip response-wrapper / read-limit layer
  --mode parser-only  : only DefusedExpatParser selected as FastParser
  --mode rollback     : monkey_patch -> call -> unmonkey_patch -> call,
                        with identity checks for the complete rollback

  --encoding plain    : short XML-RPC response sent as identity encoding
  --encoding gzip     : the identical short result sent with gzip framing

A real XML-RPC serving stack runs inside the probe process: the genuine
xmlrpc.server.SimpleXMLRPCRequestHandler + SimpleXMLRPCDispatcher dispatch
to real registered callbacks (echo/add). TCP loopback is used when the
sandbox/host permits bind(); otherwise a connected socketpair carries the
same real HTTP/1.1 framing (bind/listen are blocked in this session).

The probe observes, for every call:
  * the exact parser object returned by Transport.getparser() (class/MRO/
    underlying pyexpat object/target) and every feed() chunk plus the exact
    bytes handed to the parser (length + sha256 + preview);
  * every HTTPResponse.read() argument and returned length (this exposes the
    adopted read limit: 1024 chunking for identity bodies, limit+1 eager read
    for DefusedGzipDecodedResponse, or an unbounded read() for the stdlib
    wrapper);
  * the gzip stream class, its limit attribute and per-read accounting;
  * the real server-side callback invocation record;
  * the client-visible result (reviewable plain response value).

Output: a single JSON evidence record, written to --out and printed on stdout.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import http.client
import json
import os
import socket
import sys
import threading
import time
import traceback
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

import xmlrpc.client as xc  # noqa: E402
import xmlrpc.server as xs  # noqa: E402
from xmlrpc.server import SimpleXMLRPCDispatcher, SimpleXMLRPCRequestHandler  # noqa: E402

SHORT_MARKER = "xmlrpc-58428-short-ok"
RPC_PATH = "/RPC2"


def fqcn(obj) -> str | None:
    if obj is None:
        return None
    module = getattr(obj, "__module__", "") or ""
    qualname = getattr(obj, "__qualname__", getattr(obj, "__name__", repr(obj)))
    return f"{module}.{qualname}"


def safe_repr(value) -> str:
    try:
        return repr(value)
    except Exception:  # pragma: no cover
        return f"<unreprable {type(value).__name__}>"


# ---------------------------------------------------------------------------
# Real XML-RPC server side (genuine stdlib handler + dispatcher + callbacks)
# ---------------------------------------------------------------------------

def build_dispatcher(callback_log: list[dict]) -> SimpleXMLRPCDispatcher:
    dispatcher = SimpleXMLRPCDispatcher(allow_none=True, encoding="utf-8")

    def cb_echo(text):
        # The real business callback: returns its argument unchanged.
        return text

    def cb_add(left, right):
        # The real business callback: ordinary arithmetic.
        return left + right

    def logged_echo(*args):
        record = {
            "method": "echo",
            "args": [safe_repr(arg) for arg in args],
            "pid": os.getpid(),
            "ts": round(time.time(), 6),
        }
        try:
            result = cb_echo(*args)
            record["ok"] = True
            record["result_repr"] = safe_repr(result)
        except BaseException as exc:  # noqa: BLE001
            record["ok"] = False
            record["error"] = f"{fqcn(type(exc))}: {exc}"
            callback_log.append(record)
            raise
        callback_log.append(record)
        return result

    def logged_add(*args):
        record = {
            "method": "add",
            "args": [safe_repr(arg) for arg in args],
            "pid": os.getpid(),
            "ts": round(time.time(), 6),
        }
        try:
            result = cb_add(*args)
            record["ok"] = True
            record["result_repr"] = safe_repr(result)
        except BaseException as exc:  # noqa: BLE001
            record["ok"] = False
            record["error"] = f"{fqcn(type(exc))}: {exc}"
            callback_log.append(record)
            raise
        callback_log.append(record)
        return result

    dispatcher.register_function(logged_echo, "echo")
    dispatcher.register_function(logged_add, "add")
    return dispatcher


class PlainShortHandler(SimpleXMLRPCRequestHandler):
    """Short response stays under the upstream 1400-byte gzip threshold."""

    protocol_version = "HTTP/1.1"
    rpc_paths = ("/", "/RPC2")
    encode_threshold = 1400


class GzipShortHandler(PlainShortHandler):
    """Force gzip framing even for the same short logical response."""

    encode_threshold = 0


class PairPlainShortHandler(PlainShortHandler):
    """socketpair transport: TCP_NODELAY is invalid on AF_UNIX sockets."""

    disable_nagle_algorithm = False


class PairGzipShortHandler(GzipShortHandler):
    disable_nagle_algorithm = False


class _DispatcherServerShim:
    """Minimal server object the real request handler expects."""

    def __init__(self, dispatcher: SimpleXMLRPCDispatcher):
        self._marshaled_dispatch = dispatcher._marshaled_dispatch
        self.logRequests = False
        self._send_traceback_header = False


class ServerEndpoint:
    def __init__(self, encoding: str):
        self.encoding = encoding
        self.backend = None
        self.port = None
        self.client_sock = None
        self.server_sock = None
        self.server = None
        self.thread = None
        self.errors: list[str] = []
        self.fallback_notes: list[str] = []
        self.callback_log: list[dict] = []
        self._started = threading.Event()

    def start(self) -> dict:
        handler_cls = GzipShortHandler if self.encoding == "gzip" else PlainShortHandler
        # Prefer a real TCP loopback server (works on unrestricted hosts).
        try:
            from xmlrpc.server import SimpleXMLRPCServer

            server = SimpleXMLRPCServer(
                ("127.0.0.1", 0),
                requestHandler=handler_cls,
                logRequests=False,
                allow_none=True,
            )
            # SimpleXMLRPCServer IS a SimpleXMLRPCDispatcher; register the
            # observed real callbacks directly on the server instance.
            self._register_callbacks_on(server)
            self.server = server
            self.port = server.server_address[1]
            self.backend = "tcp-loopback"

            def serve_tcp():
                try:
                    server.serve_forever(poll_interval=0.05)
                except Exception:  # noqa: BLE001
                    self.errors.append(traceback.format_exc())

            self.thread = threading.Thread(target=serve_tcp, daemon=True)
            self.thread.start()
            self._started.set()
            return {"backend": self.backend, "port": self.port}
        except PermissionError as exc:
            self.fallback_notes.append(f"tcp bind denied: {type(exc).__name__}: {exc}")
        except OSError as exc:
            self.fallback_notes.append(f"tcp bind failed: {type(exc).__name__}: {exc}")

        # Fallback: connected AF_UNIX socketpair, real handler in a thread.
        self.client_sock, self.server_sock = socket.socketpair()
        self.client_sock.settimeout(30)
        pair_handler_cls = (
            PairGzipShortHandler if self.encoding == "gzip" else PairPlainShortHandler
        )
        self.backend = "socketpair"
        dispatcher = build_dispatcher(self.callback_log)
        shim = _DispatcherServerShim(dispatcher)

        def serve_pair():
            try:
                pair_handler_cls(self.server_sock, ("socketpair", 0), shim)
            except Exception:  # noqa: BLE001
                self.errors.append(traceback.format_exc())

        self.thread = threading.Thread(target=serve_pair, daemon=True)
        self.thread.start()
        self._started.set()
        return {"backend": self.backend, "port": None}

    @staticmethod
    def _register_callbacks_on(server) -> None:
        log: list[dict] = []

        def cb_echo(text):
            return text

        def cb_add(left, right):
            return left + right

        def logged_echo(*args):
            record = {
                "method": "echo",
                "args": [safe_repr(arg) for arg in args],
                "pid": os.getpid(),
                "ts": round(time.time(), 6),
            }
            try:
                result = cb_echo(*args)
                record["ok"] = True
                record["result_repr"] = safe_repr(result)
            except BaseException as exc:  # noqa: BLE001
                record["ok"] = False
                record["error"] = f"{fqcn(type(exc))}: {exc}"
                log.append(record)
                raise
            log.append(record)
            server._replay_callback_log = log
            return result

        def logged_add(*args):
            record = {
                "method": "add",
                "args": [safe_repr(arg) for arg in args],
                "pid": os.getpid(),
                "ts": round(time.time(), 6),
            }
            try:
                result = cb_add(*args)
                record["ok"] = True
                record["result_repr"] = safe_repr(result)
            except BaseException as exc:  # noqa: BLE001
                record["ok"] = False
                record["error"] = f"{fqcn(type(exc))}: {exc}"
                log.append(record)
                raise
            log.append(record)
            server._replay_callback_log = log
            return result

        server.register_function(logged_echo, "echo")
        server.register_function(logged_add, "add")
        server._replay_callback_log = log

    def callback_records(self) -> list[dict]:
        if self.backend == "tcp-loopback" and self.server is not None:
            return list(getattr(self.server, "_replay_callback_log", []))
        return list(self.callback_log)

    def client_transport(self, recorder: dict) -> xc.Transport:
        if self.backend == "tcp-loopback":
            return ObservedTransport(None, recorder, tcp_port=self.port)
        return ObservedTransport(self.client_sock, recorder, tcp_port=None)

    def close(self) -> None:
        try:
            if self.server is not None:
                self.server.shutdown()
                self.server.server_close()
        except Exception:  # noqa: BLE001
            pass
        for sock in (self.client_sock, self.server_sock):
            if sock is not None:
                try:
                    sock.close()
                except Exception:  # noqa: BLE001
                    pass
        if self.thread is not None:
            self.thread.join(timeout=2)


# ---------------------------------------------------------------------------
# Client-side observation transport (real entry, only observation hooks)
# ---------------------------------------------------------------------------

class PairHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection over a pre-connected socketpair end."""

    def __init__(self, sock: socket.socket):
        super().__init__("xmlrpc-pair", timeout=30)
        self._pair_sock = sock

    def connect(self):  # noqa: D401 - stdlib hook
        self.sock = self._pair_sock


class ObservedTransport(xc.Transport):
    def __init__(self, pair_sock=None, recorder=None, tcp_port=None):
        super().__init__()
        self._pair_sock = pair_sock
        self._tcp_port = tcp_port
        self._recorder = recorder if recorder is not None else {}

    def make_connection(self, host):
        if self._connection and host == self._connection[0]:
            return self._connection[1]
        if self._pair_sock is not None:
            conn: http.client.HTTPConnection = PairHTTPConnection(self._pair_sock)
        else:
            conn = http.client.HTTPConnection("127.0.0.1", self._tcp_port, timeout=30)
        self._connection = (host, conn)
        return conn

    def getparser(self):
        parser, target = super().getparser()
        fed_parts: list[bytes] = []
        parser_record = {
            "parser_class": fqcn(type(parser)),
            "parser_mro": [fqcn(cls) for cls in type(parser).__mro__],
            "parser_id": id(parser),
            "underlying_expat_parser": fqcn(getattr(parser, "_parser", None) and type(parser._parser)),
            "target_class": fqcn(type(target)),
            "feed_chunk_lengths": [],
        }
        original_feed = parser.feed

        def traced_feed(data):
            parser_record["feed_chunk_lengths"].append(len(data))
            fed_parts.append(bytes(data))
            return original_feed(data)

        parser.feed = traced_feed
        self._recorder["parser"] = parser_record
        self._recorder["_fed_parts"] = fed_parts
        return parser, target


# ---------------------------------------------------------------------------
# Observation hooks
# ---------------------------------------------------------------------------

class ReadTrace:
    def __init__(self, recorder: dict):
        self.recorder = recorder
        self.original_http_read = http.client.HTTPResponse.read
        self.http_reads: list[dict] = []
        self.raw_parts: list[bytes] = []
        self.wrapper_init_original = None
        self.wrapper_class = None
        self.wrapper_info: dict = {}

    def install(self):
        trace = self

        def traced_http_read(self, amt=None):  # noqa: ANN001
            data = trace.original_http_read(self, amt)
            trace.http_reads.append(
                {
                    "asked_bytes": None if amt is None else int(amt),
                    "returned_bytes": len(data) if data is not None else None,
                    "status": getattr(self, "status", None),
                    "content_encoding": (
                        self.headers.get("Content-Encoding", "")
                        if getattr(self, "headers", None) is not None
                        else None
                    ),
                }
            )
            if data:
                trace.raw_parts.append(bytes(data))
            return data

        http.client.HTTPResponse.read = traced_http_read

        wrapper_cls = xc.GzipDecodedResponse
        self.wrapper_class = wrapper_cls
        self.wrapper_info = {
            "class": fqcn(wrapper_cls),
            "class_module": getattr(wrapper_cls, "__module__", None),
            "instantiated": False,
            "instance_type": None,
            "limit_attr": None,
            "readlength_after_init": None,
            "read_calls": [],
        }
        self.recorder["gzip_stream"] = self.wrapper_info
        original_init = wrapper_cls.__init__
        self.wrapper_init_original = original_init
        trace_ref = self

        def traced_wrapper_init(self, response, *args, **kwargs):  # noqa: ANN001
            result = original_init(self, response, *args, **kwargs)
            info = trace_ref.wrapper_info
            info["instantiated"] = True
            info["instance_type"] = fqcn(type(self))
            info["limit_attr"] = getattr(self, "limit", "<no limit attribute>")
            info["readlength_after_init"] = getattr(self, "readlength", None)
            original_read = self.read

            def traced_wrapper_read(n, _original_read=original_read):
                data = _original_read(n)
                info["read_calls"].append(
                    {
                        "asked_bytes": int(n),
                        "returned_bytes": len(data),
                        "cumulative_readlength": getattr(self, "readlength", None),
                        "limit": getattr(self, "limit", None),
                    }
                )
                return data

            self.read = traced_wrapper_read
            return result

        wrapper_cls.__init__ = traced_wrapper_init
        return self

    def restore(self):
        http.client.HTTPResponse.read = self.original_http_read
        if self.wrapper_class is not None and self.wrapper_init_original is not None:
            self.wrapper_class.__init__ = self.wrapper_init_original


def interface_snapshot() -> dict:
    return {
        "xmlrpc_client.FastParser": fqcn(xc.FastParser),
        "xmlrpc_client.GzipDecodedResponse": fqcn(xc.GzipDecodedResponse),
        "xmlrpc_client.gzip_decode": fqcn(xc.gzip_decode),
        "xmlrpc.server.gzip_decode": fqcn(xs.gzip_decode),
    }


def apply_mode(mode: str) -> dict:
    state: dict = {"mode": mode, "defusedxml_imported": False, "assignments": []}
    if mode == "baseline":
        return state
    import defusedxml.xmlrpc as dx

    state["defusedxml_imported"] = True
    state["defusedxml_xmlrpc_file"] = str(Path(dx.__file__).resolve())
    state["patch_max_data"] = dx.MAX_DATA
    state["patch_max_data_bytes"] = int(dx.MAX_DATA)

    if mode == "both":
        dx.monkey_patch()
        state["action"] = "defusedxml.xmlrpc.monkey_patch()"
        state["assignments"] = [
            "xmlrpc.client.FastParser = DefusedExpatParser",
            "xmlrpc.client.GzipDecodedResponse = DefusedGzipDecodedResponse",
            "xmlrpc.client.gzip_decode = defused_gzip_decode",
            "xmlrpc.server.gzip_decode = defused_gzip_decode",
        ]
    elif mode == "wrap-only":
        xc.GzipDecodedResponse = dx.DefusedGzipDecodedResponse
        xc.gzip_decode = dx.defused_gzip_decode
        xs.gzip_decode = dx.defused_gzip_decode
        state["action"] = "manual gzip layer only (no FastParser change)"
        state["assignments"] = [
            "xmlrpc.client.GzipDecodedResponse = DefusedGzipDecodedResponse",
            "xmlrpc.client.gzip_decode = defused_gzip_decode",
            "xmlrpc.server.gzip_decode = defused_gzip_decode",
        ]
    elif mode == "parser-only":
        xc.FastParser = dx.DefusedExpatParser
        state["action"] = "manual parser selection only"
        state["assignments"] = ["xmlrpc.client.FastParser = DefusedExpatParser"]
    else:
        raise ValueError(f"unknown mode {mode!r}")
    state["interface_after_init"] = interface_snapshot()
    return state


def finalize_chain(record: dict, trace: ReadTrace) -> None:
    parser = record.get("parser")
    fed_parts = record.pop("_fed_parts", [])
    raw_parts = trace.raw_parts
    if parser is not None:
        fed = b"".join(fed_parts)
        parser["feed_bytes_length"] = len(fed)
        parser["feed_bytes_sha256"] = hashlib.sha256(fed).hexdigest()
        parser["feed_preview_repr"] = repr(fed[:200])
        if record["encoding"] == "plain":
            body = b"".join(raw_parts)
            record["plain_chain"] = {
                "http_body_length": len(body),
                "http_body_sha256": hashlib.sha256(body).hexdigest(),
                "parser_fed_equals_http_body": fed == body,
            }
        else:
            wire = b"".join(raw_parts)
            chain = {"wire_gzip_length": len(wire), "wire_gzip_sha256": hashlib.sha256(wire).hexdigest()}
            try:
                decompressed = gzip.decompress(wire)
                chain.update(
                    {
                        "gunzip_length": len(decompressed),
                        "gunzip_sha256": hashlib.sha256(decompressed).hexdigest(),
                        "parser_fed_equals_gunzip": fed == decompressed,
                        "gunzip_preview_repr": repr(decompressed[:200]),
                    }
                )
            except Exception as exc:  # noqa: BLE001
                chain["gunzip_error"] = f"{fqcn(type(exc))}: {exc}"
            record["gzip_chain"] = chain
    record["http_response_reads"] = trace.http_reads


def run_one_call(encoding: str, phase: str) -> dict:
    record: dict = {"phase": phase, "encoding": encoding}
    endpoint = ServerEndpoint(encoding)
    try:
        endpoint_info = endpoint.start()
        record["server_endpoint"] = endpoint_info
        recorder: dict = {}
        trace = ReadTrace(recorder).install()
        transport = endpoint.client_transport(recorder)
        proxy = xc.ServerProxy(
            f"http://xmlrpc-pair{RPC_PATH}" if endpoint.backend == "socketpair"
            else f"http://127.0.0.1:{endpoint.port}{RPC_PATH}",
            transport=transport,
            allow_none=True,
        )
        started = time.time()
        try:
            result = proxy.echo(SHORT_MARKER)
            record["ok"] = True
            record["result"] = result
            record["result_type"] = fqcn(type(result))
            record["result_matches_marker"] = result == SHORT_MARKER
        except BaseException as exc:  # noqa: BLE001
            record["ok"] = False
            record["error_type"] = fqcn(type(exc))
            record["error_message"] = str(exc)
            record["traceback"] = traceback.format_exc()
        finally:
            record["elapsed_ms"] = round((time.time() - started) * 1000, 2)
            trace.restore()
            try:
                transport.close()
            except Exception:  # noqa: BLE001
                pass
        record.update(recorder)
        finalize_chain(record, trace)
        record["server_callback_calls"] = endpoint.callback_records()
        record["server_fallback_notes"] = endpoint.fallback_notes
        record["server_thread_errors"] = endpoint.errors
        return record
    finally:
        endpoint.close()


def run_rollback(encoding: str) -> dict:
    import defusedxml.xmlrpc as dx

    pre_snapshot = interface_snapshot()
    original_fast_parser = xc.FastParser
    record = {
        "mode": "rollback",
        "encoding": encoding,
        "defusedxml_imported": True,
        "defusedxml_xmlrpc_file": str(Path(dx.__file__).resolve()),
        "pre_patch_snapshot": pre_snapshot,
        "call_patched": None,
        "identity_checks": None,
        "call_after_rollback": None,
        "post_rollback_snapshot": None,
    }
    dx.monkey_patch()
    record["patched_snapshot"] = interface_snapshot()
    record["call_patched"] = run_one_call(encoding, "patched_after_monkey_patch")

    dx.unmonkey_patch()
    record["post_rollback_snapshot"] = interface_snapshot()
    record["identity_checks"] = {
        "FastParser_restored_to_pre_patch_object": xc.FastParser is original_fast_parser,
        "FastParser_is_stdlib_none": xc.FastParser is None,
        "GzipDecodedResponse_is_original": xc.GzipDecodedResponse is dx._OrigGzipDecodedResponse,
        "gzip_decode_client_is_original": xc.gzip_decode is dx._orig_gzip_decode,
        "gzip_decode_server_is_original": xs.gzip_decode is dx._orig_gzip_decode,
        "unmonkey_patch_source": fqcn(dx.unmonkey_patch),
    }
    record["call_after_rollback"] = run_one_call(encoding, "post_unmonkey_patch")
    record["all_identity_checks_pass"] = all(record["identity_checks"].values())
    return record


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", required=True, choices=["baseline", "both", "wrap-only", "parser-only", "rollback"])
    parser.add_argument("--encoding", required=True, choices=["plain", "gzip"])
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    evidence: dict = {
        "question_id": "FB-20261205-WORK-58428",
        "probe": "deploy_validation/replay_client.py",
        "pid": os.getpid(),
        "python_version": sys.version.split()[0],
        "python_executable": sys.executable,
        "cwd": os.getcwd(),
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "short_marker": SHORT_MARKER,
    }
    try:
        if args.mode == "rollback":
            evidence.update(run_rollback(args.encoding))
        else:
            init_state = apply_mode(args.mode)
            evidence.update(init_state)
            evidence["interface_after_init"] = interface_snapshot()
            evidence["call"] = run_one_call(args.encoding, f"{args.mode}_entry")
            call = evidence["call"]
            evidence["scenario_pass"] = bool(
                call.get("ok")
                and call.get("result_matches_marker")
                and call.get("server_callback_calls")
                and call["server_callback_calls"][-1].get("ok")
                and call["server_callback_calls"][-1].get("result_repr") == safe_repr(SHORT_MARKER)
            )
        evidence["fatal"] = None
        return_code = 0
    except BaseException as exc:  # noqa: BLE001
        evidence["fatal"] = {
            "error_type": fqcn(type(exc)),
            "error_message": str(exc),
            "traceback": traceback.format_exc(),
        }
        return_code = 2

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(evidence, ensure_ascii=False, indent=2, default=str))
    print(json.dumps(evidence, ensure_ascii=False, indent=2, default=str))
    return return_code


if __name__ == "__main__":
    raise SystemExit(main())
