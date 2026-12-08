"""Minimal TCP forwarder so stock RQ tests hardcoding 127.0.0.1:6379 can reach
the disposable lab Redis (LAB_OLD_HOST:LAB_OLD_PORT) inside a lab client."""
import os
import socket
import threading
import socketserver

TARGET_HOST = os.environ.get('PROXY_TARGET_HOST', os.environ.get('LAB_OLD_HOST', '127.0.0.1'))
TARGET_PORT = int(os.environ.get('PROXY_TARGET_PORT', os.environ.get('LAB_OLD_PORT', '6379')))
LISTEN_HOST = os.environ.get('PROXY_LISTEN_HOST', '127.0.0.1')
LISTEN_PORT = int(os.environ.get('PROXY_LISTEN_PORT', '6379'))


def pump(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        with __import__('contextlib').suppress(OSError):
            dst.shutdown(socket.SHUT_WR)


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            upstream = socket.create_connection((TARGET_HOST, TARGET_PORT), timeout=10)
        except OSError:
            return
        upstream.settimeout(None)
        self.request.settimeout(None)
        t1 = threading.Thread(target=pump, args=(self.request, upstream), daemon=True)
        t2 = threading.Thread(target=pump, args=(upstream, self.request), daemon=True)
        t1.start(); t2.start()
        t1.join(); t2.join()
        with __import__('contextlib').suppress(OSError):
            upstream.close()


class Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == '__main__':
    server = Server((LISTEN_HOST, LISTEN_PORT), Handler)
    print(f'redis-proxy {LISTEN_HOST}:{LISTEN_PORT} -> {TARGET_HOST}:{TARGET_PORT}', flush=True)
    server.serve_forever()
