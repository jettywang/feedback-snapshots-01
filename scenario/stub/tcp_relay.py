import socket, threading, os
LISTEN = ("127.0.0.1", 7419)
TARGET = (os.environ["LAB_OLD_HOST"], int(os.environ.get("LAB_OLD_PORT", "7419")))
ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
ls.bind(LISTEN); ls.listen(32)
def pipe(a, b):
    try:
        while True:
            data = a.recv(65536)
            if not data: break
            b.sendall(data)
    except OSError:
        pass
    finally:
        for s in (a, b):
            try: s.shutdown(socket.SHUT_RDWR)
            except OSError: pass
            try: s.close()
            except OSError: pass
while True:
    c, _ = ls.accept()
    try:
        u = socket.create_connection(TARGET, timeout=8)
    except OSError:
        c.close(); continue
    threading.Thread(target=pipe, args=(c, u), daemon=True).start()
    threading.Thread(target=pipe, args=(u, c), daemon=True).start()
