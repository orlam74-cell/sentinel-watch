"""Forward TCP from the docker bridge gateway to the local egress proxy (test environment only)."""
import socket, sys, threading
LISTEN = (sys.argv[1], int(sys.argv[2]))
TARGET = ("127.0.0.1", int(sys.argv[3]))
def pipe(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d:
                break
            b.sendall(d)
    except OSError:
        pass
    finally:
        for s in (a, b):
            try: s.shutdown(socket.SHUT_RDWR)
            except OSError: pass
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); srv.bind(LISTEN); srv.listen(64)
while True:
    c, _ = srv.accept()
    try:
        t = socket.create_connection(TARGET)
    except OSError:
        c.close(); continue
    threading.Thread(target=pipe, args=(c, t), daemon=True).start()
    threading.Thread(target=pipe, args=(t, c), daemon=True).start()
