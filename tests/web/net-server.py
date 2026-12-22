"""Serve raw HTTP responses for the network scenarios and log every raw request.

SITE_DIR/server.json maps a request target to {"raw": FILE, "then": "keep"|"close"|"hang"}.
FILE is written byte for byte. "close" closes the connection after it, "hang" keeps it open for
"seconds" without reading. Unknown targets get an empty 404 and the connection closes.
Each request is logged as {"conn": N, "raw": request bytes as latin-1}, N counting accepted
connections from 0. Engine tests replay the same files in-process (web::client tests).
Usage: net-server.py SITE_DIR PORT LOG
"""
import json, socket, sys, threading, time
from pathlib import Path

site, port, log = Path(sys.argv[1]), int(sys.argv[2]), open(sys.argv[3], "a", buffering=1)
routes = json.loads((site / "server.json").read_text())
NOT_FOUND = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"


def read_request(conn, buf):
    while b"\r\n\r\n" not in buf:
        data = conn.recv(65536)
        if not data:
            return None, buf
        buf += data
    head, _, rest = buf.partition(b"\r\n\r\n")
    length = 0
    for line in head.split(b"\r\n")[1:]:
        name, _, value = line.partition(b":")
        if name.strip().lower() == b"content-length":
            length = int(value.strip())
    while len(rest) < length:
        data = conn.recv(65536)
        if not data:
            break
        rest += data
    return head + b"\r\n\r\n" + rest[:length], rest[length:]


def serve(conn, number):
    buf = b""
    with conn:
        while True:
            request, buf = read_request(conn, buf)
            if request is None:
                return
            log.write(json.dumps({"conn": number, "raw": request.decode("latin-1")}) + "\n")
            route = routes.get(request.split(b" ", 2)[1].decode("latin-1"))
            if route is None:
                conn.sendall(NOT_FOUND)
                return
            conn.sendall((site / route["raw"]).read_bytes())
            if route["then"] == "close":
                return
            if route["then"] == "hang":
                time.sleep(route["seconds"])
                return


server = socket.create_server(("127.0.0.1", port))
for number in range(1 << 30):
    conn, _ = server.accept()
    threading.Thread(target=serve, args=(conn, number), daemon=True).start()
