"""Tiny tenant application tier (standard library only).
GET /        -> increments a hit counter stored in the tenant's Redis and returns JSON
GET /health  -> liveness check
The Redis call is a raw RESP command over TCP, so no pip packages are needed.
"""
import http.server, json, os, socket

TENANT = os.getenv("TENANT", "?")
DB_HOST = os.getenv("DB_HOST", "db")
DB_PORT = int(os.getenv("DB_PORT", "6379"))
PORT = int(os.getenv("PORT", "8080"))


def redis_cmd(*args):
    payload = "*%d\r\n" % len(args) + "".join("$%d\r\n%s\r\n" % (len(a), a) for a in args)
    with socket.create_connection((DB_HOST, DB_PORT), timeout=2) as s:
        s.sendall(payload.encode())
        return s.recv(1024).decode().strip()


class Handler(http.server.BaseHTTPRequestHandler):
    def _send(self, code, obj):
        body = (json.dumps(obj) + "\n").encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/health":
            return self._send(200, {"status": "ok", "tenant": TENANT})
        try:
            hits = int(redis_cmd("INCR", "hits").lstrip(":"))
            self._send(200, {"tenant": TENANT, "hits": hits,
                             "app": socket.gethostname(),
                             "db": socket.gethostbyname(DB_HOST)})
        except Exception as exc:  # database unreachable
            self._send(503, {"tenant": TENANT, "error": str(exc)})


if __name__ == "__main__":
    http.server.ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
