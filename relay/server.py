import http.client
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

KEY = os.environ.get("RELAY_KEY", "")
ALLOWED_HOSTS = {"www.spawn.co", "spawn.co", "kiln.spawn.co"}
PAGES = {"/sign-in", "/sign-up", "/forgot-password"}
HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailers", "transfer-encoding", "upgrade", "host",
    "content-length", "accept-encoding",
}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _reply(self, status, body=b"", ctype="text/plain; charset=utf-8"):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _do(self):
        raw = self.path
        clean = raw.split("?", 1)[0]
        if clean == "/healthz":
            return self._reply(200, b"ok\n")
        if not KEY or self.headers.get("x-relay-key", "") != KEY:
            return self._reply(403, b"forbidden\n")
        host = "www.spawn.co"
        path = raw
        if path.startswith("/__host/"):
            rest = path[len("/__host/"):]
            slash = rest.find("/")
            host = rest if slash < 0 else rest[:slash]
            path = "/" if slash < 0 else rest[slash:]
        if host not in ALLOWED_HOSTS:
            return self._reply(400, b"bad host\n")
        p = path.split("?", 1)[0]
        if not (
            p.startswith("/auth/")
            or p == "/auth"
            or p.startswith("/api/auth")
            or p in PAGES
        ):
            return self._reply(404, b"not found\n")
        n = int(self.headers.get("content-length") or 0)
        body = self.rfile.read(n) if n > 0 else None
        if self.command in ("GET", "HEAD"):
            body = None
        headers = {}
        for k, v in self.headers.items():
            lk = k.lower()
            if lk in HOP or lk.startswith("x-relay"):
                continue
            headers[k] = v
        headers["Host"] = host
        headers["Accept-Encoding"] = "identity"
        if "Origin" not in headers:
            headers["Origin"] = "https://www.spawn.co"
        try:
            conn = http.client.HTTPSConnection(host, 443, timeout=45)
            conn.request(self.command, path, body=body, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
            self.send_response(resp.status, resp.reason)
            for k, v in resp.getheaders():
                lk = k.lower()
                if lk in ("transfer-encoding", "connection", "content-length", "content-encoding"):
                    continue
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)
            conn.close()
        except Exception as e:
            self._reply(502, ("relay error: " + str(e)).encode())

    def do_GET(self):
        self._do()

    def do_HEAD(self):
        self._do()

    def do_POST(self):
        self._do()

    def do_PUT(self):
        self._do()

    def do_PATCH(self):
        self._do()

    def do_DELETE(self):
        self._do()

    def do_OPTIONS(self):
        self._do()


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8080"))
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
