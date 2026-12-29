import gzip
import http.client
import os
import select
import socket
import ssl
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

KEY = os.environ.get("RELAY_KEY", "")
ALLOWED_HOSTS = {
    "www.spawn.co",
    "spawn.co",
    "kiln.spawn.co",
    "wall.spawn.co",
    "play.spawn.co",
    "play.bigspawn.net",
}
HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailers", "transfer-encoding", "upgrade", "host",
    "content-length", "accept-encoding", "x-relay-key",
}
def _is_text(ctype):
    c = (ctype or "").lower()
    if "text/event-stream" in c:
        return False
    return (
        c.startswith("text/")
        or "javascript" in c
        or "json" in c
        or "xml" in c
        or "x-component" in c
        or "manifest" in c
    )


WS_SKIP = {
    "host", "connection", "upgrade", "content-length", "accept-encoding",
    "cdn-loop", "forwarded", "true-client-ip", "via", "x-real-ip", "origin",
}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _reply(self, status, body=b"", ctype="text/plain; charset=utf-8"):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        if self.command != "HEAD":
            self.wfile.write(body)

    def _ws(self, host, path):
        up = None
        started = False
        try:
            raw = socket.create_connection((host, 443), timeout=30)
            up = ssl.create_default_context().wrap_socket(raw, server_hostname=host)
            lines = [
                "GET " + path + " HTTP/1.1",
                "Host: " + host,
                "Origin: https://www.spawn.co",
            ]
            for k, v in self.headers.items():
                lk = k.lower()
                if (
                    lk in WS_SKIP
                    or lk.startswith("x-relay")
                    or lk.startswith("cf-")
                    or lk.startswith("x-forwarded-")
                    or lk.startswith("x-vercel-")
                ):
                    continue
                lines.append(k + ": " + v)
            lines.append("Connection: Upgrade")
            lines.append("Upgrade: websocket")
            up.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin1"))
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = up.recv(4096)
                if not chunk:
                    break
                buf += chunk
            head, sep, rest = buf.partition(b"\r\n\r\n")
            if not sep:
                self._reply(502, b"relay ws error: no response\n")
                return
            head_lines = head.split(b"\r\n")
            parts = head_lines[0].split(b" ", 2)
            code = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 502
            if code != 101:
                self._reply(code, rest)
                return
            self.send_response(101, "Switching Protocols")
            for line in head_lines[1:]:
                if b":" not in line:
                    continue
                k, v = line.split(b":", 1)
                lk = k.decode("latin1").strip().lower()
                if lk in ("connection", "upgrade", "transfer-encoding", "content-length"):
                    continue
                self.send_header(k.decode("latin1").strip(), v.decode("latin1").strip())
            self.send_header("Connection", "Upgrade")
            self.send_header("Upgrade", "websocket")
            self.end_headers()
            started = True
            client = self.connection
            client.setblocking(True)
            up.setblocking(True)
            if rest:
                client.sendall(rest)
            while True:
                r, _, _ = select.select([client, up], [], [], 300)
                if not r:
                    return
                for s in r:
                    try:
                        data = s.recv(65536)
                    except (BlockingIOError, InterruptedError):
                        continue
                    if not data:
                        return
                    (up if s is client else client).sendall(data)
        except Exception as e:
            if not started:
                try:
                    self._reply(502, ("relay ws error: " + str(e)).encode())
                except Exception:
                    pass
        finally:
            self.close_connection = True
            if up is not None:
                try:
                    up.close()
                except Exception:
                    pass

    def _do(self):
        raw = self.path
        clean = raw.split("?", 1)[0]
        if clean in ("/health", "/healthz"):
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
        if self.command == "GET" and self.headers.get("upgrade", "").lower() == "websocket":
            return self._ws(host, path)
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
        # Ask Spawn for gzip. The Cloudflare Worker gets the compressed bytes
        # (marked in x-relay-content-encoding) and decodes them, so the
        # Railway-to-Cloudflare hop carries about a fifth of the bytes.
        headers["Accept-Encoding"] = "gzip"
        if "Origin" not in headers:
            headers["Origin"] = "https://www.spawn.co"
        conn = None
        reusable = False
        started = False
        try:
            conn = _take_conn(host)
            if conn is not None:
                try:
                    conn.request(self.command, path, body=body, headers=headers)
                    resp = conn.getresponse()
                except Exception:
                    # A pooled connection can be closed by the server while it
                    # sits idle; drop it and open a fresh one.
                    try:
                        conn.close()
                    except Exception:
                        pass
                    conn = None
            if conn is None:
                conn = _new_conn(host)
                conn.request(self.command, path, body=body, headers=headers)
                resp = conn.getresponse()
            enc = (resp.getheader("content-encoding") or "").lower().strip()
            ctype = resp.getheader("content-type")
            # Pass gzip through for text, without a real Content-Encoding header:
            # then nothing between here and the Worker decodes it early, and
            # the Worker knows the bytes from x-relay-content-encoding.
            keep_gzip = enc == "gzip" and _is_text(ctype)
            self.send_response(resp.status, resp.reason)
            started = True
            for k, v in resp.getheaders():
                lk = k.lower()
                if lk in ("transfer-encoding", "connection", "content-length", "content-encoding"):
                    continue
                self.send_header(k, v)
            if keep_gzip:
                self.send_header("x-relay-content-encoding", "gzip")
            length = resp.getheader("content-length")
            if length is not None and not resp.chunked and (keep_gzip or not enc):
                self.send_header("Content-Length", length)
            else:
                self.close_connection = True
                self.send_header("Connection", "close")
            self.end_headers()
            if self.command == "HEAD":
                resp.read()
            elif keep_gzip or not enc:
                while True:
                    chunk = resp.read1(65536)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
            else:
                # A compressed type we do not pass through (not text): decode
                # it here so the Worker always sees plain bytes.
                raw = resp.read()
                try:
                    if enc == "gzip":
                        raw = gzip.decompress(raw)
                    elif enc == "deflate":
                        raw = zlib.decompress(raw)
                    else:
                        raw = b""
                except Exception:
                    raw = b""
                self.wfile.write(raw)
            # The whole body was sent and read, so the upstream connection can
            # serve the next request while the server keeps it open.
            if not resp.will_close and conn.sock is not None and resp.isclosed():
                reusable = True
        except Exception as e:
            if not started:
                try:
                    self._reply(502, ("relay error: " + str(e)).encode())
                except Exception:
                    pass
        finally:
            if conn is not None:
                if reusable and _put_conn(host, conn):
                    pass
                else:
                    try:
                        conn.close()
                    except Exception:
                        pass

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


import queue
import threading

# A new TLS connection through the WARP tunnel costs several round trips.
# Fully read connections are kept per host and reused by later requests.
_POOL = {}
_POOL_LOCK = threading.Lock()


def _new_conn(host):
    return http.client.HTTPSConnection(host, 443, timeout=120)


def _pool_for(host):
    with _POOL_LOCK:
        q = _POOL.get(host)
        if q is None:
            q = _POOL[host] = queue.LifoQueue(maxsize=8)
        return q


def _take_conn(host):
    try:
        return _pool_for(host).get_nowait()
    except queue.Empty:
        return None


def _put_conn(host, conn):
    try:
        _pool_for(host).put_nowait(conn)
        return True
    except queue.Full:
        return False


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8080"))
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
