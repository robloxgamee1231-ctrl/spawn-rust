import sys

src, dst = sys.argv[1], sys.argv[2]
text = open(src, "r", encoding="utf-8").read()


def sub(old, new):
    global text
    if old not in text:
        raise SystemExit("patch target not found: " + old.splitlines()[0][:60])
    text = text.replace(old, new, 1)


sub(
    r'''import http.client
import os
import select
import socket
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

KEY = os.environ.get("RELAY_KEY", "")''',
    r'''import http.client
import os
import select
import socket
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

KEY = os.environ.get("RELAY_KEY", "")
UPSTREAM_PROXY = os.environ.get("UPSTREAM_PROXY", "").strip()''',
)

sub(
    r'''WS_SKIP = {
    "host", "connection", "upgrade", "content-length", "accept-encoding",
    "cdn-loop", "forwarded", "true-client-ip", "via", "x-real-ip", "origin",
}


class Handler(BaseHTTPRequestHandler):''',
    r'''WS_SKIP = {
    "host", "connection", "upgrade", "content-length", "accept-encoding",
    "cdn-loop", "forwarded", "true-client-ip", "via", "x-real-ip", "origin",
}


def _proxy_addr():
    if not UPSTREAM_PROXY:
        return None
    u = urlsplit(UPSTREAM_PROXY if "://" in UPSTREAM_PROXY else "http://" + UPSTREAM_PROXY)
    if not u.hostname:
        return None
    return (u.hostname, u.port or 8080)


PROXY_ADDR = _proxy_addr()


def open_tunnel(host, port, timeout=30):
    proxy = PROXY_ADDR
    if proxy is None:
        return socket.create_connection((host, port), timeout=timeout)
    sock = socket.create_connection(proxy, timeout=timeout)
    try:
        req = "CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\nProxy-Connection: keep-alive\r\n\r\n" % (
            host, port, host, port,
        )
        sock.sendall(req.encode("ascii"))
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                raise OSError("proxy closed the connection")
            buf += chunk
            if len(buf) > 65536:
                raise OSError("proxy reply too large")
        head = buf.partition(b"\r\n\r\n")[0]
        first = head.split(b"\r\n", 1)[0]
        parts = first.split(b" ", 2)
        if len(parts) < 2 or parts[1] != b"200":
            raise OSError("proxy CONNECT failed: " + first.decode("latin1", "replace"))
        return sock
    except Exception:
        try:
            sock.close()
        except Exception:
            pass
        raise


def open_tls(host, port=443, timeout=30):
    sock = open_tunnel(host, port, timeout=timeout)
    try:
        tls = ssl.create_default_context().wrap_socket(sock, server_hostname=host)
        tls.settimeout(timeout)
        return tls
    except Exception:
        try:
            sock.close()
        except Exception:
            pass
        raise


class UpstreamHTTPSConnection(http.client.HTTPSConnection):
    def connect(self):
        self.sock = open_tls(self.host, self.port or 443, timeout=self.timeout or 30)


class Handler(BaseHTTPRequestHandler):''',
)

sub(
    r'''        try:
            raw = socket.create_connection((host, 443), timeout=30)
            up = ssl.create_default_context().wrap_socket(raw, server_hostname=host)
            lines = [''',
    r'''        try:
            up = open_tls(host, 443, timeout=30)
            lines = [''',
)

sub(
    r'''        if not KEY or self.headers.get("x-relay-key", "") != KEY:
            return self._reply(403, b"forbidden\n")
        host = "www.spawn.co"''',
    r'''        if not KEY or self.headers.get("x-relay-key", "") != KEY:
            return self._reply(403, b"forbidden\n")
        if clean in ("/__warp", "/warpz"):
            if self.command not in ("GET", "HEAD"):
                return self._reply(405, b"method not allowed\n")
            try:
                conn = UpstreamHTTPSConnection("www.cloudflare.com", 443, timeout=25)
                conn.request(
                    "GET", "/cdn-cgi/trace",
                    headers={"Host": "www.cloudflare.com", "User-Agent": "relay-warp-check"},
                )
                resp = conn.getresponse()
                body = resp.read(2048)
                status = resp.status
                conn.close()
                return self._reply(200 if status == 200 else 502, body)
            except Exception as e:
                return self._reply(502, ("warp check failed: " + str(e) + "\n").encode())
        host = "www.spawn.co"''',
)

sub(
    r'''            conn = http.client.HTTPSConnection(host, 443, timeout=120)
            conn.request(self.command, path, body=body, headers=headers)''',
    r'''            conn = UpstreamHTTPSConnection(host, 443, timeout=120)
            conn.request(self.command, path, body=body, headers=headers)''',
)

open(dst, "w", encoding="utf-8", newline="\n").write(text)
