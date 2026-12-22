#!/usr/bin/env python3
"""Android detection lab. Run: python3 server.py  (standard library only)"""
import argparse
import json
import secrets
import ssl
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from analyzer import analyze

STATIC = Path(__file__).parent / "static"
FILES = {"/": ("index.html", "text/html"), "/collect.js": ("collect.js", "text/javascript")}
HINTS = "Sec-CH-UA-Platform-Version, Sec-CH-UA-Model, Sec-CH-UA-Arch, Sec-CH-UA-Full-Version-List"
NONCES = {}  # nonce -> issue time
TTL = 120


class Handler(BaseHTTPRequestHandler):
    def reply(self, code, body, ctype="application/json"):
        if not isinstance(body, bytes):
            body = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", f"{ctype}; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Accept-CH", HINTS)
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/nonce":
            now = time.time()
            for key, issued in list(NONCES.items()):
                if now - issued > TTL:
                    NONCES.pop(key, None)
            nonce = secrets.token_urlsafe(16)
            NONCES[nonce] = now
            return self.reply(200, {"nonce": nonce})
        entry = FILES.get(self.path.split("?")[0])
        if not entry:
            return self.reply(404, {"error": "not found"})
        self.reply(200, (STATIC / entry[0]).read_bytes(), entry[1])

    def do_POST(self):
        if self.path != "/api/analyze":
            return self.reply(404, {"error": "not found"})
        try:
            length = int(self.headers.get("Content-Length", 0))
            if not 0 < length <= 100_000:
                raise ValueError("bad size")
            data = json.loads(self.rfile.read(length))
            issued = NONCES.pop(data.get("nonce"), None)
            if issued is None or time.time() - issued > TTL:
                return self.reply(403, {"error": "nonce missing, reused or expired"})
            report = analyze(data.get("client"), dict(self.headers))
        except (ValueError, TypeError, AttributeError):
            return self.reply(400, {"error": "malformed request"})
        report["headers"] = {k: v for k, v in self.headers.items()
                             if k.lower().startswith("sec-") or k.lower() in ("user-agent", "accept-language")}
        report["ip"] = self.client_address[0]
        self.reply(200, report)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--port", type=int, default=8000)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--cert")
    p.add_argument("--key")
    a = p.parse_args()
    srv = ThreadingHTTPServer((a.host, a.port), Handler)
    if a.cert:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(a.cert, a.key)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    print(f"http{'s' if a.cert else ''}://{a.host}:{a.port}")
    srv.serve_forever()
