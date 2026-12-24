#!/usr/bin/env python3
"""Reference web application for the ct-wrap browser tests.

An ordinary, old-fashioned HTTP/1.1 application: cookie login with a CSRF token, form posts,
multipart upload, downloads, redirects, chunked answers, server-sent events. It knows nothing
about ct-wrap and must never have to: the tests reach it through the tunnel unchanged.

    app.py PORT
"""
import hashlib
import json
import secrets
import select
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

SESSIONS = {}
SLOW = []  # requests of /slowhead that are waiting now


def pattern(n):
    """n deterministic bytes; the test computes the same."""
    block = bytes((i * 7 + 3) % 251 for i in range(4096))
    return (block * (n // 4096 + 1))[:n]


PAGE = """<!doctype html><html><head><meta charset="utf-8"><title>%s</title></head><body>%s</body></html>"""


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        sys.stderr.write("app: " + fmt % args + "\n")

    def cookies(self):
        out = {}
        for part in self.headers.get("Cookie", "").split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                out[k] = v
        return out

    def user(self):
        return SESSIONS.get(self.cookies().get("sid"))

    def send(self, status, body, ctype="text/html; charset=utf-8", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def redirect(self, where, status=302, headers=()):
        self.send(status, "", headers=[("Location", where), *headers])

    def body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", "0")))

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        url = urlparse(self.path)
        q = parse_qs(url.query)
        if url.path == "/login":
            token = self.cookies().get("csrftoken") or secrets.token_hex(16)
            form = (
                '<h1>Login</h1><form method="post" action="/login">'
                '<input name="user"><input name="password" type="password">'
                '<input type="hidden" name="csrf" value="%s"><button id="go">Sign in</button></form>' % token
            )
            return self.send(200, PAGE % ("Login", form), headers=[("Set-Cookie", "csrftoken=%s; Path=/; SameSite=Lax" % token)])
        if url.path == "/app.js":
            js = (
                "fetch('/api/whoami').then(r => r.json()).then(j => { document.getElementById('who').textContent = j.user; });\n"
                "const es = new EventSource('/events'); let n = 0;\n"
                "es.onmessage = (e) => { document.getElementById('ticks').textContent = String(++n) + ' ' + e.data; };\n"
            )
            return self.send(200, js, "text/javascript")
        if url.path == "/headers":
            return self.send(200, json.dumps({k.lower(): v for k, v in self.headers.items()}), "application/json")
        if url.path == "/sets":
            # Everything an application may put in an answer that a page of the application must never be handed
            # back by the key origin: cookies (HttpOnly or not), their legacy form, credentials.
            return self.send(
                200,
                "sets",
                "text/plain",
                [
                    ("Set-Cookie", "hidden=top-secret-cookie; Path=/; HttpOnly"),
                    ("Set-Cookie", "seen=visible-cookie; Path=/"),
                    ("Set-Cookie2", "legacy=old; Path=/"),
                    ("Authorization", "Bearer app-secret-token"),
                    ("Proxy-Authorization", "Basic cHJveHk6c2VjcmV0"),
                    ("X-Plain", "stays"),
                ],
            )
        if url.path == "/slowhead":
            # An application that takes its time before it says anything: no head for `s` seconds. It stops
            # when the connection is closed; /slowhead-waiting says how many are still at it.
            SLOW.append(self)
            try:
                gone, _, _ = select.select([self.connection], [], [], float(q.get("s", ["10"])[0]))
            finally:
                SLOW.remove(self)
            if gone:
                self.close_connection = True
                return None
            return self.send(200, "slow", "text/plain")
        if url.path == "/slowhead-waiting":
            return self.send(200, str(len(SLOW)), "text/plain")
        if url.path == "/plain":
            # `n` bytes at once, for everybody.
            return self.send(200, pattern(int(q.get("n", ["1000"])[0])), "application/octet-stream")
        if url.path == "/clear-site-data":
            # An application's logout that asks the browser to drop its storage.
            return self.send(200, "cleared", "text/plain", headers=[("Clear-Site-Data", '"storage", "cache"')])
        if url.path == "/logout":
            SESSIONS.pop(self.cookies().get("sid"), None)
            return self.redirect("/login", headers=[("Set-Cookie", "sid=; Path=/; Max-Age=0")])
        if self.user() is None:
            if url.path.startswith("/api/"):
                return self.send(401, '{"error":"login"}', "application/json")
            return self.redirect("/login")
        if url.path == "/":
            html = (
                '<h1>Hello <span id="user">%s</span></h1><p>whoami: <span id="who"></span></p><p>ticks: <span id="ticks"></span></p>'
                '<form method="post" action="/upload" enctype="multipart/form-data"><input type="file" name="f" id="file">'
                '<button id="send">Upload</button></form><script src="/app.js"></script>' % self.user()
            )
            return self.send(200, PAGE % ("Home", html))
        if url.path == "/api/whoami":
            doc = {"user": self.user(), "cookie": self.headers.get("Cookie", ""), "host": self.headers.get("Host", "")}
            return self.send(200, json.dumps(doc), "application/json")
        if url.path == "/uploaded":
            return self.send(200, PAGE % ("Uploaded", '<p id="result">%s %s</p>' % (q["sha"][0], q["len"][0])))
        if url.path == "/download":
            n = int(q.get("n", ["1000"])[0])
            return self.send(200, pattern(n), "application/octet-stream", [("Content-Disposition", 'attachment; filename="blob.bin"')])
        if url.path.startswith("/redirect/"):
            n = int(url.path.rsplit("/", 1)[1])
            return self.redirect("/redirect/%d" % (n - 1) if n > 1 else "/api/whoami")
        if url.path == "/slowpage":
            # An HTML document whose first bytes come at once and the rest later: the browser starts the new
            # page (and ends the old one) before the body is there.
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for part, wait in ((b"<!doctype html><title>slow</title><h1>slow</h1>", 0.5), (b"<p id=\"end\">end</p>", 0)):
                self.wfile.write(b"%x\r\n%s\r\n" % (len(part), part))
                self.wfile.flush()
                time.sleep(wait)
            self.wfile.write(b"0\r\n\r\n")
            return None
        if url.path == "/bigpage":
            n = int(q.get("n", ["1000000"])[0])
            rows = b"".join(b"<p>row %d</p>\n" % i for i in range(n // 16))
            return self.send(200, b"<!doctype html><title>big</title>" + rows + b"<p id=\"end\">end</p>")
        if url.path == "/chunked":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for i in range(20):
                part = ("part %d;" % i).encode()
                self.wfile.write(b"%x\r\n%s\r\n" % (len(part), part))
                self.wfile.flush()
                time.sleep(0.01)
            self.wfile.write(b"0\r\n\r\n")
            return None
        if url.path == "/until-close":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(b"no length, ")
            self.wfile.flush()
            time.sleep(0.05)
            self.wfile.write(b"ends with the connection")
            self.close_connection = True
            return None
        if url.path == "/events":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True
            try:
                for i in range(600):
                    self.wfile.write(("data: tick %d\n\n" % i).encode())
                    self.wfile.flush()
                    time.sleep(0.2)
            except OSError:
                pass
            return None
        return self.send(404, PAGE % ("Not found", "<h1>Not found</h1>"))

    def do_POST(self):
        url = urlparse(self.path)
        body = self.body()
        if url.path == "/login":
            form = parse_qs(body.decode())
            token = self.cookies().get("csrftoken")
            if not token or form.get("csrf", [""])[0] != token:
                return self.send(403, PAGE % ("Forbidden", "<h1>CSRF token missing</h1>"))
            if form.get("password", [""])[0] != "correct horse":
                return self.send(403, PAGE % ("Forbidden", "<h1>Wrong password</h1>"))
            sid = secrets.token_hex(16)
            SESSIONS[sid] = form.get("user", ["?"])[0]
            return self.redirect("/", 303, [("Set-Cookie", "sid=%s; Path=/; HttpOnly; SameSite=Strict" % sid)])
        if self.user() is None:
            return self.send(401, '{"error":"login"}', "application/json")
        if url.path == "/api/echo":
            if self.headers.get("X-CSRF") != self.cookies().get("csrftoken"):
                return self.send(403, '{"error":"csrf"}', "application/json")
            doc = {"len": len(body), "sha256": hashlib.sha256(body).hexdigest(), "type": self.headers.get("Content-Type", ""),
                   "origin": self.headers.get("Origin", "")}
            return self.send(200, json.dumps(doc), "application/json")
        if url.path == "/upload":
            boundary = self.headers["Content-Type"].split("boundary=")[1].encode()
            part = body.split(b"--" + boundary)[1]
            data = part.split(b"\r\n\r\n", 1)[1][:-2]
            return self.redirect("/uploaded?sha=%s&len=%d" % (hashlib.sha256(data).hexdigest(), len(data)), 303)
        return self.send(404, "not found", "text/plain")


if __name__ == "__main__":
    server = ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler)
    server.daemon_threads = True
    print("ready", flush=True)
    server.serve_forever()
