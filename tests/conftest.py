"""A local HTTP fixture so the tests never touch the internet."""
import http.server
import os
import socketserver
import threading
import urllib.parse

import pytest

ROOT = os.path.join(os.path.dirname(__file__), "fixture_root")

PAGES = {
    "/": '<html><body><a href="/search?q=test">Search</a>'
         '<a href="/item?id=1">Item</a><a href="/view?file=/etc/passwd">View</a>'
         '<a href="/go?redirect=/home">Go</a><a href="/login">Sign in</a>'
         '<script src="/app.js"></script></body></html>',
    "/app.js": 'var cfg = { apiKey: "AKIAABCDEFGHIJKLMNOP" };'
               'fetch("/api/v1/users"); fetch("/api/v1/orders?limit=10");',
    "/.env": "DB_PASSWORD=hunter2\nAPP_KEY=abcd1234\n",
    "/.git/HEAD": "ref: refs/heads/main\n",
    "/a": '<html><body><a href="/b">b</a><a href="http://other.example/x">out</a></body></html>',
    "/b": '<html><body><a href="/c">c</a></body></html>',
    "/c": "<html><body>leaf</body></html>",
}


class Handler(http.server.BaseHTTPRequestHandler):
    def _send(self, body, status=200, headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802 - the base class names it this way
        parts = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qs(parts.query)
        if parts.path == "/search":
            self._send("<html><body>results for {}</body></html>".format(query.get("q", [""])[0]))
        elif parts.path == "/item":
            value = query.get("id", [""])[0]
            if "'" in value or '"' in value:
                self._send(f"<html><body>You have an error in your SQL syntax near '{value}'"
                           "</body></html>")
            else:
                self._send(f"<html><body>item {value}</body></html>")
        elif parts.path == "/view":
            target = os.path.join(ROOT, query.get("file", [""])[0].lstrip("/"))
            try:
                with open(target, "rb") as handle:
                    self._send(handle.read())
            except OSError:
                self._send("file not found", 404)
        elif parts.path == "/go":
            value = query.get("redirect", [""])[0]
            if value:
                self._send("", 302, {"Location": value})
            else:
                self._send("no redirect")
        elif parts.path == "/login":
            self._send('<html><body><form id="frmSearch" action="/search"><input name="q">'
                       '</form><form id="frmLogin" method="post" action="/login">'
                       '<input name="user"><input type="password" name="pass">'
                       "</form></body></html>")
        elif parts.path in PAGES:
            self._send(PAGES[parts.path])
        else:
            self._send("not found", 404)

    def log_message(self, *args):
        pass


@pytest.fixture(scope="session")
def server():
    socketserver.TCPServer.allow_reuse_address = True
    httpd = socketserver.TCPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    yield base
    httpd.shutdown()
    httpd.server_close()
