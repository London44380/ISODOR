#!/usr/bin/env python3
"""Disposable local test server for ISODOR's demo recording. Fictitious
content only, 127.0.0.1, torn down right after recording.

Simulates a tiny app with one properly-protected endpoint (/api/invoices/42,
403 without the session cookie) and one broken one (/api/users/1, 200 either
way - a classic IDOR), plus two "discovered" paths for --paths to find.
"""
import http.server
import socketserver

SESSION_COOKIE = "session=demo-admin"

PAGES = {
    "/": (200, b"<html><body>fictitious demo app</body></html>"),
    "/admin": (200, b"<html><body>fictitious admin panel (should require auth!)</body></html>"),
    "/backup": (200, b"<html><body>fictitious exposed backup listing</body></html>"),
}

# path -> (status with the session cookie, status without it, body)
DIFF_ENDPOINTS = {
    "/api/users/1": (200, 200, b'{"id":1,"name":"demo user","email":"demo@example.invalid"}'),
    "/api/invoices/42": (200, 403, b'{"error":"forbidden"}'),
}


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path in DIFF_ENDPOINTS:
            status_auth, status_anon, body = DIFF_ENDPOINTS[self.path]
            has_cookie = SESSION_COOKIE in (self.headers.get("Cookie") or "")
            status = status_auth if has_cookie else status_anon
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path in PAGES:
            status, body = PAGES[self.path]
            self.send_response(status)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(b"Not Found")

    def log_message(self, fmt, *args):
        pass


class ReusableTCPServer(socketserver.TCPServer):
    allow_reuse_address = True


if __name__ == "__main__":
    with ReusableTCPServer(("127.0.0.1", 8094), Handler) as httpd:
        httpd.serve_forever()
