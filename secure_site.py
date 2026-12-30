#!/usr/bin/env python3
"""
secure_site.py - a correctly configured fake "Sign in with Google" site.

The counterpart to vulnerable_site.py. It never talks to Google, uses only fake data,
and binds to 127.0.0.1 so it is reachable from your own machine only.

    python3 secure_site.py                           # http://127.0.0.1:8002
    python3 oauthscan.py http://127.0.0.1:8002
    python3 oauthscan.py http://127.0.0.1:8002 --active

What it does right:
  /login      fresh random state, nonce and PKCE (S256) for every attempt; authorization
              code flow; minimal scopes; fixed redirect_uri; ignores every request
              parameter and forwarded header; cookie with Secure, HttpOnly, SameSite
  /callback   state must match the cookie and is single-use; generic errors; never
              reflects request data
  everywhere  Content-Security-Policy, Referrer-Policy, X-Frame-Options, nosniff,
              no secrets in client code, no stray files
A scan should come back CLEAN (0 findings).

To test the scanner, break one thing on purpose (for example reuse a fixed state, or drop
the code_challenge) and check that the matching finding appears.
"""
import base64
import hashlib
import hmac
import secrets
import urllib.parse
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST, PORT = "127.0.0.1", 8002

CLIENT_ID = "222222222222-" + "b" * 32 + ".apps.googleusercontent.com"
REDIRECT_URI = "https://127.0.0.1:8002/callback"
SCOPE = "openid email profile"

PENDING = {}  # state -> PKCE verifier (one-time use)

SECURITY_HEADERS = [
    ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"),
    ("Referrer-Policy", "no-referrer"),
    ("X-Frame-Options", "DENY"),
    ("X-Content-Type-Options", "nosniff"),
    ("Cache-Control", "no-store"),
]

INDEX = """<!doctype html>
<html><head><title>Secure Demo App</title></head>
<body>
<h1>Demo App (hardened)</h1>
<p><a href="/login">Sign in with Google</a></p>
</body></html>
"""


def challenge_for(verifier):
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).decode().rstrip("=")


class Handler(BaseHTTPRequestHandler):
    server_version = "DemoSecure/1.0"

    def log_message(self, fmt, *args):
        print("[secure] " + fmt % args)

    def reply(self, code, body, extra=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        for k, v in SECURITY_HEADERS + list(extra or []):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        if path == "/":
            self.reply(200, INDEX)
        elif path == "/login":
            self.login()
        elif path == "/callback":
            self.callback()
        else:
            self.reply(404, "<h1>Not found</h1>")

    def login(self):
        # Request parameters and forwarded headers are deliberately ignored.
        state = secrets.token_urlsafe(32)
        nonce = secrets.token_urlsafe(32)
        verifier = secrets.token_urlsafe(64)
        PENDING[state] = verifier
        params = [
            ("client_id", CLIENT_ID),
            ("redirect_uri", REDIRECT_URI),
            ("response_type", "code"),
            ("scope", SCOPE),
            ("state", state),
            ("nonce", nonce),
            ("code_challenge", challenge_for(verifier)),
            ("code_challenge_method", "S256"),
        ]
        url = "https://accounts.google.com/o/oauth2/v2/auth?" + urllib.parse.urlencode(params)
        self.send_response(302)
        self.send_header("Location", url)
        self.send_header("Content-Length", "0")
        self.send_header("Set-Cookie", "oauth_state=%s; Path=/; Max-Age=600; HttpOnly; Secure; SameSite=Lax" % state)
        for k, v in SECURITY_HEADERS:
            self.send_header(k, v)
        self.end_headers()

    def callback(self):
        q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        cookie = SimpleCookie(self.headers.get("Cookie", ""))
        cookie_state = cookie["oauth_state"].value if "oauth_state" in cookie else ""
        state = q.get("state", [""])[0]
        ok = bool(state) and bool(cookie_state) and hmac.compare_digest(state, cookie_state)
        verifier = PENDING.pop(state, None) if ok else None  # single use
        if not ok or verifier is None or "code" not in q:
            # Generic message, nothing from the request is echoed back.
            self.reply(400, "<h1>Request rejected</h1><p>Please start again.</p>")
            return
        # A real app would now exchange the code with Google, sending the PKCE verifier,
        # and verify the ID token (signature, iss, aud, exp, nonce) before creating a session.
        self.reply(200, "<h1>Signed in (demo)</h1>")


if __name__ == "__main__":
    print("Secure demo running on http://%s:%d  (Ctrl+C to stop)" % (HOST, PORT))
    try:
        ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
