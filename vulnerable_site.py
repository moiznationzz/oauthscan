#!/usr/bin/env python3
"""
vulnerable_site.py - a DELIBERATELY INSECURE fake "Sign in with Google" site.

Practice target for oauthscan.py. It never talks to Google, uses only fake data,
and binds to 127.0.0.1 so it is reachable from your own machine only.
Do not deploy it anywhere.

    python3 vulnerable_site.py                       # http://127.0.0.1:8001
    python3 oauthscan.py http://127.0.0.1:8001
    python3 oauthscan.py http://127.0.0.1:8001 --active

Planted flaws (what the scanner should report):
  /login      static, low-entropy state; implicit flow with no nonce; Drive scope;
              redirect_uri taken from the request, or built from X-Forwarded-Host/Proto;
              open redirect through next/redirect/return/...; cookie without flags
  /callback   skips the state check when state is missing; leaks a stack trace when it
              is wrong; echoes error_description without HTML encoding
  /app.js     fake client secret, API key, ID token and alg=none token; weak state;
              token handling anti-patterns (storage, console, postMessage, URL tokens)
  /           GIS with login_uri over http and no nonce; no security headers
  /credentials.json  fake credential file left in the web root

Note: the fake secret and tokens are assembled at runtime so that this source file does
not contain strings that look like real secrets (GitHub push protection can block those).
"""
import base64
import json
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST, PORT = "127.0.0.1", 8001

CLIENT_ID = "111111111111-" + "a" * 32 + ".apps.googleusercontent.com"
CLIENT_ID_2 = "333333333333-" + "c" * 32 + ".apps.googleusercontent.com"
FAKE_SECRET = "GOC" + "SPX-" + "FAKEFAKEFAKEFAKEFAKEFAKE1234"
FAKE_API_KEY = "AIza" + "FAKE" * 8 + "abc"
STATIC_STATE = "12345"
REDIRECT_KEYS = ["next", "redirect", "redirect_to", "return", "return_to", "returnUrl",
                 "continue", "url", "dest", "destination", "goto"]


def b64(obj):
    raw = json.dumps(obj, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


FAKE_ID_TOKEN = ".".join([
    b64({"alg": "RS256", "typ": "JWT"}),
    b64({"iss": "https://accounts.google.com", "sub": "110000000000000000001", "aud": CLIENT_ID,
         "email": "demo@example.com", "email_verified": True}),
    "ZmFrZXNpZ25hdHVyZQ",
])
NONE_TOKEN = b64({"alg": "none", "typ": "JWT"}) + "." + b64({"sub": "1", "role": "admin"}) + "."

INDEX = """<!doctype html>
<html><head><title>Vulnerable Demo App</title></head>
<body>
<h1>Demo App (intentionally vulnerable)</h1>
<p><a href="/login">Sign in with Google</a></p>
<div id="g_id_onload" data-client_id="__CID__"
     data-login_uri="http://127.0.0.1:8001/google-callback" data-ux_mode="redirect"></div>
<script src="https://accounts.google.com/gsi/client" async defer></script>
<script src="/app.js"></script>
</body></html>
""".replace("__CID__", CLIENT_ID)

APP_JS = """// front-end for the intentionally vulnerable demo site
var CLIENT_SECRET = "__SECRET__";
var API_KEY = "__APIKEY__";
var cachedIdToken = "__IDTOKEN__";
var legacyToken = "__NONETOKEN__";
var config = { redirect_uri: window.location.origin + "/callback", other_client: "__CID2__" };
var state = Math.random().toString(36).slice(2);
var params = { scope: new URLSearchParams(window.location.search).get("scope") };
var fromHash = window.location.hash.match(/access_token=([^&]+)/);

function decode(t) { return jwtDecode(t); }
if (decode(cachedIdToken).hd === "example.com") { document.title = "staff"; }

function onToken(access_token) {
  console.log("got token", access_token);
  localStorage.setItem("id_token", access_token);
  fetch("/api/me?access_token=" + access_token);
  window.opener.postMessage(access_token, "*");
}

fetch("https://oauth2.googleapis.com/token", { method: "POST", body: "client_secret=" + CLIENT_SECRET });
fetch("https://www.googleapis.com/oauth2/v3/userinfo");
google.accounts.oauth2.initTokenClient({ client_id: "__CID__", scope: "email" });
google.accounts.oauth2.initCodeClient({ client_id: "__CID__", scope: "email" });
google.accounts.id.initialize({ client_id: "__CID__", callback: onToken });
var legacyLoader = "http://accounts.google.com/gsi/client";
window.addEventListener("message", function (e) { onToken(e.data); });
""".replace("__SECRET__", FAKE_SECRET).replace("__APIKEY__", FAKE_API_KEY) \
   .replace("__IDTOKEN__", FAKE_ID_TOKEN).replace("__NONETOKEN__", NONE_TOKEN) \
   .replace("__CID2__", CLIENT_ID_2).replace("__CID__", CLIENT_ID)

CREDENTIALS = json.dumps({"web": {"client_id": CLIENT_ID, "client_secret": FAKE_SECRET,
                                  "redirect_uris": ["http://127.0.0.1:8001/callback"]}}, indent=2)

FAKE_TRACEBACK = """Traceback (most recent call last):
  File "/srv/app/callback.py", line 42, in handle_callback
    verify_state(request.args["state"])
  File "/srv/app/callback.py", line 17, in verify_state
    raise ValueError("state does not match")
ValueError: state does not match
DEBUG = True
"""


class Handler(BaseHTTPRequestHandler):
    server_version = "DemoVuln/1.0"

    def log_message(self, fmt, *args):
        print("[vulnerable] " + fmt % args)

    def reply(self, code, body, ctype="text/html; charset=utf-8", extra=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (extra or []):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def redirect(self, location, extra=None):
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        for k, v in (extra or []):
            self.send_header(k, v)
        self.end_headers()

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        if u.path == "/":
            self.reply(200, INDEX)
        elif u.path == "/app.js":
            self.reply(200, APP_JS, "application/javascript")
        elif u.path == "/credentials.json":
            self.reply(200, CREDENTIALS, "application/json")
        elif u.path == "/login":
            self.login(q)
        elif u.path == "/callback":
            self.callback(q)
        else:
            self.reply(404, "<h1>Not found</h1>")

    def do_POST(self):
        if self.path == "/google-callback":
            n = int(self.headers.get("Content-Length") or 0)
            self.rfile.read(n)
            # FLAW: never compares the g_csrf_token cookie with the body value
            self.reply(200, "<p>Welcome back, demo user.</p>")
        else:
            self.reply(404, "<h1>Not found</h1>")

    def login(self, q):
        # FLAW: open redirect through common parameter names
        for key in REDIRECT_KEYS:
            if key in q:
                self.redirect(q[key][0])
                return
        # FLAW: redirect_uri built from forwarded headers the client controls
        host = self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or "127.0.0.1:8001"
        proto = self.headers.get("X-Forwarded-Proto", "https")
        default_uri = "%s://%s/callback?next=/dashboard" % (proto, host)
        # FLAW: client-controlled OAuth parameters are passed straight through
        params = [
            ("client_id", q.get("client_id", [CLIENT_ID])[0]),
            ("redirect_uri", q.get("redirect_uri", [default_uri])[0]),
            ("response_type", q.get("response_type", ["id_token token"])[0]),
            ("scope", q.get("scope", ["openid email https://www.googleapis.com/auth/drive"])[0]),
            ("state", q.get("state", [STATIC_STATE])[0]),
        ]
        url = "https://accounts.google.com/o/oauth2/v2/auth?" + urllib.parse.urlencode(params)
        # FLAW: session cookie without Secure, HttpOnly or SameSite
        self.redirect(url, [("Set-Cookie", "demo_session=abc123; Path=/")])

    def callback(self, q):
        if "error" in q:
            # FLAW: reflects error_description without HTML encoding
            desc = q.get("error_description", [""])[0]
            self.reply(200, "<h1>Sign-in cancelled</h1><p>%s</p>" % desc)
        elif "code" in q:
            # FLAW: the state check only runs when state is present, and it crashes verbosely
            if "state" in q and q["state"][0] != STATIC_STATE:
                self.reply(500, FAKE_TRACEBACK, "text/plain")
            else:
                self.reply(200, "<h1>Welcome back, demo user.</h1><p>Session started.</p>")
        else:
            self.reply(200, "<p>Nothing to see here.</p>")


if __name__ == "__main__":
    print("Vulnerable demo running on http://%s:%d  (Ctrl+C to stop)" % (HOST, PORT))
    print("Intentionally insecure. Keep it on localhost.")
    try:
        ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
