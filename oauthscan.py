#!/usr/bin/env python3
"""
OAuthScan - Google OAuth misconfiguration scanner with a clean terminal UI.

Give it a URL (or a HAR file) and it audits the "Sign in with Google" flow.
Passive and low-impact: normal GET requests only, no credentials submitted,
and it never contacts Google itself.  --active adds extra probes that send
canary values to the target (see the prompt shown when you use it).

Use ONLY on targets you own or are explicitly authorized to test.

Examples:
    python3 oauthscan.py https://target.example.com
    python3 oauthscan.py https://a.example.com https://b.example.com --md report.md
    python3 oauthscan.py -l targets.txt --json out.json
    python3 oauthscan.py --har login-flow.har
    python3 oauthscan.py https://target.example.com --proxy http://127.0.0.1:8080 --insecure
    python3 oauthscan.py https://target.example.com -H "Cookie: session=abc" --fail-on high
    python3 oauthscan.py https://target.example.com --active      (extra probes, needs permission)
    python3 oauthscan.py --checklist                              (manual tests for server-side bugs)

Python 3.8+, standard library only.
"""
import argparse
import base64
import json
import os
import re
import shutil
import socket
import ssl
import sys
import textwrap
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from html import unescape

VERSION = "1.2.0"
MAX_BYTES = 2_000_000

SEVS = ["HIGH", "MEDIUM", "LOW", "INFO"]
SEV_RANK = {"HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
SEV_WEIGHT = {"HIGH": 10, "MEDIUM": 5, "LOW": 2, "INFO": 0}

# --------------------------------------------------------------------------
# Patterns
# --------------------------------------------------------------------------
GOOGLE_AUTH_RE = re.compile(
    r"https://accounts\.google\.com/(?:o/oauth2/(?:v2/)?auth|signin/oauth)[^\s\"'<>)\\]*"
)
LINK_RE = re.compile(r"""(?:href|action)\s*=\s*["']([^"']+)["']""", re.I)
SCRIPT_RE = re.compile(r"""<script[^>]+src\s*=\s*["']([^"']+)["']""", re.I)
LOGIN_HINT_RE = re.compile(r"google|oauth|sso|login|signin|sign-in|auth", re.I)
STATIC_ASSET_RE = re.compile(r"\.(css|png|jpe?g|gif|svg|ico|js|woff2?|map)(\?|$)", re.I)

CLIENT_ID_RE = re.compile(r"\b\d{6,}-[a-z0-9]{20,}\.apps\.googleusercontent\.com")
GIS_RE = re.compile(r"accounts\.google\.com/gsi/client")
LEGACY_RE = re.compile(r"apis\.google\.com/js/(?:platform|api)\.js|gapi\.auth2|google-signin-client_id", re.I)
LOGIN_URI_RE = re.compile(r"""data-login_uri\s*=\s*["']([^"']+)["']""", re.I)
UX_REDIRECT_RE = re.compile(r"""data-ux_mode\s*=\s*["']redirect["']|ux_mode["']?\s*:\s*["']redirect["']""", re.I)

SECRET_PATTERNS = [
    ("OAUTH-010", "HIGH", "Google OAuth client secret exposed in client-side code",
     re.compile(r"GOCSPX-[A-Za-z0-9_\-]{28}"), 0),
    ("OAUTH-010", "HIGH", "Possible client_secret exposed in client-side code",
     re.compile(r"""client_secret["']?\s*[:=]\s*["']([A-Za-z0-9_\-]{20,})["']""", re.I), 1),
    ("OAUTH-011", "HIGH", "Google access token exposed in client-side code",
     re.compile(r"ya29\.[A-Za-z0-9_\-]{20,}"), 0),
    ("OAUTH-011", "HIGH", "Google refresh token exposed in client-side code",
     re.compile(r"(?<![A-Za-z0-9/])1//[A-Za-z0-9_\-]{40,}"), 0),
    ("OAUTH-012", "MEDIUM", "OAuth token passed in a URL",
     re.compile(r"[?&#](?:access_token|id_token|refresh_token)=([A-Za-z0-9._\-]{20,})"), 1),
    ("OAUTH-013", "INFO", "Google API key found (verify its restrictions)",
     re.compile(r"AIza[0-9A-Za-z_\-]{35}"), 0),
    ("OAUTH-051", "HIGH", "Private key exposed in client-side code",
     re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"), 0),
    ("OAUTH-051", "HIGH", "Google service account credentials exposed in client-side code",
     re.compile(r"""["']type["']\s*:\s*["']service_account["']"""), 0),
]
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*")

SENSITIVE_SCOPES = ["auth/drive", "auth/gmail", "mail.google.com", "auth/calendar",
                    "auth/contacts", "auth/cloud-platform", "auth/admin", "auth/spreadsheets",
                    "auth/documents", "auth/youtube", "auth/photoslibrary", "auth/fitness",
                    "auth/business.manage", "auth/adwords", "auth/analytics", "auth/devstorage",
                    "auth/directory", "auth/cloud-identity", "auth/script", "auth/chat",
                    "auth/tasks", "auth/forms", "auth/classroom", "auth/bigquery", "auth/compute"]
NARROW_SCOPES = ("auth/drive.file", "auth/drive.appdata", "auth/drive.install")

# Hosting platforms where an abandoned name can often be claimed by someone else.
SHARED_HOSTING = ["herokuapp.com", "azurewebsites.net", "cloudapp.azure.com", "blob.core.windows.net",
                  "amazonaws.com", "elasticbeanstalk.com", "github.io", "gitlab.io", "bitbucket.io",
                  "netlify.app", "vercel.app", "pages.dev", "web.app", "firebaseapp.com", "surge.sh",
                  "fly.dev", "onrender.com", "ngrok.io", "ngrok-free.app", "trycloudflare.com",
                  "glitch.me", "repl.co", "cloudfront.net", "myshopify.com", "zendesk.com",
                  "readme.io", "ghost.io", "wordpress.com"]
# (platform, text shown by that platform for an unclaimed name)
TAKEOVER_FINGERPRINTS = [
    ("GitHub Pages", "There isn't a GitHub Pages site here"),
    ("Amazon S3", "NoSuchBucket"),
    ("Heroku", "No such app"),
    ("Azure", "404 Web Site not found"),
    ("Surge", "project not found"),
    ("Shopify", "Sorry, this shop is currently unavailable"),
    ("Fastly", "Fastly error: unknown domain"),
    ("Ghost", "The thing you were looking for is no longer here"),
    ("Bitbucket", "Repository not found"),
    ("Readme", "Project doesnt exist"),
    ("Zendesk", "Help Center Closed"),
    ("Tumblr", "Whatever you were looking for doesn't currently exist at this address"),
    ("Pantheon", "The gods are wise"),
]

# Active mode canaries. The .invalid TLD never resolves, so nothing leaves your machine.
CANARY_HOST = "oauthscan-canary.invalid"
CANARY_URL = "https://%s/cb" % CANARY_HOST
CANARY_VAL = "oauthscancanary"
REFLECT_PARAMS = {
    "client_id": CANARY_VAL + "client",
    "redirect_uri": CANARY_URL,
    "scope": CANARY_VAL + "scope",
    "state": CANARY_VAL + "state",
    "response_type": "code token",
}
REDIRECT_PARAMS = ["next", "redirect", "redirect_to", "return", "return_to", "returnUrl",
                   "continue", "url", "dest", "destination", "goto"]
SERVER_ERROR_RE = re.compile(
    r"Traceback \(most recent|Werkzeug Debugger|SQLSTATE|stack trace|Exception in thread"
    r"|at [\w.$]+\([\w]+\.(?:java|cs):\d+\)|DEBUG\s*=\s*True", re.I)

# Credential files that are sometimes left in a web root (--active only).
EXPOSED_FILES = ["/client_secret.json", "/credentials.json", "/token.json", "/google-credentials.json",
                 "/service-account.json", "/serviceAccountKey.json", "/firebase-adminsdk.json",
                 "/.env", "/.env.production"]
EXPOSED_RE = re.compile(r"""GOCSPX-|["']client_secret["']\s*:|["']private_key["']\s*:|["']type["']\s*:\s*["']service_account["']"""
                        r"""|GOOGLE_CLIENT_SECRET\s*=|["']refresh_token["']\s*:\s*["']1//|ya29\.[A-Za-z0-9_\-]{20,}""")

# Anti-patterns in client-side code: (id, severity, title, regex, detail)
JS_CHECKS = [
    ("OAUTH-018", "LOW", "State or nonce built from a weak random source",
     re.compile(r"(?:state|nonce)\s*[:=][^;\n]{0,80}(?:Math\.random|Date\.now|new Date)", re.I),
     "A state or nonce value appears to come from Math.random() or a timestamp, which is predictable."),
    ("OAUTH-027", "LOW", "Tokens stored in web storage",
     re.compile(r"""(?:local|session)Storage\.setItem\(\s*['"][^'"]*(?:token|jwt|credential)[^'"]*['"]""", re.I),
     "Tokens in localStorage or sessionStorage can be stolen by any XSS bug on the site."),
    ("OAUTH-028", "MEDIUM", "postMessage with a wildcard target origin",
     re.compile(r"""postMessage\([^;]{0,200},\s*['"]\*['"]\s*\)"""),
     "Sending data (possibly tokens) with targetOrigin '*' lets any window that holds a reference read it."),
    ("OAUTH-025", "LOW", "Google token validated through userinfo or tokeninfo",
     re.compile(r"googleapis\.com/(?:oauth2/v\d/)?(?:userinfo|tokeninfo)", re.I),
     "If an access token is accepted as proof of login without checking its aud/azp, tokens issued to other apps can be substituted."),
    ("OAUTH-024", "INFO", "ID token decoded in the browser",
     re.compile(r"""jwt[-_]?decode|jwtDecode|atob\([^)]*split\(\s*['"]\.['"]""", re.I),
     "Decoding is not verifying. Make sure the server validates the token before trusting any claim."),
    ("OAUTH-026", "INFO", "Firebase authentication with Google detected",
     re.compile(r"firebaseapp\.com/__/auth|GoogleAuthProvider|signInWithPopup|signInWithRedirect"),
     "Firebase handles the OAuth flow here. Review authorized domains and account-linking settings."),
    ("OAUTH-029", "MEDIUM", "Google script loaded over plain HTTP",
     re.compile(r"""['"]http://(?:accounts|apis)\.google\.com"""),
     "A man-in-the-middle can replace the sign-in script and steal credentials."),
    ("OAUTH-070", "LOW", "Token read from the URL fragment (implicit flow handling)",
     re.compile(r"(?:location|document\.URL)[^;\n]{0,80}hash[^;\n]{0,200}(?:access_token|id_token)", re.I),
     "The page parses tokens out of the URL. Tokens in URLs leak through history, extensions and logs."),
    ("OAUTH-071", "LOW", "redirect_uri built from the current page location",
     re.compile(r"""redirect_uri["']?\s*[:=][^;\n]{0,80}(?:location\.(?:href|origin|host|hostname)|window\.location|document\.location)""", re.I),
     "If the app can be reached under other hostnames, ports or paths, the redirect_uri changes with it. Pin it to a constant."),
    ("OAUTH-072", "LOW", "OAuth parameters taken from the page URL",
     re.compile(r"""(?:redirect_uri|client_id|scope)["']?\s*[:=]\s*[^;\n,]{0,60}(?:searchParams|URLSearchParams|location\.search|getParam)""", re.I),
     "Request parameters flow into the authorization request. An attacker who controls a link can alter what the user is asked to approve."),
    ("OAUTH-073", "LOW", "Hosted-domain (hd) restriction checked in the browser",
     re.compile(r"""getHostedDomain\(\)|\.hd\s*[!=]==?\s*['"]"""),
     "A Workspace domain restriction enforced in browser code can be bypassed. The server must check the hd claim of a verified ID token."),
    ("OAUTH-075", "INFO", "GIS token client in use (access tokens issued to the browser)",
     re.compile(r"google\.accounts\.oauth2\.initTokenClient"),
     "If the backend accepts these access tokens as proof of login it must verify aud/azp. Prefer ID tokens or the code model for sign-in."),
    ("OAUTH-077", "LOW", "Token endpoint called from the browser",
     re.compile(r"oauth2\.googleapis\.com/token|googleapis\.com/oauth2/v\d/token|accounts\.google\.com/o/oauth2/token"),
     "Exchanging codes in the browser means either a shipped client secret or a public client relying on PKCE alone. Confirm no secret is present."),
    ("OAUTH-078", "LOW", "Token or credential written to the console",
     re.compile(r"""console\.(?:log|debug|info)\([^)]{0,80}(?:access_token|id_token|refresh_token|\.credential\b)""", re.I),
     "Tokens in console output end up in screenshots, bug reports and monitoring tools."),
    ("OAUTH-079", "MEDIUM", "Token concatenated into a URL by client code",
     re.compile(r"""["'][^"']*[?&](?:access_token|id_token|token|credential)=["']\s*\+""", re.I),
     "Tokens in query strings leak through logs, history and Referer headers. Send them in an Authorization header or a POST body."),
]

# Server-side checks a passive scan cannot see. Printed with --checklist and added to reports.
CHECKLIST = [
    ("redirect_uri registration", "In Google Cloud Console, confirm Authorized redirect URIs are exact https URLs with no wildcards, no unused or dev entries, and no dangling domains."),
    ("State validation on the callback", "Send the callback with a missing, empty, and another session's state. The app must reject all three."),
    ("Nonce and ID token binding", "Replay an old ID token or one with a different nonce. The app must reject it."),
    ("ID token verification", "Tamper with aud, iss, exp, and the signature. Each must be rejected. Also try alg=none and key-confusion variants."),
    ("Token substitution (aud/azp)", "Log in using an access or ID token issued to a DIFFERENT Google client. The app must reject it."),
    ("Email-based account matching", "Check accounts are keyed on sub, not email. Test email_verified=false and case or dot variants of the same address."),
    ("Pre-account takeover", "Register with email and password first, then use Sign in with Google with the same email. Look for takeover or merge flaws."),
    ("Login CSRF and account-linking CSRF", "Start linking a Google account, then deliver the callback URL to another session. The link must not succeed."),
    ("Authorization code reuse", "Submit the same code twice, and an expired one. Every reuse must fail."),
    ("PKCE enforcement", "If PKCE is used, attempt the token exchange with a missing or wrong code_verifier."),
    ("Open redirect after login", "Test next, redirect and returnTo parameters on login and callback endpoints with external URLs and encoding tricks."),
    ("Scope handling", "Request extra scopes through URL parameters. The app must not accept or silently widen them."),
    ("Hosted domain (hd) restriction", "For Workspace-only apps, confirm the server verifies the hd claim and not just the client-side hint."),
    ("Logout and revocation", "Confirm logout clears server sessions and revokes refresh tokens, and see what happens after the Google account is disconnected."),
    ("Refresh token storage", "Confirm refresh tokens are encrypted server-side and never reach the browser or the logs."),
    ("Mobile and native flows", "Check custom URI schemes and loopback redirects use PKCE and cannot be hijacked by another app."),
    ("Authorized JavaScript origins", "In Cloud Console confirm origins are exact https origins: no http, no localhost on a production client, no unused or third-party-hosted entries."),
    ("Consent screen and app verification", "Check publishing status (Testing vs Production), verification for sensitive and restricted scopes, and that the app domains and contacts are current."),
    ("Client secret hygiene", "Confirm secrets live only on servers and are rotated after any exposure or staff change. Search repos, CI logs, mobile apps and container images, not just the website."),
    ("Service account and API keys", "Search for service account JSON keys in repos and buckets, prefer workload identity, and confirm every API key has application and API restrictions."),
    ("Email domain ownership changes", "Workspace and custom-domain addresses can change hands. Key on sub, and re-verify before granting access based on an email domain alone."),
    ("Session handling after login", "A new session ID must be issued after login to prevent fixation, and the session cookie must be Secure, HttpOnly and SameSite."),
    ("State one-time use", "Replay a completed callback (same code and state). The second attempt must fail and the state must be consumed."),
    ("Code exchange race conditions", "Send the same callback in parallel. Only one session or account link should result."),
    ("Account unlinking and email change", "After unlinking Google or changing the app account's email, confirm the old Google identity can no longer log in."),
    ("One Tap / GIS credential handling", "Replay a credential after logout and after its exp. In redirect mode confirm the g_csrf_token double-submit, and that the nonce is verified when one is used."),
    ("Cross-origin messaging in popup flows", "If the app uses a popup or iframe, confirm message handlers check event.origin and source, and that postMessage uses exact target origins."),
    ("Error and callback handling", "Send error, error_description and unexpected parameters to the callback. Output must be encoded and no debug detail may leak."),
    ("Token exchange parameters", "Confirm the server authenticates to Google with the secret or PKCE, and never lets the browser choose client_id, redirect_uri or scope at exchange time."),
    ("Cross-Account Protection (RISC)", "For high-value accounts, confirm the app consumes Google security events and revokes sessions when Google reports a compromise."),
    ("Rate limiting and enumeration", "Check login and callback endpoints are rate-limited and error messages do not reveal which emails are registered."),
    ("Embedded webviews", "Google blocks OAuth in embedded webviews. Confirm mobile apps use the system browser (ASWebAuthenticationSession, Custom Tabs)."),
]

FIXES = {
    "OAUTH-000": "If login is triggered by JavaScript, export the flow as a HAR file and rerun with --har.",
    "OAUTH-001": "Generate an unguessable per-session state, bind it to the user's session, and verify it on the callback.",
    "OAUTH-002": "Use a fresh random state value for every login attempt, not a constant.",
    "OAUTH-003": "Switch to the authorization code flow with PKCE and stop returning tokens in the URL fragment.",
    "OAUTH-004": "Send a random nonce with the request and verify it matches the nonce claim in the returned ID token.",
    "OAUTH-005": "Add a PKCE code_challenge (S256) for SPAs and mobile apps; confidential server clients can skip this.",
    "OAUTH-006": "Register and use https redirect URIs only.",
    "OAUTH-007": "Remove localhost redirect URIs from the production OAuth client.",
    "OAUTH-008": "Confirm this domain is yours and that the callback is intended; remove unused redirect URIs.",
    "OAUTH-009": "Request only the scopes the feature needs; prefer incremental authorization.",
    "OAUTH-010": "Rotate the secret in Google Cloud Console and keep it server-side only.",
    "OAUTH-011": "Revoke the token immediately and keep tokens out of client code.",
    "OAUTH-012": "Keep tokens out of URLs (they leak via history, logs and Referer); use POST or fragments with short lifetimes.",
    "OAUTH-013": "Restrict the key by HTTP referrer or app and by API in Google Cloud Console.",
    "OAUTH-014": "Do not embed ID tokens in pages or scripts; they contain user data and may be replayable.",
    "OAUTH-015": "Reject alg=none and pin the expected signing algorithm on the server.",
    "OAUTH-016": "Keep redirect_uri static; chained redirect parameters can turn into open-redirect token theft.",
    "OAUTH-017": "Use at least 128 bits of randomness for state.",
    "OAUTH-020": "Verify the ID token server-side: signature, iss, aud (your client ID), exp, nonce, and email_verified. Key accounts on sub, not email.",
    "OAUTH-021": "Serve the login_uri endpoint over https only.",
    "OAUTH-022": "In redirect mode, the endpoint must compare the g_csrf_token cookie with the g_csrf_token body value.",
    "OAUTH-023": "Migrate from Google Sign-In (gapi.auth2) to Google Identity Services.",
    "OAUTH-040": "Set Referrer-Policy: strict-origin-when-cross-origin (or stricter) on login and callback pages.",
    "OAUTH-041": "Add frame-ancestors in CSP or X-Frame-Options on the login page to prevent clickjacking.",
    "OAUTH-043": "Add a Content-Security-Policy that restricts script sources to your own origin and accounts.google.com/gsi.",
    "OAUTH-044": "Send Strict-Transport-Security on every https response, including login and callback pages.",
    "OAUTH-045": "Serve the login page over https only and redirect http to https.",
    "OAUTH-018": "Generate state and nonce with crypto.getRandomValues() or a server-side CSPRNG.",
    "OAUTH-019": "Remove the redirect URI from the OAuth client or re-register the domain. A dangling domain can be claimed by an attacker to receive codes and tokens.",
    "OAUTH-024": "Never trust a decoded token in the browser; verify it on the server.",
    "OAUTH-025": "Check that the token's aud/azp equals your own client ID before trusting userinfo or tokeninfo results.",
    "OAUTH-026": "Restrict Firebase authorized domains and review email-enumeration and account-linking settings.",
    "OAUTH-027": "Keep tokens in HttpOnly, Secure, SameSite cookies, or in memory only, instead of web storage.",
    "OAUTH-028": "Pass an exact target origin to postMessage instead of '*'.",
    "OAUTH-029": "Load every Google script over https.",
    "OAUTH-030": "Check event.origin against an exact allowlist in every message listener.",
    "OAUTH-031": "Use a fresh random nonce for every login attempt.",
    "OAUTH-032": "Generate a new PKCE verifier and challenge for every login attempt.",
    "OAUTH-033": "Avoid putting identifiers in URLs; send login_hint only when needed.",
    "OAUTH-034": "Store refresh tokens encrypted on the server and revoke them on logout and account deletion.",
    "OAUTH-035": "Make sure test or staging client IDs are not shipped to production, and the reverse.",
    "OAUTH-042": "Set Secure, HttpOnly and SameSite=Lax (or Strict) on cookies used during login.",
    "OAUTH-050": "Strip code and token parameters from the URL right after the callback and set a strict Referrer-Policy.",
    "OAUTH-051": "Remove the key or file, rotate or delete the credential in Google Cloud Console, and review audit logs for use.",
    "OAUTH-060": "Never build OAuth parameters from request input. Hard-code them or allowlist exact values on the server.",
    "OAUTH-061": "Build redirect_uri from a configured constant, never from Host or X-Forwarded-* headers.",
    "OAUTH-062": "Build redirect_uri from configuration, and do not let X-Forwarded-Proto change its scheme.",
    "OAUTH-063": "Allowlist post-login redirect targets (same-origin relative paths only).",
    "OAUTH-064": "Turn off debug mode and return generic errors from the callback.",
    "OAUTH-065": "Confirm manually that the callback rejects a missing or mismatched state before exchanging the code.",
    "OAUTH-066": "HTML-encode every request value written into the callback response, and send a strict CSP.",
    "OAUTH-067": "Reclaim the name or remove the redirect URI from the OAuth client immediately, then delete the stale DNS record.",
    "OAUTH-070": "Use the authorization code flow with PKCE so tokens never appear in URLs.",
    "OAUTH-071": "Hard-code the registered redirect_uri instead of deriving it from window.location.",
    "OAUTH-072": "Do not copy request parameters into the authorization request. Allowlist exact values.",
    "OAUTH-073": "Enforce the hosted-domain rule on the server using the hd claim of a verified ID token.",
    "OAUTH-074": "Pass a per-login nonce to google.accounts.id.initialize (or data-nonce) and verify it in the ID token on the server.",
    "OAUTH-075": "Prefer ID tokens for sign-in, and validate aud/azp on the server for any access token you accept.",
    "OAUTH-076": "Pass an unguessable state to initCodeClient and verify it when the code arrives.",
    "OAUTH-077": "Do the code exchange on your server. Never ship a client secret to the browser.",
    "OAUTH-078": "Remove token logging from production builds.",
    "OAUTH-079": "Send tokens in the Authorization header or a POST body, not in the query string.",
    "OAUTH-080": "Keep state opaque and random, and store return URLs server-side keyed by that state.",
    "OAUTH-081": "Replace timestamp-based state with 128+ bits from a CSPRNG.",
    "OAUTH-082": "Move to a loopback redirect with PKCE or a claimed https link. The OOB flow no longer works.",
    "OAUTH-083": "Prefer claimed https links (App Links, Universal Links) or loopback with PKCE over custom schemes.",
    "OAUTH-084": "Register a plain, exact https redirect URI with a normal hostname, default port and a fixed path.",
    "OAUTH-085": "Make sure this name is permanently yours on that platform and still pointing at a live app.",
    "OAUTH-086": "Treat hd as a UX hint only. Verify the hd claim server-side.",
    "OAUTH-087": "Check that accumulating previously granted scopes is intended, and review the combined scope set.",
}


# --------------------------------------------------------------------------
# Terminal UI
# --------------------------------------------------------------------------
class UI:
    SEV_BADGE = {"HIGH": "1;97;41", "MEDIUM": "1;30;43", "LOW": "1;30;46", "INFO": "1;97;44"}
    SEV_TEXT = {"HIGH": "31", "MEDIUM": "33", "LOW": "36", "INFO": "34"}

    def __init__(self, color=True, quiet=False):
        self.tty = sys.stdout.isatty()
        want = color and not os.environ.get("NO_COLOR")
        self.color = want and (self.tty or bool(os.environ.get("FORCE_COLOR")))
        enc = (getattr(sys.stdout, "encoding", "") or "").lower()
        self.uni = enc.startswith("utf")
        self.quiet = quiet
        self.brief = False
        if self.color and os.name == "nt":
            os.system("")  # enable ANSI escapes on Windows 10+
        cols = shutil.get_terminal_size((100, 20)).columns
        self.w = max(64, min(cols, 110))
        u = self.uni
        self.s = {
            "ok": "✔" if u else "+", "bad": "✖" if u else "x", "bar": "█" if u else "#",
            "v": "│" if u else "|", "h": "─" if u else "-", "dot": "·" if u else "-",
            "tl": "╭" if u else "+", "tr": "╮" if u else "+", "bl": "╰" if u else "+", "br": "╯" if u else "+",
            "arrow": "›" if u else ">", "diamond": "◆" if u else "*",
        }

    def c(self, text, codes):
        if not self.color:
            return text
        return "\033[%sm%s\033[0m" % (codes, text)

    def out(self, text=""):
        print(text)

    def step(self, text):
        if not self.quiet:
            print(text)

    def task(self, msg):
        return Task(self, msg)

    def badge(self, sev):
        return self.c(" %-6s " % sev, self.SEV_BADGE[sev])

    def rule(self, title=""):
        s = self.s
        if title:
            left = "%s%s %s " % (s["h"] * 2, "", title)
            line = left + s["h"] * max(2, self.w - len(left) - 2)
        else:
            line = s["h"] * (self.w - 2)
        self.out(self.c("  " + line, "90"))

    def banner(self):
        if self.quiet:
            return
        s = self.s
        rows = [
            ("%s OAuthScan  v%s" % (s["diamond"], VERSION), "1;96"),
            ("Google OAuth misconfiguration scanner", "97"),
            ("passive checks %s authorized targets only" % s["dot"], "90"),
        ]
        inner = max(len(t) for t, _ in rows) + 6
        self.out()
        self.out("  " + self.c(s["tl"] + s["h"] * inner + s["tr"], "36"))
        for text, codes in rows:
            pad_l = (inner - len(text)) // 2
            pad_r = inner - len(text) - pad_l
            self.out("  " + self.c(s["v"], "36") + " " * pad_l + self.c(text, codes) + " " * pad_r + self.c(s["v"], "36"))
        self.out("  " + self.c(s["bl"] + s["h"] * inner + s["br"], "36"))
        self.out()

    def trunc(self, text, width):
        return text if len(text) <= width else text[: width - 1] + ("…" if self.uni else "~")

    def show_finding(self, f):
        s = self.s
        v = self.c(s["v"], "90")
        self.out("  %s %s  %s" % (self.badge(f["severity"]), self.c(f["id"], "90"), self.c(f["title"], "1")))
        width = self.w - 10
        for line in textwrap.wrap(f["detail"], width=width) or [""]:
            self.out("   %s %s" % (v, line))
        self.out("   %s %s %s" % (v, self.c("at ", "90"), self.trunc(f["where"], width - 4)))
        fix = f.get("fix")
        if fix:
            wrapped = textwrap.wrap(fix, width=width - 4)
            for i, line in enumerate(wrapped):
                label = self.c("fix", "32") if i == 0 else "   "
                self.out("   %s %s %s" % (v, label, line))
        if not self.brief:
            for n, step in enumerate(f.get("verify") or [], 1):
                for j, line in enumerate(textwrap.wrap(step, width=width - 8)):
                    label = self.c("test %d" % n, "35") if j == 0 else "      "
                    self.out("   %s %s %s" % (v, label, line))
        self.out()

    def summary(self, res):
        counts = count_by_sev(res["findings"])
        score = risk_score(res["findings"])
        verdict, vcolor = verdict_for(score)
        self.rule("Summary")
        top = max(list(counts.values()) + [1])
        for sev in SEVS:
            n = counts[sev]
            width = int(round(n / float(top) * 24)) if n else 0
            bar = self.c(self.s["bar"] * width, self.SEV_TEXT[sev]) if width else self.c("-", "90")
            self.out("  %s %s %s" % (self.c("%-7s" % sev, self.SEV_TEXT[sev]), bar, self.c(str(n), "1")))
        self.out()
        self.out("  Risk score  %s  %s" % (self.c("%d/100" % score, "1"), self.c(verdict, vcolor)))
        for note in res.get("notes", []):
            if note.startswith("Active probes skipped"):
                self.out("  " + self.c(note, "90"))
        self.out()

    def show_checklist(self):
        self.rule("Manual test checklist")
        self.out(self.c("  Server-side flaws cannot be seen passively. Cover these by hand:", "90"))
        self.out()
        for i, (title, how) in enumerate(CHECKLIST, 1):
            self.out("  %s %s" % (self.c("%2d." % i, "36"), self.c(title, "1")))
            for line in textwrap.wrap(how, width=self.w - 10):
                self.out("      " + line)
        self.out()

    def final_table(self, results):
        self.rule("All targets")
        for r in results:
            counts = count_by_sev(r["findings"])
            score = risk_score(r["findings"])
            verdict, vcolor = verdict_for(score)
            if r.get("error"):
                tag = self.c("ERROR", "1;31")
            else:
                tag = self.c(verdict, vcolor)
            cells = "  ".join(self.c("%d%s" % (counts[sv], sv[0]), self.SEV_TEXT[sv]) for sv in SEVS)
            self.out("  %-40s %s  %s" % (self.trunc(r["target"], 40), cells, tag))
        self.out()


class Task:
    FRAMES_U = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
    FRAMES_A = "|/-\\"

    def __init__(self, ui, msg):
        self.ui, self.msg, self.note, self.failed = ui, msg, "", False
        self._thread = None

    def fail(self, note=""):
        self.failed = True
        if note:
            self.note = note

    def __enter__(self):
        self.t0 = time.time()
        self._stop = threading.Event()
        if self.ui.tty and not self.ui.quiet:
            self._thread = threading.Thread(target=self._spin, daemon=True)
            self._thread.start()
        return self

    def _spin(self):
        frames = self.FRAMES_U if self.ui.uni else self.FRAMES_A
        i = 0
        while not self._stop.is_set():
            note = " " + self.ui.c(self.note, "90") if self.note else ""
            sys.stdout.write("\r\033[K  %s %s%s" % (self.ui.c(frames[i % len(frames)], "36"), self.msg, note))
            sys.stdout.flush()
            i += 1
            time.sleep(0.08)

    def __exit__(self, et, ev, tb):
        self._stop.set()
        if self._thread:
            self._thread.join()
            sys.stdout.write("\r\033[K")
            sys.stdout.flush()
        ok = et is None and not self.failed
        if not self.ui.quiet:
            mark = self.ui.c(self.ui.s["ok"], "32") if ok else self.ui.c(self.ui.s["bad"], "31")
            note = " " + self.ui.c(self.note, "90") if self.note else ""
            took = self.ui.c("%.1fs" % (time.time() - self.t0), "90")
            print("  %s %s%s  %s" % (mark, self.msg, note, took))
        return False


# --------------------------------------------------------------------------
# Scoring helpers
# --------------------------------------------------------------------------
def count_by_sev(findings):
    return {s: sum(1 for f in findings if f["severity"] == s) for s in SEVS}


def risk_score(findings):
    return min(100, sum(SEV_WEIGHT[f["severity"]] for f in findings))


def verdict_for(score):
    if score >= 20:
        return "HIGH RISK", "1;31"
    if score >= 8:
        return "MODERATE RISK", "1;33"
    if score > 0:
        return "LOW RISK", "1;36"
    return "CLEAN", "1;32"


# --------------------------------------------------------------------------
# Networking
# --------------------------------------------------------------------------
class StopAtGoogle(Exception):
    """Raised when a redirect chain reaches Google so we never actually go there."""

    def __init__(self, url):
        super().__init__(url)
        self.url = url


class StopAtCanary(Exception):
    """Raised when a redirect points at our canary host (active mode)."""

    def __init__(self, url):
        super().__init__(url)
        self.url = url


class StopAtGoogleHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self):
        super().__init__()
        self.cookies = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        newurl = urllib.parse.urljoin(req.full_url, newurl)
        self.cookies.extend(headers.get_all("Set-Cookie") or [])
        host = urllib.parse.urlparse(newurl).hostname or ""
        if host == CANARY_HOST or host.endswith("." + CANARY_HOST):
            raise StopAtCanary(newurl)
        if host == "accounts.google.com":
            raise StopAtGoogle(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class Fetcher:
    def __init__(self, timeout, headers, proxy, insecure):
        self.timeout = timeout
        self.headers = {"User-Agent": "OAuthScan/%s (authorized security testing)" % VERSION}
        for h in headers or []:
            if ":" in h:
                k, v = h.split(":", 1)
                self.headers[k.strip()] = v.strip()
        ctx = ssl.create_default_context()
        if insecure:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        self.redirector = StopAtGoogleHandler()
        handlers = [self.redirector, urllib.request.HTTPSHandler(context=ctx)]
        if proxy:
            handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
        self.opener = urllib.request.build_opener(*handlers)

    def get(self, url):
        req = urllib.request.Request(url, headers=self.headers)
        with self.opener.open(req, timeout=self.timeout) as r:
            body = r.read(MAX_BYTES).decode("utf-8", "replace")
            hdrs = {k.lower(): v for k, v in r.headers.items()}
            return body, r.geturl(), hdrs

    def follow(self, url):
        """GET url; return the Google authorization URL if the redirect chain reaches one."""
        try:
            self.get(url)
        except StopAtGoogle as e:
            return e.url
        except Exception:
            return None
        return None

    def follow_full(self, url):
        """Like follow(), but also returns the Set-Cookie headers seen on the way."""
        self.redirector.cookies = []
        try:
            self.get(url)
        except StopAtGoogle as e:
            return e.url, list(self.redirector.cookies)
        except Exception:
            pass
        return None, list(self.redirector.cookies)

    def probe(self, url, extra=None):
        """GET url and describe the outcome: kind is 'google', 'canary' or 'page'. None on network errors."""
        self.redirector.cookies = []
        try:
            hdrs = dict(self.headers)
            hdrs.update(extra or {})
            req = urllib.request.Request(url, headers=hdrs)
            with self.opener.open(req, timeout=self.timeout) as r:
                body = r.read(MAX_BYTES).decode("utf-8", "replace")
                return {"kind": "page", "url": r.geturl(), "status": r.status, "body": body}
        except StopAtGoogle as e:
            return {"kind": "google", "url": e.url, "status": 302, "body": ""}
        except StopAtCanary as e:
            return {"kind": "canary", "url": e.url, "status": 302, "body": ""}
        except urllib.error.HTTPError as e:
            try:
                body = e.read(MAX_BYTES).decode("utf-8", "replace")
            except Exception:
                body = ""
            return {"kind": "page", "url": url, "status": e.code, "body": body}
        except Exception:
            return None


# --------------------------------------------------------------------------
# Detection logic
# --------------------------------------------------------------------------
def norm(text):
    """Undo HTML and JSON escaping so URLs inside pages and JS match our regexes."""
    text = unescape(text)
    for a, b in (("\\/", "/"), ("\\u0026", "&"), ("\\x26", "&"), ("\\u003d", "="), ("\\x3d", "=")):
        text = text.replace(a, b)
    return text


def mask(secret):
    return secret[:6] + "..." + secret[-3:] if len(secret) > 12 else "***"


def new_result(target, kind):
    return {"target": target, "kind": kind, "findings": [], "notes": [], "client_ids": [], "error": None}


# Short manual validation steps shown under every finding (hide with --brief).
VERIFY = {
    "OAUTH-000": ["Open the site in Chrome, DevTools > Network, tick 'Preserve log'.",
                  "Click the Google sign-in button and look for a request to accounts.google.com.",
                  "Right-click the list > Save all as HAR, then run: oauthscan.py --har file.har"],
    "OAUTH-001": ["DevTools > Network, then click Sign in with Google.",
                  "Open the request to accounts.google.com/o/oauth2/... and read its query string.",
                  "No state= parameter means it is confirmed."],
    "OAUTH-002": ["Click Sign in with Google twice (log out or use a private window in between).",
                  "Compare the state= value in both accounts.google.com requests.",
                  "The same value both times means it is static."],
    "OAUTH-003": ["Find the accounts.google.com request in DevTools > Network.",
                  "response_type=token (or 'id_token token') confirms the implicit flow.",
                  "After login, check whether the redirect URL contains #access_token=."],
    "OAUTH-004": ["Find the accounts.google.com request.",
                  "If response_type includes id_token but there is no nonce= parameter, it is confirmed."],
    "OAUTH-005": ["Check the same request for code_challenge= and code_challenge_method=S256.",
                  "Missing PKCE matters for SPAs and mobile apps; a server-side app with a client secret is fine."],
    "OAUTH-006": ["URL-decode redirect_uri= in the accounts.google.com request.",
                  "If it starts with http:// (and is not localhost), it is confirmed.",
                  "Also check Cloud Console > Credentials > your client > Authorized redirect URIs."],
    "OAUTH-007": ["URL-decode redirect_uri= from the Google request.",
                  "A localhost or 127.0.0.1 value on a production site is a leftover dev setting."],
    "OAUTH-008": ["URL-decode redirect_uri= and read the domain.",
                  "Confirm you own that domain and that the app really uses it (whois, program scope)."],
    "OAUTH-009": ["URL-decode scope= from the Google request.",
                  "Compare each scope with what the app really needs. Drive, Gmail or Calendar for a simple login is a red flag."],
    "OAUTH-010": ["Open the file shown under 'at' and search for the value (Ctrl+F: GOCSPX or client_secret).",
                  "Confirm it matches the OAuth client in Cloud Console (same project).",
                  "Do not use the secret. Report it so it gets rotated."],
    "OAUTH-011": ["Open the file under 'at' and search for ya29. or 1//.",
                  "Do not use the token beyond confirming its format. Report it right away so it is revoked."],
    "OAUTH-012": ["DevTools > Network: find the request or URL carrying access_token= or id_token=.",
                  "Check browser history, server logs, or the Referer header of later requests for the same token."],
    "OAUTH-013": ["Search the file under 'at' for AIza.",
                  "Only report it if the program counts unrestricted API keys, and confirm the key's restrictions are in scope first."],
    "OAUTH-014": ["Search the file under 'at' for eyJ.",
                  "Paste the token into jwt.io (decode only) to read its claims.",
                  "Check whether it belongs to a real user."],
    "OAUTH-015": ["Decode the JWT header at jwt.io.",
                  "alg: none confirms it. If in scope, test whether the server accepts an unsigned token."],
    "OAUTH-016": ["URL-decode redirect_uri= and look for next=, redirect= or return= inside it.",
                  "Test the app's own endpoint: /callback?next=https://example.com/ and see where you land."],
    "OAUTH-017": ["Log in several times and compare the state values.",
                  "Short, numeric or patterned values (12345, a timestamp) are guessable."],
    "OAUTH-018": ["Search the JS file under 'at' for state or nonce near Math.random or Date.now.",
                  "Repeat the login 5 times and look for a pattern in the values."],
    "OAUTH-019": ["URL-decode redirect_uri= and take the hostname.",
                  "Run: nslookup HOST (or dig HOST). NXDOMAIN, or a CNAME to an unclaimed service, confirms it.",
                  "Check the domain is really registrable or claimable before reporting."],
    "OAUTH-020": ["View page source and look for accounts.google.com/gsi/client and data-client_id.",
                  "Then test the server side by hand with the items from: oauthscan.py --checklist"],
    "OAUTH-021": ["View page source and find data-login_uri= (or login_uri in JS).",
                  "If the value starts with http://, it is confirmed."],
    "OAUTH-022": ["After Google login, find the POST to login_uri in DevTools (body has credential= and g_csrf_token=).",
                  "Replay it in Burp without the g_csrf_token cookie. A 400 is correct; acceptance is a bug."],
    "OAUTH-023": ["View page source for apis.google.com/js/platform.js or gapi.auth2.",
                  "In the browser console run: typeof gapi !== 'undefined' && !!gapi.auth2"],
    "OAUTH-024": ["Search the JS file for jwt-decode, jwtDecode or atob(...split('.')).",
                  "If the decoded claims are sent to the server as proof of login, test with a forged token (see --checklist)."],
    "OAUTH-025": ["Search the JS file for userinfo or tokeninfo.",
                  "In Burp, log in with an access token issued to another Google client (your own test app). The app must reject it."],
    "OAUTH-026": ["Search page source for firebaseapp.com/__/auth or signInWithPopup.",
                  "In Firebase Console > Authentication > Settings, review the Authorized domains list."],
    "OAUTH-027": ["Log in, then DevTools > Application > Local Storage and Session Storage.",
                  "Look for keys containing token, jwt or credential."],
    "OAUTH-028": ["Search the JS file for postMessage( with '*' as the second argument.",
                  "From a test page on another origin, open the app in a popup and listen for message events. Tokens arriving confirms it."],
    "OAUTH-029": ["View source and look for src='http://accounts.google.com' or http://apis.google.com.",
                  "Reload with the Network tab open and confirm the request really goes out over http."],
    "OAUTH-030": ["Search the JS file for addEventListener('message'.",
                  "From another origin, send the app a forged window.postMessage and see whether it reacts."],
    "OAUTH-031": ["Log in twice and compare nonce= in the accounts.google.com requests.",
                  "Identical values confirm it is static."],
    "OAUTH-032": ["Log in twice and compare code_challenge= values.",
                  "Identical values mean the PKCE verifier is reused."],
    "OAUTH-033": ["Read login_hint= in the Google request.",
                  "If it contains an email, check whether it shows up in server logs or analytics URLs."],
    "OAUTH-034": ["Look for access_type=offline in the Google request.",
                  "Find out where the server stores the refresh token, and test logout and 'disconnect' for revocation."],
    "OAUTH-035": ["List all client IDs from page source (search apps.googleusercontent.com).",
                  "Check which environment each belongs to. A staging or test ID on production is a finding."],
    "OAUTH-040": ["DevTools > Network > click the page request > Response Headers.",
                  "No Referrer-Policy header confirms it. Check the callback response (URL has ?code=) too."],
    "OAUTH-041": ["Save a file test.html containing: <iframe src='LOGIN_URL' width=800 height=600></iframe>",
                  "Open it in a browser. If the login page loads inside the frame, it can be clickjacked."],
    "OAUTH-042": ["DevTools > Application > Cookies, right after clicking Sign in with Google.",
                  "Look at the Secure, HttpOnly and SameSite columns for the cookie named in the detail."],
    "OAUTH-043": ["DevTools > Network > page request > Response Headers.",
                  "No Content-Security-Policy header confirms it. Weigh it against how much script the page loads."],
    "OAUTH-044": ["Run: curl -sI https://HOST/ | grep -i strict-transport",
                  "No output confirms the header is missing."],
    "OAUTH-045": ["Run: curl -sI http://HOST/ and look at the status and Location.",
                  "A 200 on http:// (instead of a redirect to https://) confirms it."],
    "OAUTH-050": ["DevTools > Network on the callback page (URL contains ?code=).",
                  "Check later requests to other domains and read their Referer request header for the code."],
    "OAUTH-051": ["Open the URL or file shown under 'at' in a browser or with curl.",
                  "Confirm the key or file is real (look at client_email / project_id) without using it.",
                  "Report it so the credential is deleted and rotated."],
    "OAUTH-060": ["In a browser open: LOGIN_URL?redirect_uri=https://example.com/cb (use a domain you control).",
                  "If the Google request or error page shows your value as redirect_uri, it is confirmed."],
    "OAUTH-061": ["Run: curl -i -H 'X-Forwarded-Host: example.test' LOGIN_URL",
                  "Look at redirect_uri= in the Location header. If it contains example.test, it is confirmed."],
    "OAUTH-062": ["Run: curl -i -H 'X-Forwarded-Proto: http' LOGIN_URL",
                  "If redirect_uri= in the Location header switches to http://, it is confirmed."],
    "OAUTH-063": ["Visit LOGIN_URL?next=https://example.com in a browser.",
                  "If you end up on example.com, it is an open redirect. Also try redirect=, return_to= and url=."],
    "OAUTH-064": ["Run: curl -i 'CALLBACK_URL?code=x&state=x'",
                  "Look for stack traces, file paths or framework debug pages in the response."],
    "OAUTH-065": ["Run: curl -i 'CALLBACK_URL?code=test&state=test'",
                  "A clean 400 or a redirect to login is correct. A success page or a session cookie means state is not checked."],
    "OAUTH-066": ["Open: CALLBACK_URL?error=access_denied&error_description=%3Cb%3Etest%3C/b%3E",
                  "If the page shows bold text, or View Source shows an unescaped <b>, the value is reflected without encoding."],
    "OAUTH-067": ["Open the redirect_uri host in a browser and read the error page it shows.",
                  "Check the hosting platform's docs for how a name is claimed. Do not claim it unless the program allows it."],
    "OAUTH-070": ["Search the JS file under 'at' for location.hash near access_token or id_token.",
                  "Log in and watch whether the URL briefly contains #access_token=."],
    "OAUTH-071": ["Search the JS file for redirect_uri near window.location or location.origin.",
                  "Load the app on an alternate hostname or port and see which redirect_uri it sends."],
    "OAUTH-072": ["Search the JS file for redirect_uri, client_id or scope assigned from searchParams.",
                  "Open the page with ?scope=test or ?client_id=test and watch the Google request."],
    "OAUTH-073": ["Search the JS file for getHostedDomain or .hd ===.",
                  "Log in with an account from another domain and see if only the browser blocks it. The server must block it too."],
    "OAUTH-074": ["Search source for google.accounts.id.initialize or g_id_onload.",
                  "No nonce / data-nonce in the config confirms it. Then test nonce replay on the server."],
    "OAUTH-075": ["Search the JS file for initTokenClient.",
                  "Find the API call that sends the access token to your backend and test it with a token from another client (see --checklist)."],
    "OAUTH-076": ["Search the JS file for initCodeClient and read its config.",
                  "A missing state option confirms it. Test whether the callback accepts a code without it."],
    "OAUTH-077": ["Search the JS file for oauth2.googleapis.com/token.",
                  "In DevTools > Network, look for a POST to it and check whether the body has client_secret."],
    "OAUTH-078": ["Log in with the console open and watch for token-like values."],
    "OAUTH-079": ["Search the JS file for access_token= or id_token= followed by a + concatenation.",
                  "In DevTools > Network, look for requests with a token in the query string."],
    "OAUTH-080": ["Base64-decode the state value (or read it directly).",
                  "If it holds a return URL or JSON, try changing it and see whether the app trusts the edited value."],
    "OAUTH-081": ["Compare the state with the current Unix time in seconds or milliseconds.",
                  "A match to the second means it is time-based and guessable."],
    "OAUTH-082": ["Read redirect_uri= in the Google request.",
                  "urn:ietf:wg:oauth:2.0:oob confirms it."],
    "OAUTH-083": ["Read the scheme in redirect_uri= (for example myapp://).",
                  "On a test device, check whether another app can register the same scheme."],
    "OAUTH-084": ["URL-decode redirect_uri= and inspect it character by character.",
                  "Check the registered value in Cloud Console matches this exactly."],
    "OAUTH-085": ["Read the hostname in redirect_uri= and open it.",
                  "If it errors with a 'no such app/site' page, escalate: it may be claimable."],
    "OAUTH-086": ["Read hd= in the Google request.",
                  "Log in with an account from another domain. The server must reject it."],
    "OAUTH-087": ["Read include_granted_scopes= in the Google request.",
                  "Log in twice with different scopes and check that the final grant is what you expect."],
}


def add(res, sev, fid, title, detail, where):
    res["findings"].append({"severity": sev, "id": fid, "title": title, "detail": detail,
                            "where": where, "fix": FIXES.get(fid, ""), "verify": VERIFY.get(fid, [])})


def host_of(u):
    return urllib.parse.urlparse(u).hostname or ""


def is_shared_host(host):
    return any(host == d or host.endswith("." + d) for d in SHARED_HOSTING)


def check_state_shape(state, res, where):
    """Flag state values that carry data or look time-based."""
    raw = urllib.parse.unquote(state)
    carries = False
    if re.match(r"^https?://", raw, re.I) or raw.lstrip().startswith(("{", "[")):
        carries = True
    else:
        try:
            data = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)).decode("utf-8")
            if data.lstrip().startswith(("{", "[")) or re.search(r"https?://|redirect|return|next", data, re.I):
                carries = True
        except Exception:
            pass
    if carries:
        add(res, "LOW", "OAUTH-080", "state carries data (URL or JSON) instead of an opaque value",
            "The state parameter decodes to structured data. If the callback trusts it, attackers can tamper with "
            "return targets or flow parameters.", where)
    if re.fullmatch(r"\d{10}|\d{13}", state):
        add(res, "LOW", "OAUTH-081", "state looks like a timestamp",
            "A 10 or 13 digit number matches a Unix timestamp, which is predictable.", where)


def check_redirect_uri(ru, res, where):
    """Shape checks on redirect_uri that do not depend on the target host."""
    if ru.startswith("urn:ietf:wg:oauth:2.0:oob"):
        add(res, "MEDIUM", "OAUTH-082", "Deprecated out-of-band redirect_uri",
            "The OOB flow (urn:ietf:wg:oauth:2.0:oob) has been shut down by Google. Its presence points to an old, unmaintained integration.",
            where)
        return
    p = urllib.parse.urlparse(ru)
    if p.scheme and p.scheme not in ("http", "https"):
        if not p.scheme.startswith("com.googleusercontent.apps."):
            add(res, "LOW", "OAUTH-083", "Custom URI scheme redirect",
                "Redirect uses '%s://'. Another app on the device can register the same scheme and capture the code." % p.scheme,
                where)
        return
    host = p.hostname or ""
    problems = []
    if "@" in p.netloc:
        problems.append("credentials in the authority (user@host)")
    if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", host) and host != "127.0.0.1":
        problems.append("a raw IP address")
    if ".." in p.path or "%2e" in ru.lower():
        problems.append("path traversal sequences")
    if "*" in ru:
        problems.append("a wildcard")
    if "\\" in ru:
        problems.append("a backslash")
    if p.fragment:
        problems.append("a URL fragment")
    try:
        port = p.port
    except ValueError:
        port = None
        problems.append("an invalid port")
    if port and port not in (80, 443) and host not in ("localhost", "127.0.0.1"):
        problems.append("a non-standard port (%d)" % port)
    if problems:
        add(res, "MEDIUM", "OAUTH-084", "Unusual redirect_uri shape",
            "redirect_uri contains %s: %s" % (", ".join(problems), ru), where)
    if host and is_shared_host(host):
        add(res, "INFO", "OAUTH-085", "redirect_uri on a shared hosting platform",
            "%s sits on a platform where abandoned names can often be claimed by others." % host, where)


def analyze_auth_url(url, res, target_host):
    q = {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlparse(url).query).items()}
    where = url
    types = set(q.get("response_type", "").split())
    state = q.get("state", "")

    if not state:
        add(res, "MEDIUM", "OAUTH-001", "Missing state parameter",
            "No state value in the authorization request. Login CSRF may be possible.", where)
    elif len(state) < 16 or state.isdigit():
        add(res, "LOW", "OAUTH-017", "State value looks low-entropy",
            "state is only %d characters%s, which may be guessable." % (len(state), " and numeric" if state.isdigit() else ""), where)
    if "token" in types:
        add(res, "MEDIUM", "OAUTH-003", "Implicit flow in use (response_type includes token)",
            "Access tokens are returned in the URL fragment instead of using the authorization code flow.", where)
    if "id_token" in types and not q.get("nonce"):
        add(res, "MEDIUM", "OAUTH-004", "id_token requested without nonce",
            "Without a nonce the ID token cannot be bound to the session, which enables replay.", where)
    if "code" in types and not q.get("code_challenge"):
        add(res, "INFO", "OAUTH-005", "No PKCE code_challenge",
            "Acceptable for confidential server-side clients, but SPAs and mobile apps should use PKCE.", where)

    ru = q.get("redirect_uri", "")
    if ru:
        p = urllib.parse.urlparse(ru)
        if p.scheme == "http" and p.hostname not in ("localhost", "127.0.0.1"):
            add(res, "MEDIUM", "OAUTH-006", "redirect_uri uses plain HTTP",
                "Codes or tokens can be intercepted in transit: " + ru, where)
        if p.hostname in ("localhost", "127.0.0.1") and target_host not in ("localhost", "127.0.0.1"):
            add(res, "LOW", "OAUTH-007", "redirect_uri points to localhost on a live site",
                "Likely a leftover development setting: " + ru, where)
        if target_host and p.hostname and not (
            p.hostname == target_host or p.hostname.endswith("." + target_host) or target_host.endswith("." + p.hostname)
        ):
            add(res, "INFO", "OAUTH-008", "redirect_uri on a different domain",
                "Callback goes to %s. Confirm this is intended." % p.hostname, where)
        if re.search(r"(?i)[?&](redirect|next|return|continue|dest|url)[a-z_]*=", ru):
            add(res, "LOW", "OAUTH-016", "redirect_uri carries a redirect-style parameter",
                "The callback URL includes a parameter that may chain into an open redirect: " + ru, where)
        check_redirect_uri(ru, res, where)

    if state:
        check_state_shape(state, res, where)
    if q.get("hd"):
        add(res, "INFO", "OAUTH-086", "hd (hosted domain) hint in the authorization request",
            "hd=%s only filters the account picker. It does not stop users from other domains signing in." % q["hd"], where)
    if q.get("include_granted_scopes", "").lower() == "true":
        add(res, "INFO", "OAUTH-087", "include_granted_scopes enabled",
            "Previously granted scopes are merged into the new grant, so the token may carry more access than this request names.",
            where)
    if q.get("login_hint"):
        add(res, "INFO", "OAUTH-033", "User identifier in the authorization URL",
            "login_hint puts an email or ID in the URL, where it ends up in logs and browser history.", where)
    if q.get("access_type") == "offline":
        add(res, "INFO", "OAUTH-034", "Offline access (refresh tokens) requested",
            "The app asks for a refresh token. Make sure it is stored and revoked safely.", where)
    rhost = urllib.parse.urlparse(ru).hostname if ru else None
    if rhost and not is_local_or_ip(rhost) and network_ok() and not resolves(rhost):
        add(res, "MEDIUM", "OAUTH-019", "redirect_uri host does not resolve",
            "%s has no DNS record. If an attacker can register or claim it, codes and tokens get delivered to them." % rhost,
            where)

    hits = []
    for s in SENSITIVE_SCOPES:
        for sc in q.get("scope", "").split():
            if s in sc and not sc.endswith(NARROW_SCOPES) and s not in hits:
                hits.append(s)
    if hits:
        add(res, "LOW", "OAUTH-009", "Sensitive scopes requested",
            "Scopes touch: %s. Check each is required (least privilege)." % ", ".join(hits), where)
    return q


def detect_gis(texts, res):
    """Google Identity Services and legacy Google Sign-In (JavaScript-driven flows)."""
    gis_src = [s for s, t in texts.items() if GIS_RE.search(t)]
    legacy_src = [s for s, t in texts.items() if LEGACY_RE.search(t)]
    ids = []
    for t in texts.values():
        for cid in CLIENT_ID_RE.findall(t):
            if cid not in ids:
                ids.append(cid)
    for cid in ids:
        if cid not in res["client_ids"]:
            res["client_ids"].append(cid)

    if gis_src:
        add(res, "INFO", "OAUTH-020", "Google Identity Services (JavaScript sign-in) detected",
            "Client ID(s): %s. Server-side checks cannot be seen passively, so verify them manually."
            % (", ".join(ids) if ids else "not found in page"), gis_src[0])
        for src, t in texts.items():
            for uri in LOGIN_URI_RE.findall(t):
                if uri.lower().startswith("http://"):
                    add(res, "MEDIUM", "OAUTH-021", "GIS login_uri uses plain HTTP",
                        "The credential is posted to %s." % uri, src)
        if any(LOGIN_URI_RE.search(t) or UX_REDIRECT_RE.search(t) for t in texts.values()):
            add(res, "INFO", "OAUTH-022", "GIS redirect mode in use",
                "The login endpoint receives the credential via POST and must validate the g_csrf_token double-submit.",
                gis_src[0])
    if legacy_src:
        add(res, "LOW", "OAUTH-023", "Deprecated Google Sign-In library in use",
            "platform.js / gapi.auth2 is deprecated and no longer receives updates.", legacy_src[0])
    return bool(gis_src or legacy_src)


def b64json(seg):
    return json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)).decode("utf-8", "replace"))


def scan_secrets(texts, res):
    seen = set()
    for src, t in texts.items():
        for fid, sev, title, rx, grp in SECRET_PATTERNS:
            for m in rx.finditer(t):
                val = m.group(grp)
                if val in seen:
                    continue
                seen.add(val)
                add(res, sev, fid, title, "Value %s found." % mask(val), src)
        for m in JWT_RE.finditer(t):
            tok = m.group(0)
            if tok in seen:
                continue
            seen.add(tok)
            try:
                header, payload = b64json(tok.split(".")[0]), b64json(tok.split(".")[1])
            except Exception:
                continue
            if str(header.get("alg", "")).lower() == "none":
                add(res, "HIGH", "OAUTH-015", "JWT with alg=none found",
                    "A token using alg=none was found; if the server accepts it, authentication can be bypassed.", src)
            iss = str(payload.get("iss", ""))
            if "accounts.google.com" in iss:
                add(res, "MEDIUM", "OAUTH-014", "Google ID token embedded in client-side code",
                    "A JWT issued by Google (sub=%s) is present in the page or script." % mask(str(payload.get("sub", "?"))), src)
            else:
                add(res, "LOW", "OAUTH-014", "JWT embedded in client-side code",
                    "A JWT (alg=%s, iss=%s) is present in the page or script." % (header.get("alg", "?"), iss or "?"), src)


def check_headers(hdrs, res, where):
    if "referrer-policy" not in hdrs:
        add(res, "LOW", "OAUTH-040", "No Referrer-Policy header",
            "Authorization codes or tokens in URLs may leak to third parties through the Referer header.", where)
    csp = hdrs.get("content-security-policy", "")
    if "x-frame-options" not in hdrs and "frame-ancestors" not in csp:
        add(res, "LOW", "OAUTH-041", "Login page can be framed",
            "Neither X-Frame-Options nor CSP frame-ancestors is set, which allows clickjacking.", where)
    if not csp:
        add(res, "LOW", "OAUTH-043", "No Content-Security-Policy on the login page",
            "Without a CSP, any injected script can read tokens and credentials on the login and callback pages.", where)
    if where.startswith("https") and "strict-transport-security" not in hdrs:
        add(res, "LOW", "OAUTH-044", "No Strict-Transport-Security header",
            "Without HSTS, a network attacker can downgrade the first visit to http and tamper with the sign-in flow.", where)


def finish(res):
    if len(res["client_ids"]) > 1:
        add(res, "INFO", "OAUTH-035", "Multiple Google client IDs in use",
            "%d different client IDs were found: %s." % (len(res["client_ids"]), ", ".join(res["client_ids"])),
            res["target"])
    res["findings"].sort(key=lambda f: -SEV_RANK[f["severity"]])
    return res


# --------------------------------------------------------------------------
# Extra checks: DNS, client-side code, cookies, and active probes
# --------------------------------------------------------------------------
_NET = {}


def resolves(host):
    try:
        socket.getaddrinfo(host, None)
        return True
    except socket.gaierror:
        return False
    except Exception:
        return True


def network_ok():
    """Only trust DNS failures if we can resolve a well-known host (avoids offline false positives)."""
    if "ok" not in _NET:
        _NET["ok"] = resolves("accounts.google.com")
    return _NET["ok"]


def is_local_or_ip(host):
    return host == "localhost" or host.endswith(".local") or ":" in host or bool(re.match(r"^[0-9.]+$", host))


def scan_js_patterns(texts, res):
    """Client-side OAuth anti-patterns (weak state, token storage, postMessage, GIS config, ...)."""
    seen = set()
    for src, t in texts.items():
        for fid, sev, title, rx, detail in JS_CHECKS:
            if (fid, src) not in seen and rx.search(t):
                seen.add((fid, src))
                add(res, sev, fid, title, detail, src)
        for m in re.finditer(r"""addEventListener\(\s*['"]message['"]""", t):
            window = t[m.end(): m.end() + 500]
            if ("OAUTH-030", src) not in seen and not re.search(r"\.origin|origin\s*[!=]==?", window):
                seen.add(("OAUTH-030", src))
                add(res, "LOW", "OAUTH-030", "message event listener without an origin check",
                    "A window message handler does not appear to check event.origin, so any site can send it data.", src)
        for m in re.finditer(r"google\.accounts\.id\.initialize\s*\(", t):
            if ("OAUTH-074", src) not in seen and not re.search(r"nonce", t[m.end(): m.end() + 1200], re.I):
                seen.add(("OAUTH-074", src))
                add(res, "INFO", "OAUTH-074", "Google Identity Services initialised without a nonce",
                    "No nonce was found in the initialize() configuration, so a stolen ID token cannot be tied to a login attempt.", src)
        for m in re.finditer(r"""<div[^>]+id\s*=\s*["']g_id_onload["'][^>]*>""", t, re.I):
            if ("OAUTH-074", src) not in seen and "data-nonce" not in m.group(0).lower():
                seen.add(("OAUTH-074", src))
                add(res, "INFO", "OAUTH-074", "Google Identity Services initialised without a nonce",
                    "The g_id_onload element has no data-nonce attribute.", src)
        for m in re.finditer(r"initCodeClient\s*\(", t):
            if ("OAUTH-076", src) not in seen and not re.search(r"\bstate\b", t[m.end(): m.end() + 1200]):
                seen.add(("OAUTH-076", src))
                add(res, "LOW", "OAUTH-076", "GIS code client configured without state",
                    "initCodeClient() has no state option, which weakens CSRF protection for the code callback.", src)


def check_cookies(cookies, res, where, https):
    for c in cookies:
        parts = [p.strip().lower() for p in c.split(";")]
        name = c.split("=", 1)[0].strip()
        missing = []
        if https and "secure" not in parts[1:]:
            missing.append("Secure")
        if "httponly" not in parts[1:]:
            missing.append("HttpOnly")
        if not any(p.startswith("samesite") for p in parts[1:]):
            missing.append("SameSite")
        if missing:
            add(res, "LOW", "OAUTH-042", "Login cookie is missing security flags",
                "Cookie '%s' set during login lacks: %s." % (name, ", ".join(missing)), where)


def with_params(url, params):
    p = urllib.parse.urlparse(url)
    q = [(k, v) for k, v in urllib.parse.parse_qsl(p.query, keep_blank_values=True) if k not in params]
    q += list(params.items())
    return urllib.parse.urlunparse(p._replace(query=urllib.parse.urlencode(q)))


def redirect_hosts(auth_urls):
    out = []
    for item in auth_urls.values():
        u = item[0] if isinstance(item, tuple) else item
        ru = urllib.parse.parse_qs(urllib.parse.urlparse(u).query).get("redirect_uri", [""])[0]
        h = urllib.parse.urlparse(ru).hostname
        if h and h not in out:
            out.append(h)
    return out


def callback_urls(auth_urls, final):
    """Callback paths taken from redirect_uri values, probed on the scanned origin."""
    out = []
    for item in auth_urls.values():
        u = item[0] if isinstance(item, tuple) else item
        ru = urllib.parse.parse_qs(urllib.parse.urlparse(u).query).get("redirect_uri", [""])[0]
        path = urllib.parse.urlparse(ru).path
        if path:
            cb = urllib.parse.urljoin(final, path)
            if cb not in out:
                out.append(cb)
    return out


def google_redirect_uri(r):
    if not r or r["kind"] != "google":
        return ""
    return urllib.parse.parse_qs(urllib.parse.urlparse(r["url"]).query).get("redirect_uri", [""])[0]


def active_probes(login_links, callbacks, fx, o, res):
    """Safe active checks. Sends canary values only; the .invalid canary host never resolves."""
    reflect = [
        ("redirect_uri", CANARY_HOST, "HIGH", "redirect_uri is controlled by a request parameter",
         "Sending redirect_uri=%s to the login endpoint changed the redirect_uri in the Google request. "
         "An attacker could steal codes or tokens." % CANARY_URL),
        ("client_id", CANARY_VAL + "client", "MEDIUM", "client_id is controlled by a request parameter",
         "A client_id sent to the login endpoint was passed on to Google."),
        ("scope", CANARY_VAL + "scope", "MEDIUM", "scope is controlled by a request parameter",
         "A scope value sent to the login endpoint was passed on to Google, so users can be pushed to grant extra access."),
        ("state", CANARY_VAL + "state", "MEDIUM", "state is controlled by a request parameter",
         "A state value sent to the login endpoint was used as-is, which enables session fixation and login CSRF."),
        ("response_type", "code token", "MEDIUM", "response_type is controlled by a request parameter",
         "The flow type can be downgraded by a request parameter."),
    ]
    for link in login_links[:3]:
        time.sleep(o.delay)
        r = fx.probe(with_params(link, REFLECT_PARAMS))
        if r and r["kind"] == "google":
            q = {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlparse(r["url"]).query).items()}
            for key, needle, sev, title, detail in reflect:
                if needle in q.get(key, ""):
                    add(res, sev, "OAUTH-060", title, detail, link)
        time.sleep(o.delay)
        r = fx.probe(with_params(link, {k: CANARY_URL for k in REDIRECT_PARAMS}))
        if r and r["kind"] == "canary":
            add(res, "MEDIUM", "OAUTH-063", "Open redirect on the login endpoint",
                "The login endpoint redirected to an attacker-supplied URL (%s)." % r["url"], link)
    for cb in callbacks[:2]:
        time.sleep(o.delay)
        r = fx.probe(with_params(cb, {"code": "oauthscan-test-code", "state": "oauthscan-test-state"}))
        if not r:
            continue
        body = r.get("body", "")
        if SERVER_ERROR_RE.search(body):
            add(res, "LOW", "OAUTH-064", "Callback leaks debug information",
                "A forged callback request produced a response containing stack-trace or debug text.", cb)
        elif r["status"] >= 500:
            add(res, "LOW", "OAUTH-064", "Callback returns a server error on forged input",
                "A forged code and state caused HTTP %d instead of a clean rejection." % r["status"], cb)
        elif r["status"] < 400 and not re.search(r"error|invalid|denied|login|signin|mismatch|csrf",
                                                 r["url"] + " " + body[:3000], re.I):
            add(res, "INFO", "OAUTH-065", "Callback did not clearly reject a forged state",
                "A callback with a made-up code and state returned HTTP %d without an error. "
                "Confirm manually that state is verified." % r["status"], cb)


def active_probes_extra(login_links, callbacks, fx, o, res, host):
    """Redirect-filter bypasses, forwarded-header injection, callback reflection and missing-state checks."""
    variants = [
        ("protocol-relative", "//%s/cb" % CANARY_HOST),
        ("userinfo trick", "https://%s@%s/cb" % (host, CANARY_HOST)),
        ("suffix trick", "https://%s.%s/cb" % (host, CANARY_HOST)),
    ]
    fwd = {"X-Forwarded-Host": CANARY_HOST, "X-Forwarded-Server": CANARY_HOST,
           "X-Original-Host": CANARY_HOST, "Forwarded": "host=%s" % CANARY_HOST}
    for link in login_links[:3]:
        for label, payload in variants:
            time.sleep(o.delay)
            r = fx.probe(with_params(link, {k: payload for k in REDIRECT_PARAMS}))
            if r and r["kind"] == "canary":
                add(res, "MEDIUM", "OAUTH-063", "Open redirect filter bypass (%s)" % label,
                    "The login endpoint redirected to %s even though it may filter plain external URLs." % r["url"], link)
                break
        time.sleep(o.delay)
        base = fx.probe(link)
        time.sleep(o.delay)
        r = fx.probe(link, fwd)
        ru = google_redirect_uri(r)
        if ru and CANARY_HOST in (urllib.parse.urlparse(ru).hostname or ""):
            add(res, "HIGH", "OAUTH-061", "redirect_uri is built from the Host / X-Forwarded-Host header",
                "Sending X-Forwarded-Host: %s changed the redirect_uri sent to Google. An attacker who can influence "
                "that header can redirect codes and tokens." % CANARY_HOST, link)
        elif r and r["kind"] == "canary":
            add(res, "MEDIUM", "OAUTH-061", "Redirect target is built from forwarded host headers",
                "The login endpoint redirected to %s after receiving X-Forwarded-Host." % r["url"], link)
        time.sleep(o.delay)
        r = fx.probe(link, {"X-Forwarded-Proto": "http"})
        if google_redirect_uri(base).startswith("https://") and google_redirect_uri(r).startswith("http://"):
            add(res, "LOW", "OAUTH-062", "redirect_uri scheme follows X-Forwarded-Proto",
                "Sending X-Forwarded-Proto: http switched the redirect_uri from https to http.", link)
    tagged = "oauthscanXSS<oauthscantag>\"'"
    for cb in callbacks[:2]:
        time.sleep(o.delay)
        r = fx.probe(with_params(cb, {"error": "access_denied", "error_description": tagged,
                                      "state": "oauthscan-test-state"}))
        if r and "<oauthscantag>" in r.get("body", ""):
            add(res, "MEDIUM", "OAUTH-066", "Callback reflects error parameters without encoding",
                "An <oauthscantag> marker sent in error_description came back unescaped in the response.", cb)
        time.sleep(o.delay)
        r = fx.probe(with_params(cb, {"code": "oauthscan-test-code"}))
        if r and r["status"] < 400 and not re.search(r"error|invalid|denied|login|signin|mismatch|csrf",
                                                     r["url"] + " " + r.get("body", "")[:3000], re.I):
            add(res, "INFO", "OAUTH-065", "Callback did not clearly reject a request with no state",
                "A callback with a made-up code and no state returned HTTP %d without an error. "
                "Confirm manually that a missing state is rejected." % r["status"], cb)


def active_file_probes(final, fx, o, res):
    """Look for Google credential files left in the web root."""
    for path in EXPOSED_FILES:
        time.sleep(o.delay)
        url = urllib.parse.urljoin(final, path)
        r = fx.probe(url)
        if r and r["kind"] == "page" and r["status"] == 200 and EXPOSED_RE.search(r["body"]):
            add(res, "HIGH", "OAUTH-051", "Credential file exposed in the web root",
                "%s returned HTTP 200 and contains Google credential patterns. The content is not stored by this tool." % path,
                url)


def active_takeover_probes(auth_urls, target_host, fx, o, res):
    """Check redirect_uri hosts for 'unclaimed' pages from common hosting platforms."""
    for h in redirect_hosts(auth_urls):
        if h == target_host or is_local_or_ip(h):
            continue
        time.sleep(o.delay)
        r = fx.probe("https://%s/" % h)
        if not r:
            continue
        low = r.get("body", "").lower()
        for name, needle in TAKEOVER_FINGERPRINTS:
            if needle.lower() in low:
                add(res, "HIGH", "OAUTH-067", "redirect_uri host looks claimable (%s)" % name,
                    "%s shows a page typical of an unclaimed %s name. If someone else can register it, they receive "
                    "authorization codes and tokens." % (h, name), "https://%s/" % h)
                break


# --------------------------------------------------------------------------
# Scan: live URL
# --------------------------------------------------------------------------
def scan_url(target, fx, o, ui):
    res = new_result(target, "url")
    auth_urls = {}
    login_endpoints = []

    def register(u, source):
        key = re.sub(r"([?&])(?:state|nonce|code_challenge)=[^&]*", r"\1x=", u)
        auth_urls.setdefault(key, (u, source))

    with ui.task("Fetching target") as t:
        try:
            html, final, hdrs = fx.get(target)
        except StopAtGoogle as e:
            register(e.url, "redirect from " + target)
            html, final, hdrs = "", target, {}
        except Exception as e:
            t.fail(str(e)[:70])
            res["error"] = str(e)
            return finish(res)
        t.note = urllib.parse.urlparse(final).netloc

    host = host_of(final)
    if final.startswith("http://") and host not in ("localhost", "127.0.0.1"):
        add(res, "MEDIUM", "OAUTH-045", "Login page served over plain HTTP",
            "The page that starts the sign-in flow is delivered without TLS, so it can be modified in transit.", final)
    texts = {final: norm(html)}

    with ui.task("Collecting JavaScript") as t:
        js_urls = []
        for s in SCRIPT_RE.findall(html):
            full = urllib.parse.urljoin(final, unescape(s))
            if host_of(full) == host and full not in js_urls:
                js_urls.append(full)
        for ju in js_urls[: o.max_js]:
            time.sleep(o.delay)
            try:
                body, _, _ = fx.get(ju)
                texts[ju] = norm(body)
            except Exception:
                continue
        t.note = "%d file(s)" % (len(texts) - 1)

    with ui.task("Searching for Google sign-in flows") as t:
        for src, txt in texts.items():
            for m in GOOGLE_AUTH_RE.findall(txt):
                register(m, src)
        links = []
        for l in LINK_RE.findall(html):
            full = urllib.parse.urljoin(final, unescape(l))
            p = urllib.parse.urlparse(full)
            if (p.scheme in ("http", "https") and p.hostname == host and LOGIN_HINT_RE.search(full)
                    and not STATIC_ASSET_RE.search(full) and full not in links):
                links.append(full)
        checked = 0
        cookie_seen = set()
        static_checks = (("state", "OAUTH-002", "Static state value"),
                         ("nonce", "OAUTH-031", "Static nonce"),
                         ("code_challenge", "OAUTH-032", "Static PKCE code_challenge"))
        for link in links[:10]:
            time.sleep(o.delay)
            g1, cookies = fx.follow_full(link)
            if not g1:
                continue
            login_endpoints.append(link)
            register(g1, "login link " + link)
            for ck in cookies:
                nm = ck.split("=", 1)[0].strip()
                if nm not in cookie_seen:
                    cookie_seen.add(nm)
                    check_cookies([ck], res, link, final.startswith("https"))
            if checked < 5:
                time.sleep(o.delay)
                g2 = fx.follow(link)
                checked += 1
                p1 = urllib.parse.parse_qs(urllib.parse.urlparse(g1).query)
                p2 = urllib.parse.parse_qs(urllib.parse.urlparse(g2 or "").query)
                for key, fid, title in static_checks:
                    v1, v2 = p1.get(key, [None])[0], p2.get(key, [None])[0]
                    if v1 and v2 and v1 == v2:
                        add(res, "MEDIUM", fid, title,
                            "The same %s was returned on two separate requests, so it is not random per login." % key,
                            link)
        has_js_flow = detect_gis(texts, res)
        t.note = "%d redirect flow(s), %d client ID(s)" % (len(auth_urls), len(res["client_ids"]))

    with ui.task("Analyzing authorization requests") as t:
        for u, src in auth_urls.values():
            q = analyze_auth_url(u, res, host)
            cid = q.get("client_id")
            if cid and cid not in res["client_ids"]:
                res["client_ids"].append(cid)
            res["notes"].append("Auth flow via " + src)
        if not auth_urls and not has_js_flow:
            add(res, "INFO", "OAUTH-000", "No Google OAuth flow detected",
                "No Google authorization URL or Google sign-in library found in the page, its scripts, or common login links.",
                target)
        t.note = "%d request(s)" % len(auth_urls)

    with ui.task("Scanning for secrets and tokens") as t:
        before = len(res["findings"])
        scan_secrets(texts, res)
        t.note = "%d issue(s)" % (len(res["findings"]) - before)

    if auth_urls or has_js_flow:
        with ui.task("Checking JavaScript for OAuth anti-patterns") as t:
            before = len(res["findings"])
            scan_js_patterns(texts, res)
            t.note = "%d issue(s)" % (len(res["findings"]) - before)
        with ui.task("Checking security headers") as t:
            before = len(res["findings"])
            check_headers(hdrs, res, final)
            t.note = "%d issue(s)" % (len(res["findings"]) - before)

    if o.active:
        cbs = callback_urls(auth_urls, final)
        if login_endpoints:
            with ui.task("Active probes (parameter injection, open redirect, headers, callback)") as t:
                before = len(res["findings"])
                active_probes(login_endpoints, cbs, fx, o, res)
                active_probes_extra(login_endpoints, cbs, fx, o, res, host)
                t.note = "%d issue(s)" % (len(res["findings"]) - before)
        else:
            res["notes"].append("Active probes skipped: no login endpoint that redirects to Google was found")
        if auth_urls or has_js_flow:
            with ui.task("Active probes (exposed credential files, claimable redirect hosts)") as t:
                before = len(res["findings"])
                active_file_probes(final, fx, o, res)
                active_takeover_probes(auth_urls, host, fx, o, res)
                t.note = "%d issue(s)" % (len(res["findings"]) - before)
    return finish(res)


# --------------------------------------------------------------------------
# Scan: HAR file
# --------------------------------------------------------------------------
def hget(headers, name):
    for h in headers or []:
        if h.get("name", "").lower() == name:
            return h.get("value", "")
    return ""


def scan_har(path, o, ui):
    res = new_result(path, "har")
    with ui.task("Reading HAR file") as t:
        try:
            with open(path, encoding="utf-8") as fh:
                entries = json.load(fh).get("log", {}).get("entries", [])
        except Exception as e:
            t.fail(str(e)[:70])
            res["error"] = str(e)
            return finish(res)
        t.note = "%d requests" % len(entries)

    auth_urls, texts, states, callbacks = {}, {}, {}, []
    har_cookies = set()
    with ui.task("Replaying the login flow") as t:
        for e in entries:
            req, resp = e.get("request", {}), e.get("response", {})
            url = req.get("url", "")
            rawloc = hget(resp.get("headers"), "location")
            loc = urllib.parse.urljoin(url, rawloc)
            for cand in (url, loc):
                if cand and GOOGLE_AUTH_RE.match(cand):
                    key = re.sub(r"([?&])state=[^&]*", r"\1state=", cand)
                    auth_urls.setdefault(key, cand)
                    q = urllib.parse.parse_qs(urllib.parse.urlparse(cand).query)
                    cid = q.get("client_id", [""])[0]
                    for pk in ("state", "nonce", "code_challenge"):
                        pv = q.get(pk, [""])[0]
                        if pv:
                            states.setdefault((pk, cid), []).append(pv)
                    if cand == loc:
                        for h in resp.get("headers", []):
                            if h.get("name", "").lower() == "set-cookie" and h.get("value") not in har_cookies:
                                har_cookies.add(h.get("value"))
                                check_cookies([h.get("value", "")], res, url, url.startswith("https"))
            if rawloc and re.search(r"[#?&](?:access_token|id_token)=", rawloc) and host_of(loc) != "accounts.google.com":
                add(res, "MEDIUM", "OAUTH-012", "OAuth token returned in a redirect Location",
                    "A redirect from %s carries a token in its URL." % host_of(url), url)
            if host_of(url) == "oauth2.googleapis.com" and urllib.parse.urlparse(url).path.rstrip("/") == "/token":
                post = (req.get("postData") or {}).get("text") or ""
                if "client_secret=" in post or '"client_secret"' in post:
                    add(res, "HIGH", "OAUTH-010", "Client secret sent from the browser to Google's token endpoint",
                        "The token exchange runs in the browser and includes client_secret.", url)
                else:
                    add(res, "LOW", "OAUTH-077", "Token exchange performed in the browser",
                        "The browser calls Google's token endpoint directly. Confirm this is a public client using PKCE.", url)
            q = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
            if host_of(url) != "accounts.google.com":
                if "code" in q and "state" in q:
                    callbacks.append((url, resp))
                for tp in ("id_token", "access_token", "refresh_token"):
                    if tp in q:
                        add(res, "MEDIUM", "OAUTH-012", "OAuth token passed in a URL",
                            "%s is sent as a query parameter to %s." % (tp, host_of(url)), url)
            ref = hget(req.get("headers"), "referer")
            if ref and host_of(ref) != host_of(url) and re.search(r"[?&#](code|access_token|id_token)=", ref):
                add(res, "MEDIUM", "OAUTH-050", "OAuth code or token leaked via Referer",
                    "A request to %s carried a Referer containing an OAuth code or token." % host_of(url), ref)
            content = resp.get("content", {})
            body = content.get("text")
            if body and ("javascript" in content.get("mimeType", "") or "html" in content.get("mimeType", "")
                         or "json" in content.get("mimeType", "")):
                if content.get("encoding") == "base64":
                    try:
                        body = base64.b64decode(body).decode("utf-8", "replace")
                    except Exception:
                        continue
                texts[url] = norm(body)
        t.note = "%d auth request(s), %d callback(s)" % (len(auth_urls), len(callbacks))

    with ui.task("Analyzing authorization requests") as t:
        for u in auth_urls.values():
            q = analyze_auth_url(u, res, None)
            cid = q.get("client_id")
            if cid and cid not in res["client_ids"]:
                res["client_ids"].append(cid)
        static_ids = {"state": ("OAUTH-002", "Static state value"),
                      "nonce": ("OAUTH-031", "Static nonce"),
                      "code_challenge": ("OAUTH-032", "Static PKCE code_challenge")}
        for (pk, cid), vals in states.items():
            if len(vals) >= 2 and len(set(vals)) == 1:
                fid, title = static_ids[pk]
                add(res, "MEDIUM", fid, title,
                    "The same %s appears in %d separate authorization requests." % (pk, len(vals)),
                    "client_id=" + (cid or "?"))
        has_js_flow = detect_gis(texts, res)
        if not auth_urls and not has_js_flow:
            add(res, "INFO", "OAUTH-000", "No Google OAuth flow detected",
                "The HAR file contains no Google authorization request.", path)
        t.note = "%d request(s)" % len(auth_urls)

    with ui.task("Scanning responses for secrets and tokens") as t:
        before = len(res["findings"])
        scan_secrets(texts, res)
        if auth_urls or has_js_flow:
            scan_js_patterns(texts, res)
        t.note = "%d issue(s)" % (len(res["findings"]) - before)

    with ui.task("Checking callback headers") as t:
        before = len(res["findings"])
        for url, resp in callbacks[:1]:
            hdrs = {h.get("name", "").lower(): h.get("value", "") for h in resp.get("headers", [])}
            if "referrer-policy" not in hdrs:
                add(res, "LOW", "OAUTH-040", "No Referrer-Policy header on callback page",
                    "The callback URL contains the code and state, which can leak through Referer.", url)
        t.note = "%d issue(s)" % (len(res["findings"]) - before)
    return finish(res)


# --------------------------------------------------------------------------
# Reports
# --------------------------------------------------------------------------
def write_json(path, results):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"tool": "OAuthScan " + VERSION, "generated": datetime.now().isoformat(timespec="seconds"),
                   "results": results,
                   "manual_checklist": [{"test": a, "how": b} for a, b in CHECKLIST]}, fh, indent=2)


def write_md(path, results):
    L = ["# OAuthScan report", "", "_Generated %s_" % datetime.now().strftime("%Y-%m-%d %H:%M"), "",
         "| Target | High | Medium | Low | Info | Score |", "|---|---|---|---|---|---|"]
    for r in results:
        c = count_by_sev(r["findings"])
        L.append("| %s | %d | %d | %d | %d | %d |" % (r["target"], c["HIGH"], c["MEDIUM"], c["LOW"], c["INFO"],
                                                       risk_score(r["findings"])))
    for r in results:
        L += ["", "## " + r["target"], ""]
        if r.get("error"):
            L.append("**Error:** " + r["error"])
            continue
        if r["client_ids"]:
            L.append("Client IDs: " + ", ".join("`%s`" % c for c in r["client_ids"]))
            L.append("")
        if not r["findings"]:
            L.append("No issues found.")
        for f in r["findings"]:
            L += ["### [%s] %s: %s" % (f["severity"], f["id"], f["title"]), "", f["detail"], "",
                  "- **Where:** `%s`" % f["where"]]
            if f.get("fix"):
                L.append("- **Fix:** " + f["fix"])
            if f.get("verify"):
                L.append("- **Verify manually:**")
                for n, step in enumerate(f["verify"], 1):
                    L.append("  %d. %s" % (n, step))
            L.append("")
    L += ["", "## Manual test checklist", "", "Server-side flaws cannot be seen passively. Cover these by hand:", ""]
    for i, (title, how) in enumerate(CHECKLIST, 1):
        L.append("%d. **%s**: %s" % (i, title, how))
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(L) + "\n")


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def build_parser():
    ap = argparse.ArgumentParser(
        prog="oauthscan",
        description="Google OAuth misconfiguration scanner. Use only on targets you are authorized to test.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Examples:\n  oauthscan.py https://target.example.com\n"
               "  oauthscan.py -l targets.txt --md report.md\n  oauthscan.py --har login.har --json out.json",
    )
    ap.add_argument("urls", nargs="*", help="one or more target URLs")
    ap.add_argument("-l", "--list", metavar="FILE", help="file with one target URL per line")
    ap.add_argument("--har", metavar="FILE", action="append", default=[], help="analyze a HAR export (repeatable)")
    ap.add_argument("--json", metavar="FILE", help="save results as JSON")
    ap.add_argument("--md", metavar="FILE", help="save results as a Markdown report")
    ap.add_argument("-H", "--header", action="append", default=[], metavar="'Name: value'",
                    help="extra request header, e.g. a session cookie (repeatable)")
    ap.add_argument("--proxy", metavar="URL", help="HTTP proxy, e.g. http://127.0.0.1:8080 for Burp")
    ap.add_argument("--insecure", action="store_true", help="skip TLS verification (for intercepting proxies)")
    ap.add_argument("--timeout", type=float, default=10, help="request timeout in seconds (default 10)")
    ap.add_argument("--delay", type=float, default=0.5, help="seconds between requests (default 0.5)")
    ap.add_argument("--max-js", type=int, default=15, help="max JavaScript files per target (default 15)")
    ap.add_argument("--min-severity", choices=[s.lower() for s in SEVS[::-1]], default="info",
                    help="hide findings below this severity (default info)")
    ap.add_argument("--fail-on", choices=["high", "medium", "low", "info", "never"], default="medium",
                    help="exit code 1 if a finding at or above this severity exists (default medium)")
    ap.add_argument("--active", action="store_true",
                    help="also run active probes: parameter injection, open redirect bypasses, forwarded-header "
                         "injection, forged callbacks, credential-file and claimable-host checks")
    ap.add_argument("--yes", action="store_true", help="skip the permission prompt in active mode")
    ap.add_argument("--checklist", action="store_true",
                    help="print the manual test checklist for server-side OAuth flaws")
    ap.add_argument("--brief", action="store_true", help="hide the manual verification steps under each finding")
    ap.add_argument("--no-color", action="store_true", help="disable colors")
    ap.add_argument("-q", "--quiet", action="store_true", help="no banner or progress, findings only")
    ap.add_argument("--version", action="version", version="OAuthScan " + VERSION)
    return ap


def main():
    o = build_parser().parse_args()
    ui = UI(color=not o.no_color, quiet=o.quiet)

    targets = list(o.urls)
    if o.list:
        try:
            with open(o.list, encoding="utf-8") as fh:
                targets += [ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")]
        except OSError as e:
            print("Cannot read %s: %s" % (o.list, e), file=sys.stderr)
            sys.exit(2)
    targets = [t if "://" in t else "https://" + t for t in targets]
    ui.brief = o.brief
    if o.checklist and not targets and not o.har:
        ui.banner()
        ui.show_checklist()
        sys.exit(0)
    if not targets and not o.har:
        build_parser().print_help()
        sys.exit(2)

    if o.active and targets and not o.yes:
        print("Active mode sends modified requests: injected parameters, canary redirects, forwarded-host headers,")
        print("forged callbacks, requests for common credential file names, and a GET to each redirect_uri host.")
        print("Only use it on targets you own or have explicit permission to test.")
        try:
            answer = input("Type 'yes' to continue: ")
        except EOFError:
            answer = ""
        if answer.strip().lower() != "yes":
            print("Aborted.")
            sys.exit(2)

    ui.banner()
    fx = Fetcher(o.timeout, o.header, o.proxy, o.insecure)
    results = []
    min_rank = SEV_RANK[o.min_severity.upper()]

    jobs = [("url", t) for t in targets] + [("har", h) for h in o.har]
    try:
        for kind, item in jobs:
            ui.rule(("HAR  " if kind == "har" else "") + ui.trunc(item, ui.w - 16))
            res = scan_url(item, fx, o, ui) if kind == "url" else scan_har(item, o, ui)
            results.append(res)
            ui.out()
            if res["client_ids"]:
                label = "Client ID" if len(res["client_ids"]) == 1 else "Client IDs"
                ui.out("  %s %s  %s" % (ui.c(ui.s["arrow"], "36"), label, ", ".join(res["client_ids"])))
                ui.out()
            shown = [f for f in res["findings"] if SEV_RANK[f["severity"]] >= min_rank]
            if res.get("error"):
                ui.out("  %s %s" % (ui.c("Scan failed:", "1;31"), res["error"]))
                ui.out()
            elif not shown:
                ui.out("  %s No issues at this severity level." % ui.c(ui.s["ok"], "32"))
                ui.out()
            for f in shown:
                ui.show_finding(f)
            if not res.get("error"):
                ui.summary(res)
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        sys.exit(130)

    if len(results) > 1:
        ui.final_table(results)
    if o.checklist:
        ui.show_checklist()
    else:
        ui.step(ui.c("  Tip: passive scans can't see server-side bugs. Use --checklist for the manual tests"
                     " and --active for safe probes.", "90"))
        ui.step("")
    if o.json:
        write_json(o.json, results)
        ui.step("  %s JSON report  %s" % (ui.c(ui.s["ok"], "32"), o.json))
    if o.md:
        write_md(o.md, results)
        ui.step("  %s Markdown report  %s" % (ui.c(ui.s["ok"], "32"), o.md))
    if o.json or o.md:
        ui.step("")

    if all(r.get("error") for r in results):
        sys.exit(2)
    if o.fail_on != "never":
        limit = SEV_RANK[o.fail_on.upper()]
        if any(SEV_RANK[f["severity"]] >= limit for r in results for f in r["findings"]):
            sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    try:
        main()
    except BrokenPipeError:
        # Output was piped to something like `head` that closed early.
        try:
            sys.stdout = open(os.devnull, "w")
        finally:
            sys.exit(0)
