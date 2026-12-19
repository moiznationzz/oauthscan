# OAuthScan

A command-line scanner for **Google OAuth ("Sign in with Google") misconfigurations**.
Give it a URL or a HAR file and it audits the login flow, explains each finding, suggests a fix, and tells you how to confirm it by hand.

- Python 3.8+, standard library only (no installs)
- Passive by default: normal GET requests, no credentials submitted, never contacts Google
- Optional `--active` mode with canary-based probes (asks for confirmation first)
- Readable terminal UI, plus JSON and Markdown reports

> **Authorized use only.** Run this tool against systems you own, lab environments, or programs whose scope explicitly allows testing. You are responsible for how you use it.

---

## Install

```bash
git clone https://github.com/moiznationzz/oauthscan.git
cd oauthscan
python3 oauthscan.py --help
```

## Quick start

```bash
python3 oauthscan.py https://target.example.com
```

More examples:

```bash
# several targets and a Markdown report
python3 oauthscan.py https://a.example.com https://b.example.com --md report.md

# targets from a file (one URL per line, # for comments)
python3 oauthscan.py -l targets.txt --json out.json

# analyze a browser-exported HAR (for JavaScript-driven sign-in buttons)
python3 oauthscan.py --har login-flow.har

# through Burp, scanning as a logged-in user
python3 oauthscan.py https://target.example.com --proxy http://127.0.0.1:8080 --insecure -H "Cookie: session=abc"

# extra active probes (needs permission)
python3 oauthscan.py https://target.example.com --active

# manual tests for server-side bugs
python3 oauthscan.py --checklist
```

---

## How it works

**URL mode**

1. Loads the page and its same-site JavaScript files.
2. Looks for Google authorization URLs and Google Identity Services (GIS) code.
3. Follows likely login links (`/login`, `/auth/google`, ...) and stops the moment a redirect reaches `accounts.google.com`.
4. Requests each login link twice to detect static `state`, `nonce` and PKCE values.
5. Analyzes every authorization request, scans for secrets and tokens, checks JavaScript patterns, headers and cookies.

**HAR mode**

Export the login flow from your browser's DevTools (Network > Save all as HAR) and run `--har file.har`. Use it when the Google button is built by JavaScript and URL mode reports "No Google OAuth flow detected".

**Active mode** (`--active`)

Adds probes that send canary values to the target. The canary host uses the `.invalid` TLD, which never resolves, so nothing leaves your machine. See [Active probes](#active-probes).

---

## Findings

Every finding has an ID, severity (HIGH / MEDIUM / LOW / INFO), the location, a fix, and numbered manual verification steps. A risk score (0-100) and verdict summarize each target.

| Area | IDs | Examples |
|---|---|---|
| Authorization request | 001-009, 016, 017, 019, 031-034, 080-087 | missing or static `state`, implicit flow, `id_token` without nonce, no PKCE, http or localhost `redirect_uri`, unusual redirect URI shapes, OOB redirect, custom URI scheme, redirect host that does not resolve, state carrying data or a timestamp, sensitive scopes, `hd` hint, `include_granted_scopes` |
| Google Identity Services | 020-023, 074-076 | GIS detected, `login_uri` over http, redirect mode and `g_csrf_token`, deprecated `gapi.auth2`, no nonce, token client, code client without `state` |
| Secrets and tokens | 010-015, 051 | `client_secret`, access and refresh tokens, tokens in URLs, API keys, JWTs in client code, `alg=none`, private keys and service account JSON |
| Client-side code | 018, 024-030, 070-073, 077-079 | weak randomness for state or nonce, tokens in web storage, `postMessage` with `*`, no origin check, tokens read from the URL fragment, `redirect_uri` built from `window.location`, `hd` check in the browser, code exchange in the browser, tokens in `console.log` or URLs |
| Transport, headers, cookies | 040-045, 050 | no Referrer-Policy, framing allowed, no CSP, no HSTS, login page over http, cookie flags, code or token leaked through Referer |
| Active probes | 051, 060-067 | parameter injection, open redirect and filter bypasses, forwarded-host injection, callback reflection, credential files, claimable redirect hosts |
| Other | 000, 035 | no OAuth flow detected, multiple client IDs |

Run any scan and the `fix` and `test` lines under each finding give the details.

### Active probes

Only with `--active`, and only after you type `yes` (or pass `--yes`):

- Sends `redirect_uri`, `client_id`, `scope`, `state` and `response_type` canaries to login endpoints and checks whether they reach the Google request (OAUTH-060)
- Open redirect parameters, including bypass variants (`//host`, `https://target@host`, `target.host`) (OAUTH-063)
- `X-Forwarded-Host` and `X-Forwarded-Proto` injection into `redirect_uri` (OAUTH-061, 062)
- Forged callbacks: debug leaks, server errors, no clear rejection of a bad or missing `state` (OAUTH-064, 065)
- Unencoded reflection of `error_description` on the callback (OAUTH-066)
- Common credential file names in the web root (`client_secret.json`, `credentials.json`, `.env`, ...) (OAUTH-051)
- Redirect hosts that show an "unclaimed site" page from common hosting platforms (OAUTH-067)

---

## What a passive scan cannot see

Many serious OAuth bugs live in the server's token handling and cannot be seen from outside: ID token verification, `aud` and `azp` checks, account matching by email instead of `sub`, code reuse, PKCE enforcement, and more.

`--checklist` prints 32 manual tests for these, and the same list is added to JSON and Markdown reports. OAuthScan will never tell you a site is "secure", only that it found nothing in the areas it can observe.

It also cannot know which `redirect_uri` values are registered with Google, because it never contacts Google. Review those in the Google Cloud Console.

---

## Options

| Option | Description |
|---|---|
| `urls...` | One or more target URLs (`https://` is assumed if missing) |
| `-l, --list FILE` | File with one target per line |
| `--har FILE` | Analyze a HAR export (repeatable) |
| `--json FILE` | Save results as JSON |
| `--md FILE` | Save a Markdown report |
| `-H, --header 'Name: value'` | Extra request header, for example a session cookie (repeatable) |
| `--proxy URL` | HTTP proxy, for example Burp at `http://127.0.0.1:8080` |
| `--insecure` | Skip TLS verification (for intercepting proxies) |
| `--timeout SEC` | Request timeout (default 10) |
| `--delay SEC` | Pause between requests (default 0.5) |
| `--max-js N` | Max JavaScript files per target (default 15) |
| `--min-severity LEVEL` | Hide findings below `high`, `medium`, `low` or `info` |
| `--fail-on LEVEL` | Exit code 1 if a finding at or above this level exists (default `medium`, or `never`) |
| `--active` | Run the active probes |
| `--yes` | Skip the active-mode confirmation prompt |
| `--checklist` | Print the manual test checklist |
| `--brief` | Hide the manual verification steps under each finding |
| `--no-color` | Disable color (`NO_COLOR` is respected too) |
| `-q, --quiet` | No banner or progress, findings only |
| `--version` | Show the version |

**Exit codes:** `0` no finding at or above `--fail-on`, `1` finding at or above it, `2` usage error or all targets failed, `130` interrupted.

---

## Trying it safely

Two small demo sites make a good practice target:

- a deliberately vulnerable site (for example on `127.0.0.1:8001`)
- a correctly configured one (for example on `127.0.0.1:8002`)

Run the scanner against both. The first should produce many findings, the second should be close to clean. Then change one setting on the secure site (for example remove PKCE) and confirm the matching finding appears.

Other safe targets: PortSwigger Web Security Academy, OWASP Juice Shop, and your own applications.

---

## Reading the output

```
 MEDIUM  OAUTH-002  Static state value
 │ The same state was returned on two separate requests, so it is not random per login.
 │ at  http://127.0.0.1:8001/login
 │ fix Use a fresh random state value for every login attempt, not a constant.
 │ test 1 Click Sign in with Google twice (log out or use a private window in between).
 │ test 2 Compare the state= value in both accounts.google.com requests.
 │ test 3 The same value both times means it is static.
```

- **Severity** reflects typical impact, not a verified exploit.
- **INFO** findings are reminders or context (for example "no PKCE" is fine for server-side clients).
- Always confirm a finding with the `test` steps before reporting it.

---

## Limitations

- Heuristics can produce false positives and false negatives. Treat results as leads to confirm.
- JavaScript-only flows need HAR mode.
- Only same-origin JavaScript files are fetched, up to `--max-js`.
- Active probes cover the app's own endpoints, not Google's behavior.
- Findings from DNS checks depend on your network and resolver.

---

## Responsible use

Only test targets you own or have written permission to test. Follow each program's rules on automated testing and rate limits (use `--delay`). Do not use leaked secrets or tokens you find. Confirm they exist, report them, and let the owner rotate them. Active mode sends modified requests and should be used with extra care.

## License

MIT, see [LICENSE](LICENSE).
