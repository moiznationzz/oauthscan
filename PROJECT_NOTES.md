# OAuthScan: Project Notes

CY-243 Penetration Testing, National University of Technology.
Group 4: Abdul Moiz (leader), Hafsa Younis, Hamza Sarfraz, Manahil Aftab.

## Goal

Find common Google OAuth misconfigurations from a URL or HAR file, with evidence, a suggested fix and manual verification steps for each finding.

## Version history (in order)

### 1.0.0
- Core passive checks.
- Vulnerable site: 14 findings (1 high, 5 medium, 5 low, 3 info), score 45/100.
- Hardened site: 1 low finding (OAUTH-007, localhost redirect_uri), score 2/100. This was a false positive caused by running the demo locally, addressed in later versions.

### 1.1.0
- Added HAR mode, Google Identity Services detection, token and header checks, JSON and Markdown reports, manual verification steps, active mode and a checklist.

### 1.2.0
- Added further checks and probes, richer HAR analysis and a 32-item manual checklist.
- Active scan of the vulnerable site: 50 findings (5 high, 15 medium, 21 low, 9 info), score 100/100.
- Active scan of the hardened site: no findings, score 0/100.

## Test setup

Kali Linux, both demo sites on 127.0.0.1, fake data only.
- `vulnerable_site.py`: port 8001
- `secure_site.py`: port 8002

## Manual verification (30 December 2026)

| Check | Port 8001 | Port 8002 |
|---|---|---|
| Secret in app.js | Shown | No match |
| credentials.json | 200 | 404 |
| Injected redirect_uri | Used | Ignored |
| X-Forwarded-Host | Used | Ignored |
| state across logins | Fixed (12345) | New each time |
| Callback without state | 200, session started | 400 |

## Limitations

- Heuristics can give false positives and false negatives.
- JavaScript-only flows need HAR mode.
- Server-side token validation cannot be assessed from outside.
- Web shells and file uploads were not assessed.
- Token acceptance for alg=none was not tested.

## Future work

Callback-side active mode with a test account, evidence logging, scope allowlists, rate limiting, SARIF and HTML output, and automated tests against both demo sites.

## Responsible use

Test only systems you own or have written permission to test. Never use any secret or token that is found. Do not commit HAR files, scan reports or real keys.
