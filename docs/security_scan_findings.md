# AuthShield Security Scan Findings & Triage (Step 7.4)

- **Scan Date (UTC):** `2026-12-22T18:54:47Z`
- **Target Scope:** Local test deployment (`http://127.0.0.1:5000` Flask backend, `http://127.0.0.1:5173` Vite frontend)
- **Raw Report:** [security_scan_report.json](../results/security_scan_report.json)
- **Scanner:** [security_scan.py](../scripts/security_scan.py) (automated local passive/active checks modeled on OWASP ZAP baseline categories; official OWASP ZAP CLI/Docker was not installed on the local host — [run_zap_baseline.sh](../scripts/run_zap_baseline.sh) is provided for Docker ZAP runs).

---

## Automated Check Results & Manual Review

| ID | Category | Result | Risk | Triage Status | Notes |
| --- | --- | --- | --- | --- | --- |
| `SEC-01` | Security Headers & CSP | `PASS` | Low | **Fixed** (Step 7.3) | `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, and `Content-Security-Policy` (`default-src 'self'; frame-ancestors 'none'`) verified on responses. |
| `SEC-02` | Sensitive Auth Cache-Control | `PASS` | Informational | **Fixed** (Step 7.3) | `Cache-Control: no-store` enforced on `/api/auth/*` endpoints. |
| `SEC-03` | CORS Origin Policy | `PASS` | Informational | **Fixed** (Step 7.3) | Untrusted `Origin: https://evil-attacker.example` receives no wildcard/reflected `Access-Control-Allow-Origin`. |
| `SEC-04` | Broken Access Control (Admin Routes) | `PASS` | Informational | **Fixed** | All 7 admin endpoints (`/api/users`, `/api/alerts`, `/api/events`, `/api/dashboard/*`, `/api/defense/actions`) return `401` unauthenticated (`403` for non-admins). |
| `SEC-05` | SQL Injection / Auth Bypass Probe | `PASS` | Informational | **Fixed** | Parameterized SQLAlchemy queries rejected SQLi login payloads (`401`/`429`) with no DB errors. |
| `SEC-06` | Stack Trace / Debug Info Disclosure | `PASS` | Informational | **Fixed** (Step 7.3) | JSON error handlers suppress tracebacks and Werkzeug internals. |
| `SEC-07` | Sensitive Dotfile / Secret Exposure | `PASS` | Informational | **Not Applicable / Verified Safe** | Neither `.env`, `backend/.env`, nor `.git/HEAD` is served over HTTP. |
| `SEC-08` | HTTPS / HSTS & Secure Cookie Flag | `WARN` | Low | **Accepted (Local Dev) / Fixed (Prod)** | Local development runs on HTTP (`ENFORCE_HTTPS=False`, `SESSION_COOKIE_SECURE=False`). `ProductionConfig` enforces HTTPS, `Secure` cookies, `WTF_CSRF_ENABLED=True`, and `Strict-Transport-Security`. |

---

## Re-running Official OWASP ZAP

When Docker is available, run the official OWASP ZAP baseline scan against your local test server:

```bash
bash scripts/run_zap_baseline.sh http://host.docker.internal:5000/api/health
```
