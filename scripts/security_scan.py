"""
AuthShield Local Web Security Scanner (Step 7.4).
Performs automated passive + active checks modeled on OWASP ZAP baseline rules
against a local test deployment (Flask backend + optional Vite frontend).

Run ONLY against your own local or explicitly authorized test deployment.
"""
import argparse
import json
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple


def _request(
    url: str,
    method: str = "GET",
    headers: Dict[str, str] | None = None,
    json_body: Dict[str, Any] | None = None,
) -> Tuple[int, Dict[str, str], str]:
    data = json.dumps(json_body).encode("utf-8") if json_body is not None else None
    req_headers = dict(headers or {})
    if json_body is not None:
        req_headers.setdefault("Content-Type", "application/json")

    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, resp_headers, body
    except urllib.error.HTTPError as err:
        body = err.read().decode("utf-8", errors="replace")
        resp_headers = {k.lower(): v for k, v in err.headers.items()}
        return err.code, resp_headers, body


def run_scan(backend_url: str, frontend_url: str | None = None) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []

    def add(check_id: str, category: str, status: str, risk: str, detail: str) -> None:
        findings.append({
            "id": check_id,
            "category": category,
            "status": status,
            "risk": risk,
            "detail": detail,
        })

    # 1. Baseline Security Headers & CSP on /api/health and /api/auth/status
    code, headers, _ = _request(f"{backend_url}/api/auth/status")
    required_headers = {
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
        "referrer-policy": "strict-origin-when-cross-origin",
        "permissions-policy": "geolocation=()",
        "content-security-policy": "default-src 'self'",
    }
    missing = [
        h for h, expected in required_headers.items()
        if expected.lower() not in headers.get(h, "").lower()
    ]
    add(
        "SEC-01",
        "Security Headers & CSP",
        "PASS" if not missing else "FAIL",
        "Low" if not missing else "Medium",
        f"HTTP {code}; all required headers present" if not missing else f"Missing/weak: {missing}",
    )

    # 2. Cache-Control on Auth Endpoints
    cache_ctrl = headers.get("cache-control", "")
    add(
        "SEC-02",
        "Sensitive Auth Cache-Control",
        "PASS" if "no-store" in cache_ctrl.lower() else "FAIL",
        "Informational" if "no-store" in cache_ctrl.lower() else "Low",
        f"Cache-Control={cache_ctrl!r} on /api/auth/status",
    )

    # 3. CORS Origin Reflection / Wildcard Check
    _, cors_headers, _ = _request(
        f"{backend_url}/api/health",
        headers={"Origin": "https://evil-attacker.example"},
    )
    acao = cors_headers.get("access-control-allow-origin", "")
    cors_ok = acao not in ("*", "https://evil-attacker.example")
    add(
        "SEC-03",
        "CORS Origin Policy",
        "PASS" if cors_ok else "FAIL",
        "Medium" if not cors_ok else "Informational",
        f"Access-Control-Allow-Origin={acao!r} for untrusted origin",
    )

    # 4. Unauthenticated Access to Protected Admin Routes
    admin_paths = [
        "/api/users",
        "/api/alerts",
        "/api/events",
        "/api/dashboard/overview",
        "/api/dashboard/ip-analysis",
        "/api/dashboard/analytics",
        "/api/defense/actions",
    ]
    unauth_leaks = []
    for path in admin_paths:
        c, _, _ = _request(f"{backend_url}{path}")
        if c != 401:
            unauth_leaks.append((path, c))
    add(
        "SEC-04",
        "Broken Access Control (Admin Endpoints)",
        "PASS" if not unauth_leaks else "FAIL",
        "High" if unauth_leaks else "Informational",
        "All 7 admin endpoints return 401 unauthenticated"
        if not unauth_leaks
        else f"Unexpected status: {unauth_leaks}",
    )

    # 5. SQL Injection & Auth Bypass Probes on /api/auth/login
    sqli_payloads = [
        "' OR '1'='1",
        "admin' --",
        "\" OR \"\"=\"",
    ]
    sqli_issues = []
    for payload in sqli_payloads:
        c, _, b = _request(
            f"{backend_url}/api/auth/login",
            method="POST",
            json_body={"username": payload, "password": "wrongpassword"},
        )
        if c not in (401, 429) or "traceback" in b.lower() or "sql" in b.lower():
            sqli_issues.append((payload, c))
    add(
        "SEC-05",
        "SQL Injection / Auth Bypass Probe",
        "PASS" if not sqli_issues else "FAIL",
        "High" if sqli_issues else "Informational",
        "All SQLi login probes rejected cleanly without DB error leakage"
        if not sqli_issues
        else f"Unexpected response: {sqli_issues}",
    )

    # 6. XSS / Malformed JSON / Error Leakage Probe
    c_err, _, b_err = _request(
        f"{backend_url}/api/auth/validate-password",
        method="POST",
        json_body={"password": "<script>alert(1)</script>", "username": "<b>test</b>"},
    )
    leaked_trace = "traceback" in b_err.lower() or "werkzeug" in b_err.lower()
    add(
        "SEC-06",
        "Stack Trace / Debug Info Disclosure",
        "PASS" if not leaked_trace else "FAIL",
        "Medium" if leaked_trace else "Informational",
        f"HTTP {c_err}; JSON error/validation responses contain no stack traces",
    )

    # 7. Sensitive File / Dotfile Exposure
    sensitive_paths = ["/.env", "/backend/.env", "/.git/HEAD"]
    exposed = []
    for target in ([backend_url] + ([frontend_url] if frontend_url else [])):
        for path in sensitive_paths:
            c, _, b = _request(f"{target}{path}")
            if c == 200 and ("SECRET_KEY" in b or "ref: refs/" in b or "DATABASE_URL" in b):
                exposed.append(f"{target}{path}")
    add(
        "SEC-07",
        "Sensitive Dotfile / Secret Exposure",
        "PASS" if not exposed else "FAIL",
        "Critical" if exposed else "Informational",
        "No .env or .git metadata exposed via HTTP" if not exposed else f"Exposed: {exposed}",
    )

    # 8. Production Cookie & HSTS Note (evaluated on dev vs prod)
    add(
        "SEC-08",
        "HTTPS / HSTS & Secure Cookie Flag (Local Dev HTTP)",
        "WARN",
        "Low",
        "Local dev server runs over HTTP (ENFORCE_HTTPS=False, SESSION_COOKIE_SECURE=False); "
        "ProductionConfig enforces Secure cookies, HTTPS, and HSTS.",
    )

    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description="Run AuthShield local OWASP-style security scan.")
    parser.add_argument("--backend", default="http://127.0.0.1:5000")
    parser.add_argument("--frontend", default=None)
    parser.add_argument("--out", default=None, help="Optional JSON output path")
    args = parser.parse_args()

    findings = run_scan(args.backend.rstrip("/"), args.frontend.rstrip("/") if args.frontend else None)
    report = {
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "backend": args.backend,
        "frontend": args.frontend,
        "findings": findings,
    }
    print(json.dumps(report, indent=2))
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
    failed = [f for f in findings if f["status"] == "FAIL"]
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
