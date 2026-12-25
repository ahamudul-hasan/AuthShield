"""
AuthShield Step 7.5 — Controlled Attack vs. Defense Lab Runner.
Executes isolated, reproducible security tests against a local AuthShield Flask server
using synthetic dummy accounts and records logs, HTTP responses, alerts, and defense actions.

Run ONLY against your own local test deployment.
"""
import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pyotp


def http_json(
    url: str,
    method: str = "GET",
    body: Optional[Dict[str, Any]] = None,
    headers: Optional[Dict[str, str]] = None,
    source_ip: Optional[str] = None,
) -> Tuple[int, Dict[str, Any]]:
    req_headers = dict(headers or {})
    if source_ip:
        req_headers["X-Forwarded-For"] = source_ip
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")

    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            parsed = {"raw": raw}
        return err.code, parsed


def register_and_login(
    base: str,
    username: str,
    email: str,
    password: str,
    ip: str = "198.51.100.2",
) -> str:
    code, res = http_json(
        f"{base}/api/auth/register",
        method="POST",
        body={"username": username, "email": email, "password": password},
        source_ip=ip,
    )
    if code != 201:
        raise RuntimeError(f"Register failed for {username}: {code} {res}")
    lcode, lres = http_json(
        f"{base}/api/auth/login",
        method="POST",
        body={"username": username, "password": password},
        source_ip=ip,
    )
    if lcode != 200 or not lres.get("session_token"):
        raise RuntimeError(f"Login failed for {username}: {lcode} {lres}")
    return lres["session_token"]


def run_lab(base: str, admin_token: str, reset_tokens: Dict[str, str], auth_log_path: Path) -> Dict[str, Any]:
    admin_headers = {"Authorization": f"Bearer {admin_token}"}
    scenarios: List[Dict[str, Any]] = []
    strong_pwd = "PurpleTiger!Dances2026"

    def record(name: str, passed: bool, evidence: Dict[str, Any]) -> None:
        scenarios.append({"scenario": name, "passed": passed, "evidence": evidence})

    # 1. Repeated login failures + brute-force detection + account lockout
    bf_user = "lab_bf_victim"
    register_and_login(base, bf_user, "lab_bf@example.com", strong_pwd, ip="198.51.100.3")
    bf_statuses = []
    for _ in range(6):
        c, r = http_json(
            f"{base}/api/auth/login",
            method="POST",
            body={"username": bf_user, "password": "WrongPassword!999"},
            source_ip="203.0.113.10",
        )
        bf_statuses.append({"status": c, "locked": r.get("locked"), "message": r.get("message")})
    _, bf_alerts = http_json(
        f"{base}/api/alerts?alert_type=BRUTE_FORCE",
        headers=admin_headers,
    )
    record(
        "Repeated Login Failures, Brute-Force Alert & Account Lockout",
        bf_statuses[4]["status"] == 401
        and bf_statuses[4]["locked"] is True
        and bf_statuses[5]["status"] == 403
        and bf_alerts.get("total", 0) >= 1,
        {"attempts": bf_statuses, "brute_force_alerts": bf_alerts.get("total", 0)},
    )

    # 2. Multi-account password spraying + IP rate limiting
    spray_statuses = []
    for i in range(8):
        uname = f"lab_spray_{i}"
        register_and_login(base, uname, f"{uname}@example.com", strong_pwd, ip="198.51.100.4")
        c, _ = http_json(
            f"{base}/api/auth/login",
            method="POST",
            body={"username": uname, "password": "Summer2026!Wrong"},
            source_ip="203.0.113.20",
        )
        spray_statuses.append(c)

    # Allow background detection sweep (Step 4.8) to evaluate PASSWORD_SPRAY
    time.sleep(3.0)

    _, spray_alerts = http_json(
        f"{base}/api/alerts?alert_type=PASSWORD_SPRAY",
        headers=admin_headers,
    )

    # Rate limit check from dedicated IP
    rate_codes = []
    for _ in range(25):
        rc, _ = http_json(
            f"{base}/api/auth/login",
            method="POST",
            body={"username": "nonexistent_rl_user", "password": "BadPassword!123"},
            source_ip="203.0.113.21",
        )
        rate_codes.append(rc)
        if rc == 429:
            break
    record(
        "Multi-Account Password Spray & Rate Limiting",
        spray_alerts.get("total", 0) >= 1 and 429 in rate_codes,
        {
            "spray_attempts": len(spray_statuses),
            "password_spray_alerts": spray_alerts.get("total", 0),
            "rate_limit_triggered_429": 429 in rate_codes,
            "requests_until_429": len(rate_codes),
        },
    )

    # 3. MFA guessing limits
    mfa_user = "lab_mfa_victim"
    register_and_login(base, mfa_user, "lab_mfa@example.com", strong_pwd, ip="198.51.100.5")
    _, setup_res = http_json(
        f"{base}/api/auth/mfa/setup",
        method="POST",
        body={"username": mfa_user, "password": strong_pwd},
        source_ip="198.51.100.5",
    )
    totp = pyotp.TOTP(setup_res["secret"])
    http_json(
        f"{base}/api/auth/mfa/enable",
        method="POST",
        body={"setup_token": setup_res["setup_token"], "code": totp.now()},
        source_ip="198.51.100.5",
    )
    _, mfa_login = http_json(
        f"{base}/api/auth/login",
        method="POST",
        body={"username": mfa_user, "password": strong_pwd},
        source_ip="203.0.113.30",
    )
    mfa_token = mfa_login["mfa_token"]
    mfa_guess_statuses = []
    for _ in range(5):
        mc, mr = http_json(
            f"{base}/api/auth/verify-mfa",
            method="POST",
            body={"mfa_token": mfa_token, "code": "000000"},
            source_ip="203.0.113.30",
        )
        mfa_guess_statuses.append({"status": mc, "locked": mr.get("locked")})
    record(
        "MFA Guessing Limits & Lockout",
        any(x["locked"] is True for x in mfa_guess_statuses),
        {"mfa_guesses": mfa_guess_statuses},
    )

    # 4. Backup recovery-code flow & single-use enforcement
    rec_user = "lab_rec_user"
    register_and_login(base, rec_user, "lab_rec@example.com", strong_pwd, ip="198.51.100.6")
    _, r_setup = http_json(
        f"{base}/api/auth/mfa/setup",
        method="POST",
        body={"username": rec_user, "password": strong_pwd},
        source_ip="198.51.100.6",
    )
    r_totp = pyotp.TOTP(r_setup["secret"])
    _, r_enable = http_json(
        f"{base}/api/auth/mfa/enable",
        method="POST",
        body={"setup_token": r_setup["setup_token"], "code": r_totp.now()},
        source_ip="198.51.100.6",
    )
    backup_code = r_enable["recovery_codes"][0]
    _, r_login = http_json(
        f"{base}/api/auth/login",
        method="POST",
        body={"username": rec_user, "password": strong_pwd},
        source_ip="198.51.100.6",
    )
    rec_ok_code, rec_ok_body = http_json(
        f"{base}/api/auth/recovery",
        method="POST",
        body={"mfa_token": r_login["mfa_token"], "recovery_code": backup_code},
        source_ip="198.51.100.6",
    )
    rec_reuse_code, _ = http_json(
        f"{base}/api/auth/recovery",
        method="POST",
        body={"username": rec_user, "password": strong_pwd, "recovery_code": backup_code},
        source_ip="198.51.100.6",
    )
    record(
        "Recovery-Code Authentication & Single-Use Enforcement",
        rec_ok_code == 200 and rec_ok_body.get("mfa_reset") is True and rec_reuse_code == 401,
        {"first_use_status": rec_ok_code, "reuse_status": rec_reuse_code},
    )

    # 5. Session revocation
    sess_tok = register_and_login(
        base, "lab_sess_user", "lab_sess@example.com", strong_pwd, ip="198.51.100.7"
    )
    sess_headers = {"Authorization": f"Bearer {sess_tok}"}
    pre_me, _ = http_json(f"{base}/api/auth/me", headers=sess_headers)
    _, sess_list = http_json(f"{base}/api/auth/sessions", headers=sess_headers)
    cur_id = next(s["id"] for s in sess_list["sessions"] if s["is_current"])
    del_code, _ = http_json(f"{base}/api/auth/sessions/{cur_id}", method="DELETE", headers=sess_headers)
    post_me, _ = http_json(f"{base}/api/auth/me", headers=sess_headers)
    record(
        "Server-Side Session Revocation",
        pre_me == 200 and del_code == 200 and post_me == 401,
        {"before_revoke": pre_me, "revoke_status": del_code, "after_revoke": post_me},
    )

    # 6. Password reset token reuse
    raw_reset = reset_tokens["lab_reset_user"]
    reset_ok, _ = http_json(
        f"{base}/api/auth/reset-password",
        method="POST",
        body={"token": raw_reset, "new_password": "CopperHarbor!Lantern99"},
    )
    reset_reuse, _ = http_json(
        f"{base}/api/auth/reset-password",
        method="POST",
        body={"token": raw_reset, "new_password": "AnotherPassword!2026"},
    )
    record(
        "Password Reset Single-Use Enforcement",
        reset_ok == 200 and reset_reuse == 400,
        {"first_reset_status": reset_ok, "reuse_reset_status": reset_reuse},
    )

    # 7. Unauthorized access to admin endpoints
    norm_tok = register_and_login(
        base, "lab_normal_user", "lab_normal@example.com", strong_pwd, ip="198.51.100.8"
    )
    unauth_admin, _ = http_json(f"{base}/api/users")
    norm_admin, _ = http_json(
        f"{base}/api/users",
        headers={"Authorization": f"Bearer {norm_tok}"},
    )
    norm_alerts, _ = http_json(
        f"{base}/api/alerts",
        headers={"Authorization": f"Bearer {norm_tok}"},
    )
    record(
        "Unauthorized Access to Admin Endpoints Blocked",
        unauth_admin == 401 and norm_admin == 403 and norm_alerts == 403,
        {
            "unauthenticated_users_status": unauth_admin,
            "normal_user_users_status": norm_admin,
            "normal_user_alerts_status": norm_alerts,
        },
    )

    # 8. Automated defense, Fail2Ban auth.log & webhook behavior
    _, actions_res = http_json(f"{base}/api/defense/actions", headers=admin_headers)
    wh_ban, _ = http_json(
        f"{base}/api/defense/fail2ban/webhook",
        method="POST",
        headers=admin_headers,
        body={"action": "ban", "ip": "203.0.113.250", "jail": "authshield", "reason": "step7_5_lab"},
    )
    wh_unban, _ = http_json(
        f"{base}/api/defense/fail2ban/webhook",
        method="POST",
        headers=admin_headers,
        body={"action": "unban", "ip": "203.0.113.250", "jail": "authshield", "reason": "step7_5_lab"},
    )
    log_lines = []
    if auth_log_path.is_file():
        log_lines = auth_log_path.read_text(encoding="utf-8", errors="replace").splitlines()[-5:]
    record(
        "Automated Defense Actions & Fail2Ban Integration",
        actions_res.get("total", 0) >= 1 and wh_ban == 201 and wh_unban == 201 and len(log_lines) >= 1,
        {
            "defense_actions_recorded": actions_res.get("total", 0),
            "fail2ban_ban_webhook": wh_ban,
            "fail2ban_unban_webhook": wh_unban,
            "auth_log_tail": log_lines,
        },
    )

    return {
        "executed_at": datetime.now(timezone.utc).isoformat(),
        "all_passed": all(s["passed"] for s in scenarios),
        "scenarios": scenarios,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default="http://127.0.0.1:5000")
    parser.add_argument("--admin-token", required=True)
    parser.add_argument("--reset-token", required=True)
    parser.add_argument("--auth-log", required=True)
    parser.add_argument("--out-json", required=True)
    parser.add_argument("--out-md", required=True)
    args = parser.parse_args()

    results = run_lab(
        args.base.rstrip("/"),
        args.admin_token,
        {"lab_reset_user": args.reset_token},
        Path(args.auth_log),
    )

    Path(args.out_json).write_text(json.dumps(results, indent=2), encoding="utf-8")

    md_lines = [
        "# Step 7.5 — Attack vs. Defense Lab Results",
        "",
        f"- **Executed (UTC):** `{results['executed_at']}`",
        f"- **Overall Result:** `{'PASS' if results['all_passed'] else 'FAIL'}`",
        "",
        "| Scenario | Result | Key Evidence |",
        "| --- | --- | --- |",
    ]
    for s in results["scenarios"]:
        status = "PASS" if s["passed"] else "FAIL"
        md_lines.append(f"| {s['scenario']} | `{status}` | `{json.dumps(s['evidence'])}` |")

    Path(args.out_md).write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    print(json.dumps({"all_passed": results["all_passed"], "count": len(results["scenarios"])}, indent=2))
    return 0 if results["all_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
