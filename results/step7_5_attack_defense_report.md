# Step 7.5 — Attack vs. Defense Lab Results

- **Executed (UTC):** `2026-12-23T05:40:37.389129+00:00`
- **Overall Result:** `PASS`

| Scenario | Result | Key Evidence |
| --- | --- | --- |
| Repeated Login Failures, Brute-Force Alert & Account Lockout | `PASS` | `{"attempts": [{"status": 401, "locked": false, "message": "Invalid username or password."}, {"status": 401, "locked": false, "message": "Invalid username or password."}, {"status": 401, "locked": false, "message": "Invalid username or password."}, {"status": 401, "locked": false, "message": "Invalid username or password."}, {"status": 401, "locked": true, "message": "Invalid username or password."}, {"status": 403, "locked": null, "message": "Account is temporarily locked due to excessive failed attempts. Please try again after 2026-12-23T05:55:30.369165."}], "brute_force_alerts": 1}` |
| Multi-Account Password Spray & Rate Limiting | `PASS` | `{"spray_attempts": 8, "password_spray_alerts": 1, "rate_limit_triggered_429": true, "requests_until_429": 8}` |
| MFA Guessing Limits & Lockout | `PASS` | `{"mfa_guesses": [{"status": 401, "locked": false}, {"status": 401, "locked": false}, {"status": 401, "locked": false}, {"status": 401, "locked": false}, {"status": 401, "locked": true}]}` |
| Recovery-Code Authentication & Single-Use Enforcement | `PASS` | `{"first_use_status": 200, "reuse_status": 401}` |
| Server-Side Session Revocation | `PASS` | `{"before_revoke": 200, "revoke_status": 200, "after_revoke": 401}` |
| Password Reset Single-Use Enforcement | `PASS` | `{"first_reset_status": 200, "reuse_reset_status": 400}` |
| Unauthorized Access to Admin Endpoints Blocked | `PASS` | `{"unauthenticated_users_status": 401, "normal_user_users_status": 403, "normal_user_alerts_status": 403}` |
| Automated Defense Actions & Fail2Ban Integration | `PASS` | `{"defense_actions_recorded": 8, "fail2ban_ban_webhook": 201, "fail2ban_unban_webhook": 201, "auth_log_tail": ["2026-12-23 05:40:36 Failed login attempt for user=lab_mfa_victim from 203.0.113.30", "2026-12-23 05:40:36 Failed login attempt for user=lab_mfa_victim from 203.0.113.30", "2026-12-23 05:40:36 Failed login attempt for user=lab_mfa_victim from 203.0.113.30", "2026-12-23 05:40:36 Failed login attempt for user=lab_mfa_victim from 203.0.113.30", "2026-12-23 05:40:36 Failed login attempt for user=lab_rec_user from 198.51.100.6"]}` |
