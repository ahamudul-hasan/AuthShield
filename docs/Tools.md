# AuthShield — Security Attack & Defense Tools

A concise reference of the **dedicated attack tools** and **defense tools** actually installed and used in this project (excluding built-in framework defaults).

---

## Attack Tools Used

| Tool | Type | Purpose in Project | Key Evidence / Notes |
| :--- | :--- | :--- | :--- |
| **John the Ripper** | Offline Hash Cracker | Dictionary cracking against leaked legacy MD5 password hashes | Cracked `14 / 14` MD5 hashes in `< 0.01s` using `wordlists/rockyou.txt` (`Terminal_crack_result/john_the_ripper.txt`) |
| **Hashcat** | GPU Offline Hash Cracker | High-speed GPU (`-m 0`) password hash cracking benchmark | Cracked `14 / 14` MD5 hashes in `1s` kernel / `30.95s` wall time (`Terminal_crack_result/hashcat.txt`) |
| **THC-Hydra (`v9.5`)** | Online Login Brute-Forcer | Automated HTTP login guessing against legacy HTML forms and AuthShield's JSON `/api/auth/login` API | Cracked weak app (`hydra_weak.txt`), blocked on hardened app (`hydra_hardened.txt`) |
| **Medusa (`v2.2`)** | Parallel Online Brute-Forcer | Form-based (`web-form.mod`) online brute-force testing against `/login` and `/api/auth/login` | Configured in `docs/packages.txt` & `setup.sh`; rejected (`400`) and logged as `LOGIN_FAILURE` probes in Live Monitoring |
| **Custom Lab Attack Suite** (`run_step7_5_attack_lab.py`, `security_scan.py`) | Controlled Attack & Probe Scripts | Automated verification of brute force, password spraying, MFA guessing, session revocation, reset reuse, and SQLi/CORS/auth probes | `8 / 8` attack-vs-defense checks passed (`results/step7_5_attack_defense_report.md`) and `7 Pass / 1 Local HTTP Warn` (`results/security_scan_report.json`) |

---

## Defense Tools Used

| Tool | Layer | Purpose in Project | Key Role (In Simple Words) |
| :--- | :--- | :--- | :--- |
| **Argon2id** (`argon2-cffi`) | Offline Credential Defense | Primary memory-hard, salted password hashing | Scrambles each password with a unique random salt and heavy memory work so stolen hashes take weeks to crack (`~21.43 days` vs `5.35s` for MD5), and auto-upgrades older hashes on login |
| **bcrypt** (`bcrypt`) | Offline Credential Defense | Cost-tunable salted password hashing | Slow salted password hashing (`~31–125 days` on `rockyou.txt`) that keeps legacy accounts protected until they automatically upgrade to Argon2id |
| **PyOTP + QRCode** (`pyotp`) | Multi-Factor Authentication | 6-digit authenticator app MFA & QR setup | Adds a second lock (a changing 6-digit phone code + single-use backup codes) so stolen passwords alone cannot break in, and blocks reusing the same code twice |
| **Fernet Encryption** (`cryptography`) | Secret Protection at Rest | Encrypts saved MFA secrets in the database | Locks users' TOTP secrets in the database so even if an attacker steals the database, they cannot generate valid 6-digit codes |
| **Flask-Limiter** | Online Throttling | Request speed limits (`20/min` IP, `10/min` account) | Slows down fast login/MFA bots by blocking excess requests (`429 Too Many Requests`) and logging the flood |
| **Account Lockout & Automated Responder** | Application Threat Defense | Lockout after failures + smart auto-response | Freezes an account for `15 min` after `5` wrong tries (`403 Forbidden`), scores suspicious behavior (`0–100`), and temporarily blocks attackers or flags accounts for admin review |
| **Fail2Ban** | Host Intrusion Prevention | Watches failed login logs (`deploy/fail2ban/`) | Spots repeat attackers in the auth logs, triggers IP bans, and reports ban/unban events back to the AuthShield dashboard |
| **iptables** | Network Firewall (WSL2 / Linux) | Linux kernel network firewall | Drops all traffic from attacker IP addresses banned by Fail2Ban before they can even reach the website |

---

## Attack vs. Defense Mapping

| Attack Vector | Attack Tool(s) | Primary Defense Tool(s) |
| :--- | :--- | :--- |
| **Offline Database Hash Cracking** | John the Ripper, Hashcat | **Argon2id**, **bcrypt**, **Fernet** (for TOTP secrets) |
| **Online Login Brute-Force & Spraying** | THC-Hydra, Medusa, Attack Lab | **Flask-Limiter**, **Account Lockout & Responder**, **Fail2Ban + iptables** |
| **Stolen / Reused Passwords** | Hydra / Credential Stuffing | **PyOTP (TOTP MFA)** + single-use recovery codes |
