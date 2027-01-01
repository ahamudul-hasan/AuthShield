# AuthShield — Practical Attack & Defense Guide

A step-by-step playbook showing **how to run controlled attacks** and **how to apply and verify every defense** using the exact tools listed in [Tools.md](Tools.md).

> **Authorized Lab Use Only:** Run every attack command **only** against your own local AuthShield test deployment (`127.0.0.1` / `localhost`) and dedicated test accounts (never against external websites or your own admin account).

---

## Before You Start (Run Environment)

- **Attack tools** (`john`, `hashcat`, `hydra`, `medusa`) and **Linux defenses** (`fail2ban`, `iptables`) run inside **WSL 2 (Ubuntu 24.04.5 LTS)**.
- Start the updated AuthShield stack if testing the live website:
  - **Backend (WSL 2):**
    ```bash
    cd "/mnt/c/Work/Trimester/13th trimester/Computer Security/AuthShield/backend"
    ~/.venv-authshield/bin/python run.py
    ```
  - **Frontend (Windows PowerShell):**
    ```powershell
    cd "c:\Work\Trimester\13th trimester\Computer Security\AuthShield\frontend"
    npm run dev
    ```
  - Open **http://localhost:5173** and sign in as **Admin** (keep **Overview** or **Live Monitoring** open *before* firing attacks so your browser doesn't get caught in the `20/min` login rate limit).

---

# Part 1 — How to Attack the Local Lab

## 1. John the Ripper *(Offline Hash Cracking)*
Simulates an attacker who stole a legacy database containing unsalted MD5 hashes (`hashes/md5_hashes.txt`).

```bash
cd "/mnt/c/Work/Trimester/13th trimester/Computer Security/AuthShield"

# Crack all MD5 hashes with rockyou.txt
john --format=Raw-MD5 --wordlist=wordlists/rockyou.txt hashes/md5_hashes.txt

# Display cracked username:password pairs
john --show --format=Raw-MD5 hashes/md5_hashes.txt
```
- **Observed lab result:** `14 / 14` MD5 hashes cracked in `< 0.01 seconds` (`644,571` candidates/sec, `Terminal_crack_result/john_the_ripper.txt`).

---

## 2. Hashcat *(GPU-Accelerated Offline Cracking)*
Uses your GPU to sweep MD5 hashes millions of times per second.

```bash
cd "/mnt/c/Work/Trimester/13th trimester/Computer Security/AuthShield"

# Extract hash-only digests
cut -d: -f2 hashes/md5_hashes.txt > hashes/md5_only.txt

# Crack with mode 0 (MD5) and dictionary attack (-a 0)
time hashcat -m 0 -a 0 -o results/cracked_hashcat.txt hashes/md5_only.txt wordlists/rockyou.txt
```
- **Observed lab result:** `14 / 14` MD5 hashes cracked in `1 second` kernel / `30.95 seconds` wall time (`~68.85 MH/s` on RTX 3060 Ti, `Terminal_crack_result/hashcat.txt`).

---

## 3. THC-Hydra (`v9.5`) *(Online Login Brute-Forcing)*

### A. Against the legacy weak HTML form (`legacy/app_v1_weak.py`)
```bash
# Terminal 1: start weak legacy app
cd "/mnt/c/Work/Trimester/13th trimester/Computer Security/AuthShield"
python3 legacy/app_v1_weak.py

# Terminal 2: run Hydra against POST /login
hydra -l alice -P wordlists/rockyou.txt 127.0.0.1 -s 5000 \
  http-post-form "/login:username=^USER^&password=^PASS^:F=incorrect"
```
- **Result on weak app:** Cracks `alice:password123` (`Terminal_crack_result/hydra_weak.txt`).

### B. Against the updated AuthShield JSON API (`POST /api/auth/login`)
Because AuthShield expects JSON, escape colons as `\:` and use `S=Login successful` (or `S=Password verified` if the target account has MFA enabled) so `403`/`429` responses aren't treated as false positives:
```bash
hydra -l <TEST_USER> -P wordlists/rockyou.txt 127.0.0.1 -s 5000 http-post-form \
  '/api/auth/login:{"username"\:"^USER^","password"\:"^PASS^"}:g=:H=Content-Type\: application/json:S=Login successful'
```
- **What you'll see in AuthShield:** `LOGIN_FAILURE` (`401`) → **Brute-Force Alert** → **Temporarily Locked User** (`403`) → **`RATE_LIMITED`** (`429`) live on **Overview** and **Live Monitoring**. *(Press `Ctrl + C` once you've seen the defense trigger.)*

---

## 4. Medusa (`v2.2`) *(Parallel Form-Based Brute-Forcing)*

### A. Against the legacy HTML form (`legacy/app_v1_weak.py` or `legacy/app_v2_hardened.py`)
```bash
cd "/mnt/c/Work/Trimester/13th trimester/Computer Security/AuthShield"
medusa -h 127.0.0.1 -n 5000 -u alice -P wordlists/rockyou.txt -M web-form \
  -m FORM:"login" \
  -m FORM-DATA:"post?username=&password=" \
  -m DENY-SIGNAL:"incorrect" \
  -f
```

### B. Against the updated AuthShield JSON API (`POST /api/auth/login`)
```bash
cd "/mnt/c/Work/Trimester/13th trimester/Computer Security/AuthShield"
medusa -h 127.0.0.1 -n 5000 -u alice -P wordlists/rockyou.txt -M web-form \
  -m FORM:"/api/auth/login" \
  -m FORM-DATA:"post?username=&password=" \
  -m DENY-SIGNAL:"Invalid username or password." \
  -t 4 -R 6
```
- **What happens:** AuthShield rejects form-encoded input with **`400 Bad Request`**, while logging each probe as **`LOGIN_FAILURE`** (`reason: form_or_malformed_login_probe`) in **Live Monitoring**. With 5+ probes in 5 minutes, a **Brute-Force Alert** is also raised.

---

## 5. Custom Controlled Attack & Security Probe Suite
Runs automated multi-vector tests (brute force, 8-account password spraying, MFA guessing, recovery-code reuse, session revocation, reset-token reuse, admin auth checks, SQLi, and security headers).

```bash
cd "/mnt/c/Work/Trimester/13th trimester/Computer Security/AuthShield"

# Controlled attack-vs-defense lab (8 scenarios)
~/.venv-authshield/bin/python scripts/run_step7_5_attack_lab.py

# Baseline web security scan (requires backend on :5000 and frontend on :5173)
~/.venv-authshield/bin/python scripts/security_scan.py
```
- **Saved reports:** `results/step7_5_attack_defense_report.md` (`8 / 8 PASS`) and `results/security_scan_report.json` (`7 PASS / 1 WARN` for local dev HTTP).

---

# Part 2 — How to Defend Using These Tools

## 1. Argon2id (`argon2-cffi`) *(Stops John & Hashcat)*
Replaces fast unsalted MD5 with memory-hard, uniquely salted hashing configured in `backend/app/config.py`:
```env
# Baseline defaults (backend/.env)
ARGON2_TIME_COST=2
ARGON2_MEMORY_COST=19456   # ~19 MiB
ARGON2_PARALLELISM=1
```
- Stronger settings (e.g., `t=3`, `m=64MB`, `p=1`) slow an offline `rockyou.txt` sweep from **5.35 seconds (MD5)** to **~21.43 days**.
- Legacy hashes are automatically upgraded to **Argon2id** the next time a user logs in successfully.
- **Verify benchmark locally:**
  ```bash
  python3 scripts/benchmark_hashing.py
  ```

---

## 2. bcrypt *(Legacy Salted Slow Hashing)*
Used in the hardened legacy lab (`legacy/app_v2_hardened.py`) and verified during seamless migration to Argon2id in AuthShield.
- At cost `12` (`BCRYPT_ROUNDS=12`), an offline `rockyou.txt` sweep takes an estimated **~31.09 days** (cost `14`: **~124.56 days**).
- **How to test:** Start `legacy/app_v2_hardened.py`, register a user with `bcrypt`, and compare timings in `results/benchmark_hashing.txt`.

---

## 3. PyOTP + QRCode *(Stops Password-Only Takeovers)*
Adds a second factor (RFC 6238 6-digit code rotating every 30 seconds) plus single-use backup recovery codes.

1. Open **http://localhost:5173/account-security**.
2. Enter the user's **Current password** and click **Setup MFA**.
3. Scan the **QR code** with **Google Authenticator**, **Microsoft Authenticator**, or **Authy** (or copy the **Manual Setup Key**).
4. Enter the **6-Digit Confirmation Code** from your phone and enable MFA; save the generated **Recovery Codes**.
5. Log out and sign in again with the **correct password**: AuthShield pauses login until the valid 6-digit code is entered, rejects wrong codes (locking at 5 failures), and blocks replaying the same code in the same 30s window.

- **Quick Python check:**
  ```bash
  python3 -c "import pyotp; s=pyotp.random_base32(); t=pyotp.TOTP(s); c=t.now(); print('Secret:', s, 'Code:', c, 'Valid:', t.verify(c))"
  ```

---

## 4. Fernet Encryption (`cryptography`) *(Protects Stored MFA Secrets)*
Encrypts users' TOTP secret seeds before storing them in the database so a database dump doesn't reveal live authenticator keys.
- Set a Fernet key in `backend/.env`:
  ```env
  MFA_ENCRYPTION_KEY=<generated-fernet-key>
  ```
- Generate a fresh key anytime:
  ```bash
  ~/.venv-authshield/bin/python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
  ```

---

## 5. Flask-Limiter *(Slows Hydra, Medusa & Spraying)*
Throttles rapid authentication requests in `backend/app/config.py` (works on **both Windows and Linux**):
```env
RATELIMIT_LOGIN_IP=20 per minute
RATELIMIT_LOGIN_ACCOUNT=10 per minute
RATELIMIT_MFA_VERIFY_IP=10 per minute
RATELIMIT_MFA_VERIFY_ACCOUNT=10 per minute
RATELIMIT_RECOVERY_ACCOUNT=5 per minute
```
- **Verify:** Send > 20 login requests within 1 minute from the same IP (or > 10 for the same username) → AuthShield returns **`429 Too Many Requests`** and logs **`RATE_LIMITED`** in **Live Monitoring**.

---

## 6. Account Lockout & Automated Responder *(Stops Brute-Force & Auto-Blocks IPs)*
Configured in `backend/app/config.py`:
```env
MAX_FAILED_ATTEMPTS=5
LOCKOUT_DURATION_MINUTES=15
AUTO_RESPONSE_ENABLED=True
AUTO_RESPONSE_MIN_SCORE=60       # HIGH: throttle + account review + admin alert
AUTO_RESPONSE_CRITICAL_SCORE=80  # CRITICAL: temporary IP block (15 min)
AUTO_RESPONSE_SHARED_IP_ALLOWLIST=127.0.0.1,::1
```
- **Verify Lockout:** Submit 5 wrong passwords/MFA codes for a test user → attempt 5 sets **`Temporarily Locked Users`** (updates live on **Overview**), and attempt 6+ returns **`403 Forbidden`**.
- **Verify Real Automatic IP Block (without locking out your own PC):**
  1. Add `TRUSTED_PROXIES=127.0.0.1` to `backend/.env` and restart the backend.
  2. Send combined brute-force + stuffing requests (`5` on `alice` + `6+` across `u1`..`u6` → risk score `≥ 80`) from a simulated external IP:
     ```bash
     for u in alice alice alice alice alice u1 u2 u3 u4 u5 u6; do
       curl -s -o /dev/null -w "$u -> HTTP %{http_code}\n" \
         -X POST http://127.0.0.1:5000/api/auth/login \
         -H "Content-Type: application/json" \
         -H "X-Forwarded-For: 198.51.100.77" \
         -d "{\"username\":\"$u\",\"password\":\"WrongPass!1\"}"
     done
     ```
  3. Send one more request with `X-Forwarded-For: 198.51.100.77` → AuthShield blocks it with **`403 Forbidden`** and shows it under **Overview → Blocked IP Addresses** and **IP Analysis**. *(Your real browser on `127.0.0.1` stays unaffected.)*
- **Unblock / Recover:** Blocks expire automatically after 15 minutes, or reverse immediately as Admin via `POST /api/defense/actions/<ACTION_ID>/reverse` (or CLI `reverse_defense_action(<ACTION_ID>, ...)`).

---

## 7. Fail2Ban *(Log-Based Host Intrusion Prevention — WSL 2 / Linux)*
Watches `logs/auth.log` for repeated failed logins and bans repeat attacker IPs automatically, syncing ban/unban events to AuthShield via `/api/defense/fail2ban/webhook`.

```bash
cd "/mnt/c/Work/Trimester/13th trimester/Computer Security/AuthShield"

# Install AuthShield filter, action, and jail + verify regex
bash deploy/fail2ban/install_wsl.sh

# Inspect live jail status and banned IPs
sudo fail2ban-client status authshield

# Manually unban an IP (recovery)
sudo fail2ban-client set authshield unbanip <IP_ADDRESS>
```

---

## 8. iptables *(Kernel-Level Firewall Drops — WSL 2 / Linux)*
Works underneath Fail2Ban to drop packets from banned attacker IPs at the Linux kernel level before traffic reaches Flask.

```bash
# View active Fail2Ban drop rules
sudo iptables -L f2b-authshield -n

# Verify overall INPUT chain links to f2b-authshield
sudo iptables -L INPUT -n --line-numbers
```
- When Fail2Ban bans an attacker IP (after repeated failures matching `deploy/fail2ban/filter.d/authshield.conf`), the IP appears as a `REJECT`/`DROP` rule in `f2b-authshield`.
- Unbanning via `sudo fail2ban-client set authshield unbanip <IP_ADDRESS>` removes the `iptables` rule automatically.

---

# Quick Attack → Defense Verification Summary

| Attack You Run | Tool Used | Defense That Stops It | Visible Result |
| :--- | :--- | :--- | :--- |
| Crack stolen MD5 hashes | John / Hashcat | **Argon2id** / **bcrypt** | Slows `rockyou.txt` sweep from `5.35s` to `~21–125 days` |
| Read stolen MFA secrets in DB | Offline DB dump | **Fernet (`cryptography`)** | TOTP secrets encrypted at rest |
| Log in with leaked/guessed password | Hydra / manual login | **PyOTP + QRCode** | Stops login at 6-digit MFA prompt |
| Brute-force `/api/auth/login` | Hydra | **Account Lockout + Flask-Limiter + Automated Responder** | `401` → `403` locked → `429` rate limit + **Overview** alert/lockout count |
| Form-data brute-force probe | Medusa | **Strict JSON check + `LOGIN_FAILURE` logging** | Rejected with `400`, logged in **Live Monitoring** |
| Combined brute-force + stuffing (external IP) | `curl` / Hydra from LAN IP | **Automated Responder (`score ≥ 80`) + Fail2Ban + iptables** | `TEMP_IP_BLOCK` (`403 Forbidden`) + kernel firewall drop |
