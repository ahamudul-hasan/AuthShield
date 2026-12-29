<div align="center">

<img src="docs/images/authshield-storybook-banner.jpg" alt="AuthShield Banner" width="100%" />

<br/>

# AuthShield

**Full-Stack Authentication Security, Real-Time Threat Detection & Defense Platform**

[![Python](https://img.shields.io/badge/Python-3.10%20%7C%203.11-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Flask-Socket.IO-000000?style=for-the-badge&logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
[![React](https://img.shields.io/badge/React-TypeScript-06B6D4?style=for-the-badge&logo=react&logoColor=white)](https://react.dev/)
[![Tailwind CSS](https://img.shields.io/badge/Tailwind_CSS-v4-38BDF8?style=for-the-badge&logo=tailwindcss&logoColor=white)](https://tailwindcss.com/)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-Neon_&_SQLite-4169E1?style=for-the-badge&logo=postgresql&logoColor=white)](https://www.postgresql.org/)
[![Argon2id](https://img.shields.io/badge/Hashing-Argon2id_%2B_bcrypt-10B981?style=for-the-badge&logo=letsencrypt&logoColor=white)](https://argon2-cffi.readthedocs.io/)
[![Tests](https://img.shields.io/badge/Tests-165_Backend_%7C_7_Frontend-22C55E?style=for-the-badge&logo=pytest&logoColor=white)](https://docs.pytest.org/)
[![Attack Lab](https://img.shields.io/badge/Attack_Lab-8%2F8_Passed-F59E0B?style=for-the-badge&logo=shieldsdotio&logoColor=white)](#verification--experimental-results)

<br/>

> **AuthShield** is a full-stack authentication security platform and controlled cyber-defense laboratory built around **defense-in-depth**. It pairs modern adaptive cryptography (**Argon2id** with automatic **bcrypt** migration) and encrypted **TOTP Multi-Factor Authentication** with privacy-preserving telemetry, explainable threat detection, **0–100** risk scoring, cautious automated response, **Fail2Ban** integration, and a live **React** security operations console powered by real-time WebSockets.

<br/>

[Overview](#overview) •
[Architecture](#platform-architecture) •
[Features](#key-features) •
[Detection & Response](#threat-detection--automated-response) •
[Security Design](#security-hardening--design) •
[Benchmarks](#cryptographic-work-factor-benchmarks) •
[Results](#verification--experimental-results) •
[Tech Stack](#technology-stack) •
[Running](#how-to-run-authshield) •
[Limitations](#known-limitations--testing-boundary)

</div>

---

## Overview

No single control protects authentication on its own. Firewalls and login lockouts cannot stop an offline GPU cracker after a password database leak, while strong password hashing alone cannot stop automated online brute-force, credential stuffing, or password-spraying attacks.

**AuthShield** connects the entire security lifecycle into one observable workflow:

> **Authentication Activity → Privacy-Preserving Telemetry → Detection Rule → Risk Score → Deduplicated Alert → Investigation → Proportionate Defense**

* **Two Seamless Experiences:** A self-service **User Security Portal** (registration, login, MFA enrollment with QR code, backup recovery codes, password rotation, and session revocation) alongside an administrator-only **Security Operations Console** for real-time monitoring, alert investigation, IP analysis, user governance, and analytics.
* **Legacy vs. Hardened Baseline:** Preserves controlled laboratory comparisons contrasting vulnerable unsalted **MD5** and unthrottled logins against memory-hard **Argon2id**, stateful lockouts, MFA, rate limiting, and kernel-level IP drops via **Fail2Ban**.
* **Explainable Defenses:** Every alert includes a plain-English explanation, supporting forensic evidence, severity, and risk score — never just an opaque warning label.

---

## Platform Architecture

<div align="center">
  <img src="docs/images/authshield-architecture.svg" alt="AuthShield End-to-End Platform Architecture" width="100%" />
</div>

<br/>

<div align="center">
  <img src="docs/images/authshield-pipeline.svg" alt="AuthShield Four-Layer Defense-in-Depth Pipeline" width="100%" />
</div>

<details>
<summary><b>View End-to-End Login, Attack Detection &amp; Defense Sequence Diagram</b></summary>

<br/>

```mermaid
sequenceDiagram
    autonumber
    actor Attacker as Online Threat
    actor User as Legitimate User
    participant UI as React Console
    participant API as Flask + Socket.IO
    participant Engine as Detector & Responder
    participant DB as PostgreSQL
    participant F2B as Fail2Ban / Firewall

    Note over Attacker, F2B: Online Brute-Force Detection & Containment
    loop Repeated Failed Attempts
        Attacker->>API: Submits guessed credentials
        API->>DB: Records failure event & increments counter
        API->>F2B: Appends sanitized failure entry to audit log
        API->>Engine: Evaluates targeted real-time rules
        API-->>UI: Pushes live event to authorized admin room
        API-->>Attacker: 401 Unauthorized (generic message)
    end
    Note over API, Engine: Threshold Reached (5 failures / 5 minutes)
    API->>DB: Locks account for 15 minutes
    Engine->>DB: Creates High-severity alert & triggers cautious response
    F2B->>F2B: Applies network-level IP restriction when enabled
    Attacker->>API: Subsequent login attempt
    API-->>Attacker: 403 Forbidden / 429 Too Many Requests

    Note over User, DB: Hardened Sign-In with TOTP MFA
    User->>UI: Enters username & password
    UI->>API: Submits credentials with CSRF protection
    API->>DB: Verifies Argon2id hash (auto-upgrades legacy bcrypt)
    API-->>UI: Issues short-lived pending MFA challenge
    User->>UI: Enters 6-digit authenticator code
    UI->>API: Submits TOTP verification
    API->>DB: Checks replay window & creates hashed session
    API-->>UI: 200 OK (Authenticated HTTP-only session)
```

</details>

---

## Key Features

### User Authentication & Self-Service Portal
* **Registration & Password Policy:** Validates length bounds, weak/compromised password lists, repetitive/sequential patterns, and personal-identifier overlap with a live password strength meter encouraging passphrases.
* **Adaptive Hashing & Migration:** Hashes new passwords with memory-hard **Argon2id** and transparently verifies and upgrades legacy **bcrypt** hashes on successful sign-in.
* **TOTP Multi-Factor Authentication:** In-app enrollment displaying a scannable **QR code** and manual Base32 secret, encrypted secret storage at rest, clock-skew tolerance, and **replay prevention**.
* **One-Time Backup Recovery Codes:** Generates hashed single-use recovery codes during MFA setup, supports lost-authenticator recovery, and prompts immediate MFA re-enrollment afterward.
* **Password Reset & Change Flows:** Single-use expiring SHA-256-hashed reset tokens that preserve MFA protection and revoke existing sessions after completion.
* **Session Control:** Server-side hashed opaque sessions with expiration, idle timeouts, device/IP metadata, individual revocation, and bulk *"revoke other sessions"* controls.

### Administrator Security Operations Console
* **Security Overview:** Live database-backed KPI cards (registered users, MFA adoption, successful/failed logins, active sessions, open alerts, blocked IPs, total events), time-windowed **Recharts** visualizations, most targeted accounts, and suspicious source IPs.
* **Live Monitoring:** Real-time **WebSocket** streaming via **Flask-SocketIO** with automatic reconnect synchronization, **NEW** event badges, and resilient REST polling fallback — plus filters for event type, outcome, and source IP.
* **Threat Alerts Investigation:** Filterable incident queue by severity, alert type, status, and date range, featuring an inspection drawer with plain-English explanations, JSON evidence, and audited status transitions (**OPEN → INVESTIGATING → RESOLVED / DISMISSED**).
* **IP Analysis & Defense:** Source-IP activity grouping showing failed attempts, targeted accounts, related alerts, shared-NAT safeguard status, and one-click reversal for active temporary blocks — without fabricating external GeoIP or identity claims.
* **User Security Management:** Admin-only directory highlighting roles, MFA enrollment, lockouts, review flags, and active session counts, with audited role changes, enable/disable, account unlock, and session revocation controls.
* **Analytics & Audit Logs:** Historical trend charts (failed logins over time, success vs. failure ratio, severity breakdown, top alert types, targeted accounts, and alert resolution speed) paired with a searchable, paginated audit log supporting **CSV** and **JSON** exports.

---

## Threat Detection & Automated Response

AuthShield combines **real-time single-event evaluation** with **periodic bounded window sweeps**. All unknown attempted usernames are normalized and protected with keyed **HMAC-SHA256** (displayed in the dashboard as short prefixes such as *unknown:9648258c*) so accidental password typos inside username fields are never logged in plaintext while remaining countable against repeated attacks.

### Threat Detection Matrix

| Alert Type | Pattern Monitored | Mode | Default Points & Severity |
| :--- | :--- | :---: | :---: |
| **Brute Force** | 5+ failed or blocked logins targeting one account within 5 minutes | Real-Time | **60** • High |
| **MFA Failure Burst** | 5+ incorrect TOTP or recovery attempts on one account within 5 minutes | Real-Time | **60** • High |
| **Password Spraying** | Low-and-slow fan-out across 6+ accounts (1–2 tries each) within 15 minutes | Periodic Sweep | **45** • Medium |
| **Credential Stuffing** | One source IP failing logins across 10+ distinct real or unknown accounts in 10 minutes | Real-Time | **40** • Medium |
| **Success After Failures** | Successful login shortly after 3+ recent failures (escalates with prior bursts) | Real-Time | **30** • Medium *(up to **90** • Critical)* |
| **Distributed Attack** | 4+ distinct source IPs targeting one account within 10 minutes | Real-Time | **30** • Medium *(up to **90** • Critical)* |

### Risk Scoring & Cautious Automated Response

<div align="center">
  <img src="docs/images/risk-bands.svg" alt="Bounded Risk Scoring Bands and Cautious Automated Response" width="100%" />
</div>

* **Time Decay & Deduplication:** Older findings decay exponentially with a 15-minute half-life and expire after 60 minutes. Repeated detections matching the same incident key update the existing alert's evidence, event count, and peak risk instead of flooding administrators with duplicates.
* **Shared-NAT Safeguard:** Automated temporary IP blocks never blindly ban allowlisted loopback addresses or shared university/office/mobile NAT gateways showing recent successful logins from multiple distinct users — falling back to rate-limit tightening, account review flags, and administrator notifications.
* **Reversible & Audited:** Every automated restriction expires automatically via TTL and supports safe administrator reversal with full audit attribution.

---

## Security Hardening & Design

| Protection Domain | Implementation in AuthShield |
| :--- | :--- |
| **Transport & Production Safety** | Production configuration disables debug mode, validates strong secret keys, enforces HTTPS (respecting forwarded protocol headers only from trusted proxies), enables HSTS, and sets Secure HTTP-only cookies. |
| **CSRF & Cross-Origin Control** | Signed session-bound CSRF tokens protect cookie-authenticated state-changing requests; explicit allowed origins replace wildcard CORS for both REST and WebSockets. |
| **Browser Security Headers** | Strict Content Security Policy, frame-denial clickjacking protection, MIME-sniffing prevention, strict referrer policy, permissions policy, and no-store caching on authentication routes. |
| **Authorization & Audit Trail** | Backend role-based access control protects every admin endpoint and WebSocket room; unauthorized attempts and all admin actions are recorded as structured audit events. |
| **Input & Error Hygiene** | Parameterized SQLAlchemy queries, secret redaction in telemetry, generic login error messages preventing account enumeration, and safe JSON error responses with no stack traces. |
| **WebSocket Isolation** | Authenticated Socket.IO handshakes isolate administrators in an admin broadcast room while regular users only join their own personal room, with REST fallback polling during reconnects. |

---

## Cryptographic Work-Factor Benchmarks

Empirical local measurements comparing legacy unsalted **MD5** against calibrated **bcrypt** and memory-hard **Argon2id** work factors across an offline sweep of the full `rockyou.txt` dictionary (~14.3M passwords):

<div align="center">
  <img src="docs/images/hashing-benchmark-chart.svg" alt="Cryptographic Hashing Work-Factor Benchmark Chart" width="100%" />
</div>

| Algorithm | Parameters / Cost | Mean Time / Hash | Throughput | Est. Full `rockyou.txt` |
| :--- | :--- | :---: | :---: | :---: |
| **MD5** *(Legacy Baseline)* | Unsalted single iteration | 0.0004 ms | 2,682,184 H/s | **5.35 sec** |
| **Argon2id** | t=2, m=19 MB, p=1 | 20.8930 ms | 47.9 H/s | **3.47 days** |
| **bcrypt** | Cost 10 | 46.8293 ms | 21.4 H/s | **7.77 days** |
| **Argon2id** *(Hardened)* | t=3, m=64 MB, p=1 | 129.0647 ms | 7.7 H/s | **21.43 days** |
| **bcrypt** *(Baseline)* | Cost 12 | 187.2442 ms | 5.3 H/s | **31.09 days** |
| **bcrypt** | Cost 14 | 750.2622 ms | 1.3 H/s | **124.56 days** |

> **Online vs. Offline Attacks:** Network tools such as **Hydra** hit the live authentication API and are caught in real time by **Live Monitoring**, rate limits, account lockouts, alerts, and **Fail2Ban**. Offline crackers such as **John the Ripper** and **Hashcat** operate locally on stolen hash dumps without sending network traffic — AuthShield mitigates them through memory-hard **Argon2id** hashing, encryption at rest, and mandatory **TOTP MFA**.

---

## Verification & Experimental Results

| Validation Suite | Scope Covered | Result |
| :--- | :--- | :---: |
| **Backend Automated Tests (Pytest)** | Registration, Argon2id, bcrypt migration, MFA, recovery codes, lockouts, sessions, password resets, RBAC, all detection rules, risk engine, deduplication, automated response, Fail2Ban bridge, dashboard analytics, Socket.IO isolation, and security hardening | **165 / 165 Passed** |
| **Frontend Automated Tests (Vitest + RTL)** | Login client-side validation, MFA verification & recovery switching, Overview loading/error/retry states, alert filtering & status updates, and role-based UI visibility | **7 / 7 Passed** |
| **Security Baseline Scan** | Headers & CSP, auth cache-control, untrusted CORS rejection, unauthenticated admin route protection, SQLi login probes, stack-trace suppression, and dotfile exposure | **7 Pass • 1 Local HTTP Warn** |
| **Controlled Attack vs. Defense Lab** | Repeated login failures, brute-force alert & lockout, 8-account password spray & 429 rate limiting, MFA guessing lockout, recovery-code single-use, session revocation, password-reset reuse, unauthorized admin probes, and Fail2Ban webhook/log output | **8 / 8 Passed** |

Detailed machine-readable outputs and manual triage notes are preserved inside the repository's **results** and **docs** documentation sets.

---

## Technology Stack

| Layer | Technologies |
| :--- | :--- |
| **Frontend Interface** | React 19, TypeScript, Vite, Tailwind CSS v4, React Router, Axios, Recharts, Lucide Icons, Socket.IO Client |
| **Backend & Real-Time API** | Python 3, Flask, Flask-SocketIO, Flask-Limiter, Flask-CORS, Flask-Migrate (Alembic), APScheduler |
| **Database & Storage** | Neon Serverless PostgreSQL (primary), SQLite (isolated legacy lab & unit tests), SQLAlchemy ORM |
| **Cryptography & Security** | Argon2id (`argon2-cffi`), bcrypt, PyOTP (RFC 6238), QRCode, Fernet encryption, HMAC-SHA256, signed CSRF tokens |
| **Network Defense & Ops** | Fail2Ban, iptables (WSL2 / Linux), Docker & Docker Compose (with optional offline PostgreSQL profile) |
| **Quality Assurance** | Pytest, Vitest, React Testing Library, jsdom, Oxlint |

---

## How to Run AuthShield

AuthShield can be launched either **directly on your machine** (Python + Node) or **in containers** using **Docker Compose**:

1. **Environment Setup:** Copy the backend and root environment templates into local `.env` files and populate a strong random secret key, MFA encryption key, HMAC key, and your PostgreSQL connection URL (for Neon cloud PostgreSQL, keep SSL enabled; never commit real `.env` files to Git).
2. **Database Preparation:** Apply the Alembic database migrations so all user, session, reset-token, recovery-code, event, alert, and defense-action tables are initialized cleanly.
3. **Create an Administrator Account:** Because public registration strictly creates standard user accounts, use the built-in Flask **create-admin** CLI command to create your first administrator safely from the terminal.
4. **Start the Services:**
   * **Local Mode:** Launch the Flask-SocketIO backend server on port **5000** and the Vite React development server on port **5173**, then open **http://localhost:5173** in your browser.
   * **Docker Compose Mode:** With Docker installed, build and start the stack from the project root — by default it connects to your configured external/Neon PostgreSQL database, and activating the optional **local-db** profile spins up a self-contained PostgreSQL container for 100% offline runs.
5. **Running Tests:** Run the backend **pytest** suite from the project root and the frontend **Vitest**, **Oxlint**, and production build checks from the frontend workspace.
6. **Optional Linux Perimeter Defense:** Inside WSL2 Ubuntu or Linux, apply the Fail2Ban filter, jail, and webhook action rules under the deployment folder to enable live kernel-level IP drops linked to the application audit log.

---

## Known Limitations & Testing Boundary

A trustworthy security platform clearly documents what it cannot fully prevent:

| Limitation / Risk | Explanation & Mitigation Context |
| :--- | :--- |
| **Account-Lockout Denial of Service** | Repeated wrong guesses can intentionally lock a legitimate user out for the lockout duration. Rate limits and IP throttling reduce abuse, but cannot eliminate targeted lockouts entirely. |
| **Shared-IP False Positives** | Campus, office, or mobile NAT gateways share one public IP across many legitimate users. AuthShield guards against blind IP blocking by falling back to throttling and review flags when multiple users authenticate from the same IP. |
| **Distributed & Low-and-Slow Attacks** | Coordinated botnets spreading single guesses across large IP pools can stay below per-IP thresholds; AuthShield mitigates this partially with cross-IP distributed and spraying rules. |
| **TOTP Clock Skew** | Significant drift between a user's authenticator device and server UTC time can reject valid codes despite the configured skew window. |
| **Offline Hash Cracking** | If a password database is exfiltrated, online monitoring cannot observe offline tools like John the Ripper or Hashcat. Memory-hard Argon2id hashing and mandatory MFA remain the primary safeguards. |
| **Local HTTP vs. Production TLS** | Local development runs over HTTP for convenience. Production deployments strictly require HTTPS/TLS 1.3, secure cookies, and secret vaults. |
| **Incomplete IP Attribution** | Source IP addresses identify network endpoints, not individual people; AuthShield intentionally avoids claiming fabricated geographic location or attacker identity. |
| **Detection Trade-Offs** | Rule-based thresholds can still produce false positives from user mistakes or false negatives against evasive attackers. |

> **Ethical & Local-Lab Boundary:** All cracking benchmarks, Hydra tests, OWASP-style scans, and attack-vs-defense simulations in AuthShield are strictly intended for **isolated local environments**, **synthetic dummy accounts**, and systems you explicitly own or have written authorization to test.

---

<div align="center">

**AuthShield** — Defense-in-Depth Authentication Security, Privacy-Preserving Telemetry & Real-Time Threat Operations

</div>
