<div align="center">

<img src="docs/images/authshield-banner.jpg" alt="AuthShield Banner" width="100%" />

<br/>

# AuthShield

**Authentication Security, Cryptographic Defense & Threat Detection Platform**

[![Python](https://img.shields.io/badge/Python-3.10%20%7C%203.12-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://python.org)
[![Flask](https://img.shields.io/badge/Flask-3.x-000000?style=for-the-badge&logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-Neon_&_SQLite-4169E1?style=for-the-badge&logo=postgresql&logoColor=white)](https://www.postgresql.org/)
[![Argon2id](https://img.shields.io/badge/Hashing-Argon2id_%2B_bcrypt-10B981?style=for-the-badge&logo=letsencrypt&logoColor=white)](https://argon2-cffi.readthedocs.io/)
[![Tests](https://img.shields.io/badge/Pytest-130_Passing-22C55E?style=for-the-badge&logo=pytest&logoColor=white)](https://docs.pytest.org/)
[![Platform](https://img.shields.io/badge/WSL_2-Ubuntu_24.04-E95420?style=for-the-badge&logo=ubuntu&logoColor=white)](https://ubuntu.com)

<br/>

> **AuthShield** is a full-stack authentication security laboratory and threat-monitoring architecture designed to model real-world credential attacks and defeat them through **defense-in-depth**. It contrasts vulnerable legacy hashing and unthrottled authentication flows against a hardened design combining **Argon2id** adaptive hashing, **encrypted TOTP Multi-Factor Authentication**, **stateful sessions and lockouts**, **Fail2Ban kernel packet filtering**, and a **real-time and periodic threat detection & risk-scoring engine**.

<br/>

[Overview](#-overview) •
[Defense Pipeline](#-defense-in-depth-pipeline) •
[Security Capabilities](#-core-security-capabilities) •
[Threat Analysis](#-threat-vectors--attack-analysis) •
[Detection & Scoring](#-threat-detection--risk-scoring) •
[Benchmarks](#-cryptographic-work-factor-benchmarks) •
[Security Considerations](#-security-considerations--residual-risks)

</div>

---

## 📌 Overview

Single-layer authentication controls fail rapidly under modern attacks: network firewalls cannot stop an offline hash crack after a database leak, while slow password hashes alone cannot stop automated online credential stuffing or low-and-slow password spraying.

**AuthShield** unifies prevention, telemetry, and detection across the entire credential lifecycle:

* **Vulnerable vs. Hardened Paradigms:** Contrasts legacy unsalted MD5 hashing and unthrottled logins against an enterprise-grade defense architecture.
* **Modern Adaptive Cryptography:** Protects credentials with memory-hard **Argon2id** hashing and seamlessly upgrades legacy **bcrypt** accounts during login.
* **Multi-Layered Online Protection:** Enforces strong password policies, stateful account lockouts, server-side hashed sessions, CSRF safeguards, encrypted **TOTP MFA**, and kernel-level IP drops via **Fail2Ban**.
* **Privacy-Preserving Telemetry & Threat Detection:** Captures structured authentication events without storing plaintext passwords or unknown usernames, feeds real-time and periodic rules, and scores active incidents on a bounded **0–100** risk scale with automatic deduplication.

---

## 🏗️ Defense-in-Depth Pipeline

<div align="center">
  <img src="docs/images/authshield-pipeline.svg" alt="AuthShield Four-Layer Defense Pipeline" width="100%" />
</div>

<br/>

```mermaid
flowchart TD
    subgraph THREATS["⚔️ Threat Vectors"]
        T1["💥 Offline Hash Cracker<br/><b>Target: Compromised Database</b>"]
        T2["🔨 Online Attacker / Botnet<br/><b>Target: Login & MFA Endpoints</b>"]
    end

    subgraph PERIMETER["🌐 Layer 1 — Network & Rate Controls"]
        FW["🛡️ Fail2Ban + iptables Firewall<br/><i>Kernel-level IP drops from audit log stream</i>"]
        RL["⏱️ Rate Limiting & Trusted Proxies<br/><i>Endpoint request caps & forwarded-IP validation</i>"]
    end

    subgraph IDENTITY["🔐 Layer 2 — Identity & Cryptography"]
        AUTH["🚦 Auth, RBAC & Session Control<br/><i>Argon2id • Stateful Lockout • Hashed Sessions • CSRF</i>"]
        MFA["📱 Encrypted TOTP & Recovery<br/><i>Encrypted secrets • Replay prevention • Backup codes</i>"]
    end

    subgraph DETECTION["🧠 Layers 3 & 4 — Telemetry, Risk & Alerts"]
        COLLECTOR["📡 Security Event Collector<br/><i>Secret redaction • Keyed HMAC-SHA256 identifiers</i>"]
        ENGINE["⚡ Targeted & Periodic Detection Rules<br/><i>Brute Force • Stuffing • Spray • MFA • Distributed</i>"]
        RISK["📊 Risk Engine (0–100) & Alert Manager<br/><i>Half-life decay • Incident grouping & deduplication</i>"]
    end

    subgraph STORAGE["💾 Persistent Security Store"]
        DB[("PostgreSQL / SQLite Store<br/>• Users & Hashed Credentials<br/>• Hashed Sessions & Reset Tokens<br/>• Security Events & Deduplicated Alerts")]
    end

    T1 -.->|"Neutralized by Argon2id memory-hard cost"| AUTH
    T2 ==>|"Inbound HTTP traffic"| FW --> RL --> AUTH
    AUTH <--> MFA
    AUTH -->|"Structured security telemetry"| COLLECTOR
    COLLECTOR -->|"Authentication failure stream"| FW
    COLLECTOR -->|"Real-time evaluation triggers"| ENGINE
    ENGINE --> RISK --> DB
    COLLECTOR --> DB
    AUTH <--> DB
```

<details>
<summary><b>🔄 View End-to-End Authentication & Intrusion Sequence Diagram</b></summary>

```mermaid
sequenceDiagram
    autonumber
    actor Attacker as ⚔️ Automated Threat
    actor User as 👤 Legitimate User
    participant App as ⚙️ AuthShield Server
    participant Det as 🧠 Detector & Risk Engine
    participant DB as 💾 Database Store
    participant F2B as 🛡️ Fail2Ban / Firewall

    Note over Attacker, F2B: Online Attack Mitigation Flow
    loop Repeated Failed Attempts
        Attacker->>App: Submits guessed password
        App->>DB: Increments failed attempts & logs Login Failure
        App->>F2B: Writes sanitized failure entry to audit log
        App->>Det: Evaluates targeted detection rules
        App-->>Attacker: 401 Unauthorized
    end
    Note over App, Det: Threshold Reached (5 failures / 5 minutes)
    App->>DB: Places account in 15-minute lockout
    Det->>DB: Records High-severity Brute Force alert (Score: 60)
    F2B->>F2B: Injects kernel DROP rule for attacking IP
    Attacker->>App: Subsequent requests
    App-->>Attacker: 403 Forbidden (or packets dropped at kernel)

    Note over User, DB: Hardened User Login + MFA Flow
    User->>App: Submits valid username & password
    App->>App: Verifies Argon2id hash (auto-upgrades legacy bcrypt)
    App-->>User: Issues short-lived pending MFA challenge
    User->>App: Submits 6-digit TOTP authenticator code
    App->>App: Validates decrypted TOTP secret & replay window
    App->>DB: Creates hashed session & records Login Success
    App-->>User: 200 OK (Authenticated session established)
```

</details>

---

## 🛡️ Core Security Capabilities

AuthShield orchestrates layered protections across storage, identity, network perimeter, and monitoring:

| Security Layer | Mechanism | Threat Addressed | Scope of Protection |
| :--- | :--- | :--- | :--- |
| **1. Network Perimeter** | Fail2Ban log monitoring + Linux Netfilter kernel drops | Automated flooding & service exhaustion | Drops abusive IP traffic at the OS kernel before reaching the application. |
| **2. Rate & Proxy Control** | Per-endpoint request throttling + trusted proxy resolution | Rapid guessing & header spoofing | Distinguishes real distributed client IPs while blocking forged forwarding headers. |
| **3. Cryptographic Storage** | Per-password random salts + memory-hard Argon2id (with auto bcrypt migration) | Offline database breaches & rainbow tables | Makes cracking dumped password tables computationally infeasible. |
| **4. Password Policy** | Length bounds (12–128 chars), weak/compromised list & personal overlap checks | Predictable & breached user passwords | Prevents weak passwords while encouraging high-entropy passphrases. |
| **5. Identity & Sessions** | Encrypted RFC 6238 TOTP MFA, one-time recovery codes, hashed sessions & CSRF | Stolen credentials & session hijacking | Blocks unauthorized sign-ins even when a user's primary password is compromised. |
| **6. Detection & Alerting** | Privacy-preserving telemetry + multi-rule threat detection & 0–100 risk engine | Brute force, stuffing, spraying & botnets | Surfaces prioritized, deduplicated incidents for administrative investigation. |

---

## ⚔️ Threat Vectors & Attack Analysis

### 1. Offline Cryptographic Attack (Database Breach)
An offline attack assumes an adversary has obtained the credential store directly through a breach or leaked backup. Once extracted, network firewalls and login rate limits offer zero protection, allowing unlimited local GPU cracking.

* **Legacy Weakness:** Storing passwords with fast, unsalted **MD5** digests. Modern consumer hardware evaluates billions of MD5 hashes per second, and identical passwords yield identical hashes vulnerable to instant $O(1)$ rainbow-table lookups.
* **Hardened Defense:** Unique 128-bit cryptographic salts eliminate precomputed tables, while **Argon2id** adds configurable time and memory hardness ($64\text{ MB}$ baseline) that resists GPU acceleration by raising cost per guess by orders of magnitude.

---

### 2. Online Automated Brute-Force, Stuffing & Spraying
An online attack targets live authentication endpoints with automated bots, leaked username/password pairs, or low-and-slow common passwords distributed across IP pools to evade simple per-account lockouts.

* **Legacy Weakness:** Public endpoints without failure throttling, monitoring, or network blocking allow thousands of guesses per minute.
* **Hardened Defense:** AuthShield combines **5-attempt / 15-minute lockouts**, **route-level rate limits**, **kernel IP bans via Fail2Ban**, and cross-account behavioral detection so both high-speed single-IP floods and distributed multi-IP sprays are detected and stopped.

---

## 🧠 Threat Detection & Risk Scoring

AuthShield separates **real-time single-event triggers** from **periodic bounded window sweeps**, evaluating suspicious patterns without ever storing attempted plaintext passwords or exposing unknown usernames (normalized identifiers are protected using keyed **HMAC-SHA256**).

### Threat Detection Matrix

| Alert Type | Behavioral Pattern Monitored | Analysis Mode | Default Risk & Severity |
| :--- | :--- | :---: | :---: |
| **Brute Force** | Repeated failed or blocked logins (5+ attempts within 5 minutes) targeting one account | Real-Time | **60** • High |
| **Credential Stuffing** | One source IP failing logins across 10+ distinct real or unknown accounts within 10 minutes | Real-Time | **40** • Medium |
| **Password Spraying** | Low-and-slow fan-out across 6+ distinct accounts (1–2 tries/account within 15 minutes) corroborated by source/client patterns | Periodic Sweep | **45** • Medium |
| **MFA Failure Burst** | 5+ incorrect TOTP or recovery verification attempts on one account within 5 minutes | Real-Time | **60** • High |
| **Success After Failures** | Successful login shortly after 3+ recent failures; escalates when preceded by a brute-force or MFA burst | Real-Time | **30** • Medium *(or **90** • Critical)* |
| **Distributed Attack** | 4+ distinct source IPs targeting one account within 10 minutes (combines with brute force when volume escalates) | Real-Time | **30** • Medium *(up to **90** • Critical)* |

### Risk Scoring & Incident Grouping

* **Bounded Scoring & Bands:** Risk scores are strictly bounded between **0 and 100** across four severity bands: **Low** (`0–29`), **Medium** (`30–59`), **High** (`60–79`), and **Critical** (`80–100`).
* **Time Decay & Expiration:** Older findings lose weight exponentially over a 15-minute half-life and expire after 60 minutes so stale events do not permanently inflate current risk.
* **Alert Deduplication:** Ongoing detections matching the same incident key (alert type, target, source IP) within an active grouping window update the existing alert's event count, evidence, and peak severity rather than creating hundreds of duplicate alerts.

---

## 📊 Cryptographic Work-Factor Benchmarks

Empirical measurements compare legacy MD5 against calibrated **bcrypt** and **Argon2id** work factors across an offline sweep of `rockyou.txt` (`14.3M` passwords):

| Hashing Algorithm | Work Factor / Parameters | Mean Time / Hash | Throughput | Est. Full `rockyou.txt` |
| :--- | :--- | :---: | :---: | :---: |
| **MD5** *(Legacy Baseline)* | Unsalted single iteration | $\approx 0.0004 \text{ ms}$ | $\approx 2,682,184 \text{ H/s}$ | **$\approx 5.35 \text{ seconds}$** |
| **bcrypt** | Cost = 10 ($2^{10}$) | $\approx 46.83 \text{ ms}$ | $\approx 21.4 \text{ H/s}$ | **$\approx 7.77 \text{ days}$** |
| **bcrypt** *(Baseline)* | Cost = 12 ($2^{12}$) | $\approx 187.24 \text{ ms}$ | $\approx 5.3 \text{ H/s}$ | **$\approx 31.09 \text{ days}$** |
| **bcrypt** | Cost = 14 ($2^{14}$) | $\approx 750.26 \text{ ms}$ | $\approx 1.3 \text{ H/s}$ | **$\approx 124.56 \text{ days}$** |
| **Argon2id** | $t=2,\; m=19\text{ MB},\; p=1$ | $\approx 20.89 \text{ ms}$ | $\approx 47.9 \text{ H/s}$ | **$\approx 3.47 \text{ days}$** |
| **Argon2id** *(Hardened)* | $t=3,\; m=64\text{ MB},\; p=1$ | $\approx 129.06 \text{ ms}$ | $\approx 7.7 \text{ H/s}$ | **$\approx 21.43 \text{ days}$** |

> [!NOTE]
> *Transitioning from unsalted MD5 to calibrated bcrypt or memory-hard Argon2id increases attacker computational cost by more than **five orders of magnitude**, turning a 5-second crack into multi-week sustained computation.*

---

## ⚠️ Security Considerations & Residual Risks

A resilient security architecture explicitly accounts for operational trade-offs and residual risks:

1. **Account Lockout Denial-of-Service:** Hard account lockouts allow an attacker to intentionally lock a known user out with repeated wrong guesses. Production deployments mitigate this with IP reputation filtering, progressive delays, and CAPTCHA challenges prior to hard lockouts.
2. **Transport Layer Encryption:** End-to-end **TLS 1.3** is mandatory outside isolated local lab testing to protect credentials, session cookies, and MFA tokens in transit.
3. **Secret & Key Management:** Cryptographic HMAC keys, TOTP encryption keys, and database credentials should be injected via dedicated secret vaults in production rather than static local environment files.

---

<div align="center">

**AuthShield** — Practical Authentication Hardening, Privacy-Preserving Telemetry & Threat Detection

</div>
