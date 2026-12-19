# CertiWatch: Automated Secure Service Certificate Monitoring

![Version](https://img.shields.io/badge/version-2.1.0-blue.svg)
![Python](https://img.shields.io/badge/python-3.x-brightgreen.svg)
![Platform](https://img.shields.io/badge/platform-Linux%20%2F%20Kali-lightgrey.svg)

**CertiWatch** is a lightweight, open-source automated monitoring framework for continuous SSL/TLS and X.509 certificate auditing. Built with Python, OpenSSL, Nmap, SQLite, and Grafana, it tracks certificate expiration, validates trust chains, checks revocation status (OCSP & CRL), and detects deprecated TLS protocols and weak cipher suites.

---

## What's New in v2.1.0
- **Three-Tier Certificate Revocation Checking (`openssl_auditor.py`):**
  1. **Tier 1 – OCSP Stapling:** Parses stapled OCSP responses directly from `openssl s_client -status`.
  2. **Tier 2 – Direct CA OCSP:** Queries the Certificate Authority's OCSP responder URI directly when stapling is absent.
  3. **Tier 3 – CRL Fallback:** Automatically downloads and parses the Certificate Revocation List (DER/PEM) via the certificate's CRL Distribution Points when OCSP is unavailable (e.g., Let's Encrypt certificates such as `revoked.badssl.com`).
- **Accurate Revocation Classification:** Revoked certificates are flagged as `Invalid (certificate revoked - OCSP/CRL)` and classified as `CRITICAL: Invalid/Expired`.

> **Note:** The accompanying academic manuscript documents the baseline `v1.0` evaluation (14 `badssl.com` endpoints). Subsequent releases (`v2.0.0` and `v2.1.0`) extend the codebase with OCSP and CRL revocation checking.

---

## Key Features
- **Dual-Engine Auditing:**
  - **OpenSSL (`openssl_auditor.py`):** Extracts issuer, expiration date, days remaining (UTC), validates trust chains with SNI (`-servername`) and hostname verification (`-verify_hostname`), and performs 3-tier revocation checks (OCSP Stapling, Direct OCSP, CRL).
  - **Nmap (`nmap_scanner.py`):** Runs `ssl-enum-ciphers` to detect deprecated protocols (`SSLv2`, `SSLv3`, `TLSv1.0`, `TLSv1.1`) and weak ciphers (`RC4`, `3DES`, `DES`, `MD5`, `NULL`, `EXPORT`, `CBC_SHA`).
- **Rule-Based Risk Classification (`main.py`):**
  - `CRITICAL: Invalid/Expired` — Invalid trust chain, revoked certificate, or `< 0` days remaining.
  - `WARNING: Weak TLS/Cipher` — Deprecated TLS protocol or weak cipher detected.
  - `WARNING: Expiring Soon` — `<= 30` days remaining until expiration.
  - `HEALTHY` — Valid certificate with secure TLS configuration.
  - `SCAN ERROR` / `SCAN INCOMPLETE` — Graceful handling of timeouts or connection failures.
- **Zero-Config Historical Storage (`db_manager.py`):** Logs every scan with UTC timestamps and execution duration into a portable SQLite database (`certiwatch.db`).
- **Real-Time Visualization & Alerting:** Connects directly to **Grafana** via `frser-sqlite-datasource` with 4 dashboard panels and automated 1-minute alert evaluation.

---

## Project Structure
```text
CertiWatch/
├── main.py               # Core orchestrator, target validation, and risk classification
├── openssl_auditor.py    # X.509 certificate inspection, trust validation, OCSP & CRL checks
├── nmap_scanner.py       # Nmap ssl-enum-ciphers wrapper for weak TLS/cipher detection
├── db_manager.py         # SQLite database initialization and historical record insertion
├── targets.txt           # List of monitored endpoints in host:port format
├── certiwatch.db         # Auto-generated SQLite database
└── README.md             # Project documentation
```

---

## Prerequisites
- **OS:** Linux (tested on Kali Linux)
- **Tools:** `python3`, `openssl`, `nmap`
- **Visualization:** Grafana + `frser-sqlite-datasource` plugin

Install required system tools on Debian/Kali:
```bash
sudo apt update && sudo apt install -y python3 openssl nmap
```

---

## Quick Start

1. **Clone the repository:**
   ```bash
   git clone [https://github.com/iTzAmsa/CertiWatch.git](https://github.com/iTzAmsa/CertiWatch.git)
   cd CertiWatch
   ```

2. **Configure targets in `targets.txt`:**
   Add one endpoint per line in `host:port` format (lines starting with `#` are ignored):
   ```text
   badssl.com:443
   expired.badssl.com:443
   self-signed.badssl.com:443
   wrong.host.badssl.com:443
   revoked.badssl.com:443
   ```

3. **Run a manual scan:**
   ```bash
   python3 main.py
   ```

4. **Automate with Cron (every 6 hours):**
   ```bash
   crontab -e
   ```
   Add the following line (adjust paths to match your environment):
   ```cron
   0 */6 * * * /usr/bin/python3 /home/kali/CertiWatch/main.py >> /home/kali/CertiWatch/cron.log 2>&1
   ```

---

## Grafana Dashboard & Alerting
1. Install the **SQLite** plugin (`frser-sqlite-datasource`) in Grafana.
2. Add a new SQLite data source pointing to the full path of `certiwatch.db`.
3. Configure the 4 monitoring panels querying the latest row per `(target, port)` from `scan_results`:
   - **Certificate Status** (Table)
   - **Security Status Distribution** (Pie Chart)
   - **Certificate Expiration** (Bar Chart)
   - **Security Alerts** (Stat Panel)
4. **Alert Rule:** Evaluated every `1 minute` (fires when any latest target has `days_remaining <= 30` or `security_status != 'HEALTHY'`).

---

## Team
Developed at the **Department of Computer Science, Princess Sumaya University for Technology (PSUT)**, Amman, Jordan:
- **Abdallah Abdullah** (`20220440`) — Nmap Scanner, OCSP/CRL Revocation & Integration
- **Randa Reziq** (`20221087`) — OpenSSL Certificate Auditor
- **Sarah Hishmi** (`20230998`) — Core Pipeline & Orchestration (`main.py`)
- **Yousef Rabie** (`20231063`) — SQLite Database & Grafana Dashboard/Alerting
