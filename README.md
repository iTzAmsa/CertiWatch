# 🛡️ CertiWatch (v2.0.0)

**Automated SSL/TLS Certificate, OCSP Revocation & Cipher Auditing Tool**

![Version](https://img.shields.io/badge/version-2.0.0-brightgreen)
![Python](https://img.shields.io/badge/Python-3.x-blue)
![Platform](https://img.shields.io/badge/Platform-Kali%20Linux-557C94)
![Tools](https://img.shields.io/badge/Engine-OpenSSL%20%7C%20Nmap%20%7C%20Grafana-orange)

---

## 📌 Overview

**CertiWatch** is a lightweight, automated cybersecurity auditing tool designed to continuously monitor SSL/TLS endpoints. It combines **OpenSSL** and **Nmap** to detect expired certificates, revoked certificates (via OCSP), broken trust chains, deprecated TLS protocols, and weak cipher suites—persisting all audit history in **SQLite** and visualizing real-time security posture and alerts in **Grafana**.

---

## ✨ Key Features

* **X.509 Trust & Expiry Auditing (`openssl_auditor.py`):**
  * Validates certificate trust chains, hostname matching, issuer details, and remaining validity days.
* **Two-Tier OCSP Revocation Checking:**
  * **Primary:** Inspects **OCSP Stapling** directly during the TLS handshake (`openssl s_client -status`).
  * **Fallback:** Extracts the CA's OCSP responder URI from the certificate and executes a **Direct OCSP Query** (`openssl ocsp`).
  * Automatically flags revoked certificates as `Invalid (Revoked)` without requiring database schema changes.
* **Dynamic Cipher & Protocol Grading (`nmap_scanner.py`):**
  * Uses Nmap's `ssl-enum-ciphers` NSE script to dynamically detect deprecated protocols (SSLv3, TLSv1.0, TLSv1.1) and weak ciphers (grades **C–F** such as RC4 and 3DES) with zero hardcoded cipher lists.
* **Automatic TLS Port Discovery:**
  * Automatically probes for non-443 TLS services when a target port is omitted.
* **Automated Monitoring & Alerting:**
  * Stores historical scan results in **SQLite** (`certiwatch.db`).
  * Supports scheduled background scans via **Linux Cron**.
  * Integrates with **Grafana** for live dashboards and proactive 30-day expiry/critical alerts.

---

## 🗂️ Project Structure

```text
CertiWatch/
├── main.py                # Main orchestrator, target parser & risk classification
├── openssl_auditor.py     # OpenSSL X.509 verification & two-tier OCSP revocation engine
├── nmap_scanner.py        # Dynamic Nmap NSE cipher grading & auto port discovery
├── db_manager.py          # SQLite database initialization & persistence layer
├── targets.txt            # List of target endpoints (host:port)
├── grafana/               # Grafana dashboard configuration files
├── .gitignore
└── README.md
```

---

## ⚙️ Prerequisites (Kali Linux)

Ensure the following tools are installed locally:
* **Python 3.8+**
* **OpenSSL** CLI
* **Nmap**
* **SQLite3**
* **Grafana** (for dashboarding & alerting)

```bash
sudo apt update && sudo apt install -y python3 openssl nmap sqlite3
```

---

## 🚀 Installation & Usage

1. **Clone the repository:**
   ```bash
   git clone [https://github.com/iTzAmsa/CertiWatch.git](https://github.com/iTzAmsa/CertiWatch.git)
   cd CertiWatch
   ```

2. **Configure your targets in `targets.txt`:**
   ```text
   badssl.com:443
   expired.badssl.com:443
   revoked.badssl.com:443
   self-signed.badssl.com:443
   wrong.host.badssl.com:443
   tls-v1-0.badssl.com:443
   rc4.badssl.com:443
   example.com:443
   ```

3. **Run an audit scan:**
   ```bash
   python3 main.py
   ```
   Results are printed in a formatted CLI table and saved automatically to `certiwatch.db`.

---

## ⏱️ Automation (Cron) & Grafana

### Schedule Automated Scans with Cron
Open your crontab (`crontab -e`) and add a recurring job (e.g., every hour):
```cron
0 * * * * cd /home/kali/CertiWatch && /usr/bin/python3 main.py >> /home/kali/CertiWatch/cron.log 2>&1
```

### Grafana Dashboard
1. Start the Grafana service:
   ```bash
   sudo systemctl start grafana-server
   ```
2. Open `http://localhost:3000`, add the **SQLite** data source pointing to `certiwatch.db`, and import the dashboard JSON from the `grafana/` directory.

---

## 🧪 Live Validation Results (BadSSL)

| Target Endpoint | OpenSSL / OCSP Result | Weak TLS / Cipher | Final Status |
| :--- | :--- | :--- | :--- |
| `expired.badssl.com:443` | Invalid (Expired) | TLSv1.1 | **CRITICAL** |
| `revoked.badssl.com:443` | Invalid (Revoked) | TLSv1.0 / Weak Cipher | **CRITICAL** |
| `self-signed.badssl.com:443` | Invalid (Self-Signed) | None | **CRITICAL** |
| `wrong.host.badssl.com:443` | Invalid (Hostname Mismatch) | None | **CRITICAL** |
| `tls-v1-0.badssl.com:443` | Valid | TLSv1.0, TLSv1.1 | **WARNING** |
| `rc4.badssl.com:443` | Checked | TLSv1.0/1.1, RC4 | **WARNING** |
| `example.com:443` | Valid | Baseline Checked | **HEALTHY / WARNING** |

---

## 👥 Team & Supervision

**Prepared by:**
* **Abdallah Abdullah** — `20220440`
* **Randa Reziq** — `20221087`
* **Sarah Hishmi** — `20230998`
* **Yousef Rabie** — `20231063`

**Supervised by:**
* **Dr. Ammar Odeh**
