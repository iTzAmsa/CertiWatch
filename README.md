# CertiWatch
Automated Secure Service Certificate Monitoring Framework using Python, Nmap, OpenSSL, SQLite, and Grafana.

## Project Structure
- `nmap_scanner.py` — TLS protocol & weak cipher enumeration (Abdallah)
- `openssl_auditor.py` — X.509 certificate verification & expiration check (Randa)
- `db_manager.py` & `main.py` — SQLite storage, risk classification & scheduling (Sarah)
- `targets.txt` — Authorized `badssl.com` test domains
- `grafana/` — Dashboard JSON & Alert Rules (Yousef)

## Quick Start

1. Clone the repository:
   ```bash
   git clone [https://github.com/iTzAmsa/CertiWatch.git](https://github.com/iTzAmsa/CertiWatch.git)
   cd CertiWatch
   ```
2. Add targets to `targets.txt` (`host:port` format, one per line).
3. Run a scan immediately:
   ```bash
   python3 main.py
   ```

## Automated Scanning with Cron (Every 6 Hours)

1. Open crontab:
   ```bash
   crontab -e
   ```
2. Add this line at the bottom (replace `/path/to/CertiWatch` with your actual folder path):
   ```cron
   0 */6 * * * cd /path/to/CertiWatch && /usr/bin/python3 /path/to/CertiWatch/main.py >> /path/to/CertiWatch/cron.log 2>&1
   ```
3. Verify the job is saved:
   ```bash
   crontab -l
   ```

## Grafana Setup

1. Install the SQLite plugin and restart Grafana:
   ```bash
   sudo grafana-cli plugins install frser-sqlite-datasource
   sudo systemctl restart grafana-server
   ```
2. In Grafana, add a new **SQLite** data source pointing to `/path/to/CertiWatch/certiwatch.db`.
