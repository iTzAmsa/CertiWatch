import time
from datetime import datetime, timezone

from db_manager import init_db, insert_result
from nmap_scanner import discover_tls_ports, scan_tls_ciphers
from openssl_auditor import audit_with_openssl


TARGETS_FILE = "targets.txt"


def classify_status(days_remaining, is_valid, weak_protocols, weak_ciphers):
    """
    Classifies the certificate and TLS security status.
    This function is called only when the OpenSSL and Nmap scans succeed.
    """

    validity_text = str(is_valid)
    weak_protocols = str(weak_protocols or "None")
    weak_ciphers = str(weak_ciphers or "None")

    if "Invalid" in validity_text or days_remaining < 0:
        return "CRITICAL: Invalid/Expired"

    if weak_protocols != "None" or weak_ciphers != "None":
        return "WARNING: Weak TLS/Cipher"

    if days_remaining <= 30:
        return "WARNING: Expiring Soon"

    return "HEALTHY"


def run_certiwatch():
    # Initialize the database
    init_db()

    # Read targets from targets.txt
    try:
        with open(TARGETS_FILE, "r") as f:
            targets = [
                line.strip()
                for line in f
                if line.strip() and not line.strip().startswith("#")
            ]
    except FileNotFoundError:
        print(f"[!] Error: {TARGETS_FILE} was not found.")
        return

    print(f"[*] Starting CertiWatch Scan on {len(targets)} targets...\n")

    print(
        f"{'TARGET':<25} | {'DAYS':<6} | {'VALIDITY':<24} | "
        f"{'WEAK TLS':<16} | {'WEAK CIPHER':<20} | "
        f"{'TIME':<7} | {'NMAP':<16} | STATUS"
    )
    print("-" * 150)

    for item in targets:
        # Support both "host:port" and plain "host" (auto-discover ports)
        if ":" in item:
            try:
                host, port_text = item.rsplit(":", 1)
                port_num = int(port_text)
                if not host or not 1 <= port_num <= 65535:
                    raise ValueError
                ports_to_scan = [port_num]
            except ValueError:
                print(f"[!] Skipping invalid target entry: {item}")
                continue
        else:
            host = item.strip()
            ports_to_scan = discover_tls_ports(host)
            if not ports_to_scan:
                print(f"[!] No open TLS ports found for: {host}")
                continue

        for port in ports_to_scan:
            start_time = time.time()

            # OpenSSL certificate audit
            issuer, expiry_date, days_remaining, is_valid = (
                audit_with_openssl(host, port)
            )

            # Nmap TLS and cipher scan
            nmap_res = scan_tls_ciphers(host, port)

            weak_protocols = nmap_res.get("weak_protocols", "None")
            weak_ciphers = nmap_res.get("weak_ciphers", "None")
            nmap_status = nmap_res.get("status", "Unknown")

            validity_text = str(is_valid)

            # Detect OpenSSL failures
            openssl_failed = (
                days_remaining == -999
                or expiry_date in (None, "", "N/A")
                or validity_text.startswith(("Connection Failed", "Error:"))
            )

            # Determine the final security status
            if openssl_failed:
                if nmap_status != "OK":
                    status = (
                        f"SCAN ERROR: OpenSSL {validity_text}; "
                        f"Nmap {nmap_status}"
                    )
                else:
                    status = f"SCAN ERROR: OpenSSL {validity_text}"

            elif nmap_status != "OK":
                certificate_status = classify_status(
                    days_remaining,
                    is_valid,
                    "None",
                    "None"
                )
                status = (
                    f"SCAN INCOMPLETE: Nmap {nmap_status} | "
                    f"Certificate: {certificate_status}"
                )

            else:
                status = classify_status(
                    days_remaining,
                    is_valid,
                    weak_protocols,
                    weak_ciphers
                )

            # Calculate scan duration
            duration = round(time.time() - start_time, 2)

            # Record scan time in UTC
            scan_time = datetime.now(timezone.utc).strftime(
                "%Y-%m-%d %H:%M:%S"
            )

            # Save the result in SQLite
            insert_result((
                scan_time,
                host,
                port,
                issuer,
                expiry_date,
                days_remaining,
                is_valid,
                weak_protocols,
                weak_ciphers,
                status,
                duration
            ))

            # Display results
            days_display = (
                str(days_remaining)
                if days_remaining != -999
                else "N/A"
            )

            print(
                f"{host:<25} | "
                f"{days_display:<6} | "
                f"{validity_text[:24]:<24} | "
                f"{str(weak_protocols)[:16]:<16} | "
                f"{str(weak_ciphers)[:20]:<20} | "
                f"{duration:<7} | "
                f"{str(nmap_status)[:16]:<16} | "
                f"{status}"
            )

    print("\n[+] Scan complete! Results saved to certiwatch.db")


if __name__ == "__main__":
    run_certiwatch()
