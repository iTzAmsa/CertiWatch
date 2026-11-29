import re
import ssl
import subprocess
import time
from datetime import datetime, timezone


def read_certificate_details(certificate_path):
    result = subprocess.run(
        ["openssl", "x509", "-in", certificate_path, "-noout", "-issuer", "-enddate"],
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout.strip()


def days_until_expiry(certificate_path):
    details = read_certificate_details(certificate_path)

    for line in details.splitlines():
        if line.startswith("notAfter="):
            expiry_text = line.split("=", 1)[1]
            expiry_seconds = ssl.cert_time_to_seconds(expiry_text)
            return int((expiry_seconds - time.time()) // 86400)

    raise ValueError("Missing certificate expiration date")


def verify_certificate(certificate_path):
    result = subprocess.run(
        ["openssl", "verify", certificate_path],
        capture_output=True,
        text=True
    )
    return "Valid" if result.returncode == 0 else "Invalid"


def audit_local_certificate(certificate_path):
    details = read_certificate_details(certificate_path)

    issuer = details.splitlines()[0].split("=", 1)[1].strip()
    expiry_date = details.splitlines()[1].split("=", 1)[1].strip()
    days_remaining = days_until_expiry(certificate_path)
    is_valid = verify_certificate(certificate_path)

    return issuer, expiry_date, days_remaining, is_valid


def audit_remote_certificate(host: str, port: int = 443, timeout: int = 15) -> dict:
    """
    Connects to a remote host via OpenSSL s_client, retrieves its X.509 certificate,
    verifies the trust chain and hostname, and extracts issuer, expiry date, and days remaining.
    """
    cmd = [
        "openssl", "s_client",
        "-connect", f"{host}:{port}",
        "-servername", host,
        "-verify_hostname", host
    ]
    result = {
        "host": host,
        "port": port,
        "issuer": "Unknown",
        "expiry_date": "N/A",
        "days_remaining": -999,
        "trust_status": "Connection Failed",
        "status": "OK"
    }

    try:
        proc = subprocess.run(
            cmd,
            input="",
            capture_output=True,
            text=True,
            timeout=timeout
        )
        output = proc.stdout + "\n" + proc.stderr

        cert_match = re.search(
            r"(-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----)",
            output,
            re.DOTALL
        )
        if not cert_match:
            result["status"] = "No Certificate Found"
            return result

        pem_cert = cert_match.group(1)

        verify_match = re.search(r"Verify return code:\s*(\d+)\s*\((.*?)\)", output)
        if verify_match and verify_match.group(1) == "0":
            result["trust_status"] = "Valid"
        elif verify_match:
            result["trust_status"] = f"Invalid ({verify_match.group(2)})"
        else:
            result["trust_status"] = "Invalid (Verification Failed)"

        x509_proc = subprocess.run(
            ["openssl", "x509", "-noout", "-issuer", "-enddate"],
            input=pem_cert,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=True
        )
        for line in x509_proc.stdout.splitlines():
            if line.startswith("issuer="):
                raw_issuer = line.split("=", 1)[1].strip()
                org_match = re.search(r"(?:^|,\s*)O\s*=\s*([^,]+)", raw_issuer)
                result["issuer"] = org_match.group(1).strip() if org_match else raw_issuer
            elif line.startswith("notAfter="):
                enddate_str = line.split("=", 1)[1].strip()
                exp_date = datetime.strptime(enddate_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                result["expiry_date"] = exp_date.strftime("%Y-%m-%d")
                result["days_remaining"] = (exp_date - datetime.now(timezone.utc)).days

    except subprocess.TimeoutExpired:
        result["status"] = "Timeout"
        result["trust_status"] = "Connection Failed (Timeout)"
    except Exception as e:
        result["status"] = f"Error: {str(e)}"
        result["trust_status"] = f"Error: {str(e)}"

    return result


def audit_with_openssl(host: str, port: int = 443):
    """
    Plan integration wrapper for main.py.
    Returns: (issuer, expiry_date, days_remaining, is_valid)
    """
    data = audit_remote_certificate(host, int(port))
    return (
        data["issuer"],
        data["expiry_date"],
        data["days_remaining"],
        data["trust_status"]
    )
