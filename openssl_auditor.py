import os
import re
import ssl
import subprocess
import tempfile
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


def check_ocsp_revocation(pem_cert: str, pem_issuer: str | None, s_client_output: str, timeout: int = 20) -> str:
    """
    Checks certificate revocation status via OCSP Stapling first,
    then falls back to a direct OCSP responder query if needed.
    Returns: "Revoked", "Good", or "Unknown"
    """
    # 1. Check OCSP Stapling from s_client output
    staple_match = re.search(r"Cert Status:\s*(\w+)", s_client_output, re.IGNORECASE)
    if staple_match:
        status = staple_match.group(1).lower()
        if status == "revoked":
            return "Revoked"
        if status == "good":
            return "Good"

    # 2. Fallback: Direct OCSP query (requires issuer certificate)
    if not pem_issuer:
        return "Unknown"

    try:
        uri_proc = subprocess.run(
            ["openssl", "x509", "-noout", "-ocsp_uri"],
            input=pem_cert,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        ocsp_url = uri_proc.stdout.strip().splitlines()[0] if uri_proc.stdout.strip() else ""
        if not ocsp_url:
            return "Unknown"

        with tempfile.TemporaryDirectory() as tmpdir:
            cert_path = os.path.join(tmpdir, "cert.pem")
            issuer_path = os.path.join(tmpdir, "issuer.pem")
            with open(cert_path, "w") as f:
                f.write(pem_cert)
            with open(issuer_path, "w") as f:
                f.write(pem_issuer)

            ocsp_proc = subprocess.run(
                [
                    "openssl", "ocsp",
                    "-issuer", issuer_path,
                    "-cert", cert_path,
                    "-url", ocsp_url,
                    "-no_nonce",
                ],
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            ocsp_out = (ocsp_proc.stdout + "\n" + ocsp_proc.stderr).lower()
            if ": revoked" in ocsp_out:
                return "Revoked"
            if ": good" in ocsp_out:
                return "Good"
    except Exception:
        pass

    return "Unknown"


def audit_remote_certificate(host: str, port: int = 443, timeout: int = 40) -> dict:
    """
    Connects to a remote host via OpenSSL s_client, retrieves its X.509 certificate,
    verifies the trust chain, hostname, and OCSP revocation status, and extracts
    issuer, expiry date, and days remaining.
    """
    cmd = [
        "openssl", "s_client",
        "-connect", f"{host}:{port}",
        "-servername", host,
        "-verify_hostname", host,
        "-showcerts",
        "-status"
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

        certs = re.findall(
            r"(-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----)",
            output,
            re.DOTALL
        )
        if not certs:
            result["status"] = "No Certificate Found"
            return result

        pem_cert = certs[0]
        pem_issuer = certs[1] if len(certs) > 1 else None

        verify_match = re.search(r"Verify return code:\s*(\d+)\s*\((.*?)\)", output)
        if verify_match and verify_match.group(1) == "0":
            ocsp_status = check_ocsp_revocation(pem_cert, pem_issuer, output, timeout=20)
            if ocsp_status == "Revoked":
                result["trust_status"] = "Invalid (Revoked)"
            else:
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
