import re
import subprocess
import tempfile
import urllib.request
from datetime import datetime, timezone


def _check_ocsp_stapling(s_client_output):
    """Tier 1: Check OCSP Stapling response from openssl s_client -status."""
    if re.search(r"Cert Status:\s*revoked", s_client_output, re.IGNORECASE):
        return "Revoked"
    if re.search(r"Cert Status:\s*good", s_client_output, re.IGNORECASE):
        return "Good"
    return None


def _check_direct_ocsp(leaf_pem, issuer_pem):
    """Tier 2: Query CA OCSP responder directly using leaf and issuer certs."""
    if not issuer_pem:
        return None
    try:
        uri_proc = subprocess.run(
            ["openssl", "x509", "-noout", "-ocsp_uri"],
            input=leaf_pem,
            text=True,
            capture_output=True,
            timeout=10,
        )
        ocsp_url = uri_proc.stdout.strip().splitlines()[0].strip() if uri_proc.stdout.strip() else ""
        if not ocsp_url:
            return None

        with tempfile.NamedTemporaryFile("w", suffix=".pem") as leaf_f, \
             tempfile.NamedTemporaryFile("w", suffix=".pem") as issuer_f:
            leaf_f.write(leaf_pem)
            leaf_f.flush()
            issuer_f.write(issuer_pem)
            issuer_f.flush()

            ocsp_proc = subprocess.run(
                [
                    "openssl", "ocsp",
                    "-issuer", issuer_f.name,
                    "-cert", leaf_f.name,
                    "-url", ocsp_url,
                    "-noverify",
                ],
                text=True,
                capture_output=True,
                timeout=10,
            )
            combined = ocsp_proc.stdout + "\n" + ocsp_proc.stderr
            if re.search(r":\s*revoked\b", combined, re.IGNORECASE):
                return "Revoked"
            if re.search(r":\s*good\b", combined, re.IGNORECASE):
                return "Good"
    except Exception:
        return None
    return None


def check_crl_revocation(cert_pem):
    """Tier 3: Fallback CRL check when OCSP is unavailable (e.g., Let's Encrypt)."""
    try:
        text_proc = subprocess.run(
            ["openssl", "x509", "-noout", "-text", "-serial"],
            input=cert_pem,
            text=True,
            capture_output=True,
            timeout=10,
        )
        output = text_proc.stdout

        crl_match = re.search(r"URI:(http[^\s]+\.crl)", output)
        serial_match = re.search(r"serial=([0-9A-Fa-f]+)", output)
        if not crl_match or not serial_match:
            return None

        crl_url = crl_match.group(1).strip()
        cert_serial = serial_match.group(1).strip().upper().lstrip("0")

        req = urllib.request.Request(crl_url, headers={"User-Agent": "CertiWatch/2.0"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            crl_data = resp.read()

        crl_proc = subprocess.run(
            ["openssl", "crl", "-inform", "DER", "-noout", "-text"],
            input=crl_data,
            capture_output=True,
            timeout=10,
        )
        if crl_proc.returncode != 0:
            crl_proc = subprocess.run(
                ["openssl", "crl", "-inform", "PEM", "-noout", "-text"],
                input=crl_data,
                capture_output=True,
                timeout=10,
            )

        crl_text = crl_proc.stdout.decode("utf-8", errors="ignore").upper()
        if re.search(rf"SERIAL NUMBER:\s*0*{re.escape(cert_serial)}\b", crl_text):
            return "Revoked"
        return "Good"
    except Exception:
        return None


def audit_with_openssl(host, port):
    """Audit X.509 certificate trust, expiry, and revocation (OCSP + CRL)."""
    default_error = ("Unknown", "N/A", -999, "Connection Failed")

    try:
        cmd = [
            "openssl", "s_client",
            "-connect", f"{host}:{port}",
            "-servername", host,
            "-verify_hostname", host,
            "-status",
            "-showcerts",
        ]
        proc = subprocess.run(
            cmd,
            input="",
            text=True,
            capture_output=True,
            timeout=15,
        )
        raw_output = proc.stdout + "\n" + proc.stderr

        # Extract PEM certificates (leaf + optional issuer)
        certs = re.findall(
            r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
            raw_output,
            re.DOTALL,
        )
        if not certs:
            return default_error

        leaf_pem = certs[0]
        issuer_pem = certs[1] if len(certs) > 1 else None

        # Parse trust verification result
        verify_match = re.search(r"Verify return code:\s*(\d+)\s*\((.*?)\)", raw_output)
        if verify_match:
            code = int(verify_match.group(1))
            reason = verify_match.group(2).strip()
            validity = "Valid" if code == 0 else f"Invalid ({reason})"
        else:
            validity = "Invalid (verification failed)"

        # Extract issuer and expiry date
        x509_proc = subprocess.run(
            ["openssl", "x509", "-noout", "-issuer", "-enddate"],
            input=leaf_pem,
            text=True,
            capture_output=True,
            timeout=10,
        )
        x509_out = x509_proc.stdout

        issuer_match = re.search(r"issuer=.*", x509_out)
        issuer = "Unknown"
        if issuer_match:
            org_match = re.search(r"O\s*=\s*([^,/\n]+)", issuer_match.group(0))
            cn_match = re.search(r"CN\s*=\s*([^,/\n]+)", issuer_match.group(0))
            issuer = (org_match.group(1) if org_match else (cn_match.group(1) if cn_match else issuer_match.group(0))).strip()

        enddate_match = re.search(r"notAfter=(.+)", x509_out)
        if not enddate_match:
            return default_error

        not_after_str = enddate_match.group(1).strip()
        expiry_dt = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        now_utc = datetime.now(timezone.utc)
        days_remaining = (expiry_dt - now_utc).days
        expiry_date = expiry_dt.strftime("%Y-%m-%d")

        # Revocation checks (only if certificate is otherwise Valid)
        if validity == "Valid":
            rev_status = _check_ocsp_stapling(raw_output)
            if rev_status == "Revoked":
                validity = "Invalid (certificate revoked - OCSP)"
            elif rev_status != "Good":
                direct_status = _check_direct_ocsp(leaf_pem, issuer_pem)
                if direct_status == "Revoked":
                    validity = "Invalid (certificate revoked - OCSP)"
                elif direct_status != "Good":
                    crl_status = check_crl_revocation(leaf_pem)
                    if crl_status == "Revoked":
                        validity = "Invalid (certificate revoked - CRL)"

        return (issuer, expiry_date, days_remaining, validity)

    except subprocess.TimeoutExpired:
        return ("Unknown", "N/A", -999, "Connection Failed (Timeout)")
    except Exception as e:
        return ("Unknown", "N/A", -999, f"Error: {str(e)}")
