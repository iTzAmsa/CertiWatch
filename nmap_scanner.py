import subprocess
import re


def discover_tls_ports(host: str, timeout: int = 180) -> list:
    """
    Dynamically discovers open SSL/TLS/HTTPS ports on a target host
    using Nmap service detection without hardcoded port lists.
    """
    cmd = ["nmap", "-Pn", "-n", "--top-ports", "100", "-sV", "--open", host]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return [
            int(m)
            for m in re.findall(
                r"(\d+)/tcp\s+open\s+\S*(?:ssl|https|tls)\S*",
                proc.stdout,
                re.IGNORECASE
            )
        ]
    except Exception:
        return []


def scan_tls_ciphers(host: str, port: int = 443, timeout: int = 180) -> dict:
    """
    Runs Nmap's ssl-enum-ciphers NSE script against a target host and port.
    Dynamically detects weak protocols and ciphers based on Nmap's own grading
    and warnings without hardcoded lists.
    """
    cmd = ["nmap", "-Pn", "-n", "-p", str(port), "--script", "ssl-enum-ciphers", host]
    result = {
        "host": host,
        "port": port,
        "weak_protocols": "None",
        "weak_ciphers": "None",
        "status": "OK"
    }

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        output = proc.stdout

        if proc.returncode != 0 or not output:
            result["status"] = "Nmap Error"
            return result

        found_protocols = []
        found_ciphers = []
        current_protocol = None

        for line in output.splitlines():
            clean_line = line.strip()

            # 1. Detect protocol header dynamically (e.g., "|   TLSv1.0:" or "|   SSLv3:")
            proto_match = re.match(r"^[\|_]\s+((?:SSL|TLS)v[\d\.]+)\s*:", clean_line)
            if proto_match:
                current_protocol = proto_match.group(1)
                continue

            # 2. If Nmap reports warnings under this protocol, flag the protocol
            if clean_line.startswith("|") and "warnings:" in clean_line:
                if current_protocol and current_protocol not in found_protocols:
                    found_protocols.append(current_protocol)
                continue

            # 3. Dynamically capture any cipher graded C, D, E, or F by Nmap
            cipher_match = re.match(
                r"^[\|_]\s+((?:TLS|SSL)_[A-Z0-9_]+)\s+.*-\s+([C-F])\s*$",
                clean_line
            )
            if cipher_match:
                cipher_name = cipher_match.group(1)
                if cipher_name not in found_ciphers:
                    found_ciphers.append(cipher_name)
                if current_protocol and current_protocol not in found_protocols:
                    found_protocols.append(current_protocol)

        if found_protocols:
            result["weak_protocols"] = ", ".join(found_protocols)
        if found_ciphers:
            unique_ciphers = sorted(list(set(found_ciphers)))
            result["weak_ciphers"] = ", ".join(unique_ciphers[:3])

    except subprocess.TimeoutExpired:
        result["status"] = "Timeout"
    except FileNotFoundError:
        result["status"] = "Nmap Not Installed"
    except Exception as e:
        result["status"] = f"Error: {str(e)}"

    return result


if __name__ == "__main__":
    test_host = input("Enter domain to scan: ").strip()
    if test_host:
        open_ports = discover_tls_ports(test_host)
        print(f"Host: {test_host} | Open TLS Ports: {open_ports}")
        for port in open_ports:
            res = scan_tls_ciphers(test_host, port)
            print(f"  [{res['host']}:{res['port']}]")
            print(f"    -> Weak Protocols : {res['weak_protocols']}")
            print(f"    -> Weak Ciphers   : {res['weak_ciphers']}")
            print(f"    -> Status         : {res['status']}\n")
