import socket
import ssl
import requests
from urllib.parse import urlparse

# -------------------------------
# Basic Port Scanner + Banner Grab
# -------------------------------
def scan_ports(target, ports=[21, 22, 23, 80, 443, 445, 3306]):
    results = []
    print(f"\n[+] Starting port scan for {target}\n")

    for port in ports:
        try:
            sock = socket.socket()
            sock.settimeout(1)
            sock.connect((target, port))

            # Get banner if available
            try:
                banner = sock.recv(1024).decode().strip()
            except:
                banner = "No banner"

            results.append((port, "OPEN", banner))
            print(f"[OPEN] Port {port}: {banner}")

            sock.close()
        except:
            print(f"[CLOSED] Port {port}")
            results.append((port, "CLOSED", None))

    return results

# ---------------------------------
# HTTP Security Header Check
# ---------------------------------
def check_http_security(url):
    print("\n[+] Checking HTTP Security Headers\n")
    resp = requests.get(url, timeout=5)
    
    headers = resp.headers
    issues = []

    required_headers = [
        "Strict-Transport-Security",
        "X-Frame-Options",
        "X-XSS-Protection",
        "Content-Security-Policy",
        "X-Content-Type-Options"
    ]

    for h in required_headers:
        if h not in headers:
            issues.append(f"[MISSING] {h}")
            print(f"[!] Missing header: {h}")
        else:
            print(f"[OK] {h}: {headers[h]}")

    return issues

# ---------------------------------
# Basic TLS/SSL Security Check
# ---------------------------------
def check_ssl(target):
    try:
        print("\n[+] Checking SSL/TLS Version\n")
        context = ssl.create_default_context()
        conn = context.wrap_socket(
            socket.socket(socket.AF_INET),
            server_hostname=target
        )
        conn.settimeout(3)
        conn.connect((target, 443))
        cipher = conn.cipher()
        print(f"[+] SSL Cipher: {cipher}")
        return cipher
    except Exception as e:
        print("[!] SSL/TLS Test Failed:", e)
        return None

# ---------------------------------
# Outdated Server Version Detector
# ---------------------------------
def detect_outdated_server(banner):
    outdated = ["Apache/2.2", "nginx/1.1", "OpenSSH_5", "PHP/5."]
    for pattern in outdated:
        if pattern.lower() in banner.lower():
            print(f"[!] Outdated Service Detected: {pattern}")
            return True
    return False

# ---------------------------------
# Main Scanner Runner
# ---------------------------------
def run_scanner(target_url):
    parsed = urlparse(target_url)
    host = parsed.hostname

    print("\n======================")
    print(" VULNERABILITY SCANNER")
    print("======================\n")

    # 1. Port Scanning + Banner Grab
    ports = scan_ports(host)

    # Check each banner for outdated versions
    print("\n[+] Checking for outdated services\n")
    for port, status, banner in ports:
        if banner:
            detect_outdated_server(banner)

    # 2. HTTP Header Security Test
    if parsed.scheme in ["http", "https"]:
        check_http_security(target_url)

    # 3. SSL Check (HTTPS only)
    if parsed.scheme == "https":
        check_ssl(host)

    print("\n[+] Scan Completed")

# -------------------------------
# Run Example
# -------------------------------
if __name__ == "__main__":
    target = "https://example.com"
    run_scanner(target)
