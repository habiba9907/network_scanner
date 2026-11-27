import argparse
import concurrent.futures
import ipaddress
import platform
import re
import socket
import subprocess
import sys
import time

# The most common ports and the service that usually runs on each
COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 53: "DNS", 80: "HTTP",
    139: "NetBIOS", 443: "HTTPS", 445: "SMB (file sharing)", 554: "RTSP (cameras)",
    1900: "UPnP", 3389: "RDP (remote desktop)", 5900: "VNC", 8000: "HTTP-alt",
    8080: "HTTP-alt", 8443: "HTTPS-alt", 9100: "Printer",
}


# ---------------------------------------------------------------
# Finding your own network
# ---------------------------------------------------------------
def get_local_ip() -> str:
    """Open a UDP socket and "connect" it to 8.8.8.8 (nothing is actually
    sent). This makes the OS pick the local IP it would use to reach the
    internet, which we then read back. A well-known trick."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


# ---------------------------------------------------------------
# Host Discovery
# ---------------------------------------------------------------
def ping(ip: str) -> bool:
    """Ping once. The flags differ between Windows and Linux/Mac."""
    if platform.system().lower() == "windows":
        cmd = ["ping", "-n", "1", "-w", "700", ip]
    else:
        cmd = ["ping", "-c", "1", "-W", "1", ip]
    try:
        return subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              timeout=3).returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


def tcp_probe(ip: str, ports=(80, 443, 22, 445, 8080)) -> bool:
    """Try to connect. Success or refusal = the device exists.
    A timeout usually means nothing is there."""
    for port in ports:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.3)
        try:
            s.connect((ip, port))
            return True
        except ConnectionRefusedError:
            return True
        except OSError:
            pass
        finally:
            s.close()
    return False


def is_alive(ip: str) -> bool:
    return ping(ip) or tcp_probe(ip)


def read_arp_table() -> dict:
    """Return {ip: mac} read from this computer's ARP table."""
    table = {}
    try:
        if platform.system().lower() == "linux":
            with open("/proc/net/arp") as f:
                next(f)  # skip the header line
                for line in f:
                    parts = line.split()
                    ip, mac = parts[0], parts[3]
                    if mac != "00:00:00:00:00:00":
                        table[ip] = mac
        else:  # Windows / macOS
            out = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=5).stdout
            for m in re.finditer(r"(\d+\.\d+\.\d+\.\d+)\D+?([0-9a-fA-F]{1,2}(?:[:-][0-9a-fA-F]{1,2}){5})", out):
                table[m.group(1)] = m.group(2).replace("-", ":").lower()
    except (OSError, subprocess.SubprocessError):
        pass
    return table


def discover_hosts(network: ipaddress.IPv4Network, workers: int = 100) -> dict:
    """Return {ip: mac_or_None} for every device that is up."""
    hosts = [str(h) for h in network.hosts()] or [str(network.network_address)]
    alive = set()
    # ThreadPoolExecutor runs 100 checks at the same time instead of
    # waiting for them one by one
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        for ip, ok in zip(hosts, pool.map(is_alive, hosts)):
            if ok:
                alive.add(ip)
    arp = read_arp_table()
    # Any IP in the ARP table that belongs to our network counts as a device,
    # even if it blocked ping
    for ip in arp:
        if ip in hosts:
            alive.add(ip)
    return {ip: arp.get(ip) for ip in sorted(alive, key=ipaddress.IPv4Address)}


def hostname_of(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except OSError:
        return "-"


# ---------------------------------------------------------------
# Port Scan
# ---------------------------------------------------------------
def check_port(ip: str, port: int, timeout: float = 0.5) -> bool:
    """connect_ex returns 0 if the connection succeeded (port is open)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        return s.connect_ex((ip, port)) == 0


def scan_ports(ip: str, ports, workers: int = 50) -> list:
    ports = list(ports)
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        results = pool.map(lambda p: check_port(ip, p), ports)
    return [p for p, is_open in zip(ports, results) if is_open]


# ---------------------------------------------------------------
def parse_ports(text: str):
    try:
        return [int(p) for p in text.split(",") if p.strip()]
    except ValueError:
        sys.exit("--ports must be comma-separated numbers, e.g. 22,80,443")


def main():
    ap = argparse.ArgumentParser(description="Scan your own network for devices and open ports")
    ap.add_argument("--target", help="CIDR range, e.g. 192.168.1.0/24 (default: auto-detect)")
    ap.add_argument("--ports", help="comma-separated ports (default: common ports)")
    ap.add_argument("--no-ports", action="store_true", help="only list devices, skip port scan")
    args = ap.parse_args()

    local_ip = get_local_ip()
    if args.target:
        try:
            network = ipaddress.ip_network(args.target, strict=False)
        except ValueError as e:
            sys.exit(f"Invalid --target: {e}")
    else:
        network = ipaddress.ip_network(f"{local_ip}/24", strict=False)
    ports = parse_ports(args.ports) if args.ports else sorted(COMMON_PORTS)

    print(f"Your IP : {local_ip}")
    print(f"Scanning: {network}  ({network.num_addresses} addresses)\n")
    start = time.time()

    hosts = discover_hosts(network)
    if not hosts:
        print("No devices found.")
        return

    print(f"{'IP':<16} {'MAC':<18} {'Hostname':<28} Open ports")
    print("-" * 90)
    for ip, mac in hosts.items():
        open_ports = [] if args.no_ports else scan_ports(ip, ports)
        desc = ", ".join(f"{p} ({COMMON_PORTS.get(p, '?')})" for p in open_ports) or "-"
        tag = "  <- you" if ip == local_ip else ""
        print(f"{ip:<16} {mac or '?':<18} {hostname_of(ip)[:27]:<28} {desc}{tag}")

    print(f"\n{len(hosts)} device(s) found in {time.time() - start:.1f}s")


if __name__ == "__main__":
    main()
