import argparse
import concurrent.futures
import ipaddress
import platform
import re
import socket
import subprocess
import sys
import threading
import time

# The most common ports and the service that usually runs on each.
# These are all TCP ports: a TCP connection either succeeds or is refused,
# so a port can be called open or closed for certain.
COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 53: "DNS", 80: "HTTP",
    139: "NetBIOS", 443: "HTTPS", 445: "SMB (file sharing)", 554: "RTSP (cameras)",
    3389: "RDP (remote desktop)", 5900: "VNC", 8000: "HTTP-alt",
    8080: "HTTP-alt", 8443: "HTTPS-alt", 9100: "Printer",
}

# Services that only answer over UDP. A TCP scan can never see these, so
# they are checked separately with --udp.
UDP_PORTS = {
    53: "DNS",      # a DNS server answers a real lookup
    1900: "UPnP",   # a device answers an SSDP search
}

# One real request per UDP port. A port counts as open when something
# answers it. UDP has no handshake, so silence means "open or filtered"
# and we cannot tell which.
UDP_PAYLOADS = {
    53: (b"\xaa\xbb\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
         b"\x07example\x03com\x00\x00\x01\x00\x01"),
    1900: (b"M-SEARCH * HTTP/1.1\r\n"
           b"HOST: 239.255.255.250:1900\r\n"
           b'MAN: "ssdp:discover"\r\n'
           b"MX: 1\r\n"
           b"ST: ssdp:all\r\n\r\n"),
}


# ---------------------------------------------------------------
# Finding your own network
# ---------------------------------------------------------------
def get_local_ip():
    """Open a UDP socket and "connect" it to a public address (nothing is
    actually sent). This makes the OS pick the local IP it would use to
    reach the internet, which we then read back. A well-known trick.

    If there is no route at all we try the address the machine calls
    itself, and if that is loopback too we return None so main() can ask
    for --target instead of silently scanning 127.0.0.1."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
    except OSError:
        ip = None
    finally:
        s.close()
    if ip and not ip.startswith("127."):
        return ip

    try:
        ip = socket.gethostbyname(socket.gethostname())
        if not ip.startswith("127."):
            return ip
    except OSError:
        pass
    return None


# ---------------------------------------------------------------
# Host Discovery
# ---------------------------------------------------------------
def ping(ip: str) -> bool:
    """Ping once. The flags differ between Windows, macOS and Linux.
    Note that -W is a number of seconds on Linux but milliseconds on
    macOS, so the value has to change with the system."""
    system = platform.system().lower()
    if system == "windows":
        cmd = ["ping", "-n", "1", "-w", "700", ip]
    elif system == "darwin":
        cmd = ["ping", "-c", "1", "-W", "1000", ip]   # milliseconds on macOS
    else:
        cmd = ["ping", "-c", "1", "-W", "1", ip]      # seconds on Linux
    try:
        return subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              timeout=3).returncode == 0
    except (FileNotFoundError, subprocess.SubprocessError):
        return False


def tcp_probe(ip: str, ports=(80, 443, 22, 445, 8080), timeout: float = 0.3) -> bool:
    """Try to connect. Success or refusal = the device exists.
    A timeout usually means nothing is there."""
    for port in ports:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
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
    except (OSError, subprocess.SubprocessError, StopIteration):
        pass
    return table


def discover_hosts(network: ipaddress.IPv4Network, workers: int = 50) -> dict:
    """Return {ip: mac_or_None} for every device that is up."""
    hosts = [str(h) for h in network.hosts()] or [str(network.network_address)]
    alive = set()
    # ThreadPoolExecutor runs many checks at the same time instead of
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


def hostname_of(ip: str, timeout: float = 2.0) -> str:
    """Reverse DNS in a background thread. socket.gethostbyaddr has no
    timeout of its own and a broken DNS server can block it for a long
    time, so we stop waiting after `timeout` seconds and move on."""
    result = {}

    def work():
        try:
            result["name"] = socket.gethostbyaddr(ip)[0]
        except OSError:
            pass

    worker = threading.Thread(target=work, daemon=True)
    worker.start()
    worker.join(timeout)
    return result.get("name", "-")


def resolve_names(hosts, workers: int = 20) -> dict:
    """Reverse DNS for every device in parallel, so one slow lookup does
    not hold up the whole table."""
    names = {}
    if not hosts:
        return names
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(workers, len(hosts))) as pool:
        futures = {pool.submit(hostname_of, ip): ip for ip in hosts}
        for future in concurrent.futures.as_completed(futures):
            names[futures[future]] = future.result()
    return names


# ---------------------------------------------------------------
# Port Scan
# ---------------------------------------------------------------
def check_port(ip: str, port: int, timeout: float = 0.5) -> bool:
    """connect_ex returns 0 if the connection succeeded (port is open)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        try:
            return s.connect_ex((ip, port)) == 0
        except OSError:
            return False


def udp_probe(ip: str, port: int, timeout: float = 1.0) -> bool:
    """Send one datagram and wait for any answer."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        try:
            s.sendto(UDP_PAYLOADS.get(port, b"\x00"), (ip, port))
            s.recvfrom(2048)
            return True
        except OSError:
            return False


def run_checks(jobs, check, workers: int, label: str) -> dict:
    """Run check(ip, port) for every (ip, port) pair at the same time and
    return {ip: [ports that answered]}.

    All devices share one pool: scanning host by host meant one slow or
    firewalled device held up every device after it."""
    found = {}
    if not jobs:
        return found
    done = 0
    # Progress is only drawn in a real terminal: when the output is piped
    # or redirected, carriage returns would end up as garbage in the file.
    show_progress = sys.stdout.isatty()
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(check, ip, port): (ip, port) for ip, port in jobs}
        for future in concurrent.futures.as_completed(futures):
            ip, port = futures[future]
            if future.result():
                found.setdefault(ip, []).append(port)
            done += 1
            if show_progress:
                print(f"  {label}: {done}/{len(jobs)}", end="\r", flush=True)
    if show_progress:
        print(" " * 40, end="\r", flush=True)
    return {ip: sorted(ports) for ip, ports in found.items()}


def parse_ports(text: str) -> list:
    """Turn "22,80,443" into [22, 80, 443] and reject anything that is not
    a real TCP/UDP port number."""
    ports = []
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            port = int(part)
        except ValueError:
            sys.exit(f"--ports must be comma-separated numbers, got '{part}' (e.g. 22,80,443)")
        if not 1 <= port <= 65535:
            sys.exit(f"Port {port} is out of range: ports must be between 1 and 65535")
        ports.append(port)
    if not ports:
        sys.exit("--ports needs at least one port, e.g. 22,80,443")
    return ports


# ---------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description="Scan your own network for devices and open ports")
    ap.add_argument("--target", help="CIDR range, e.g. 192.168.1.0/24 (default: auto-detect)")
    ap.add_argument("--ports", help="comma-separated TCP ports (default: common ports)")
    ap.add_argument("--udp", action="store_true", help="also probe UDP ports 53 (DNS) and 1900 (UPnP)")
    ap.add_argument("--no-ports", action="store_true", help="only list devices, skip port scan")
    ap.add_argument("--timeout", type=float, default=0.5,
                    help="seconds to wait for each port (default: 0.5)")
    ap.add_argument("--workers", type=int, default=50,
                    help="how many checks run at the same time (default: 50)")
    args = ap.parse_args()

    if args.timeout <= 0:
        sys.exit("--timeout must be greater than 0")
    if args.workers < 1:
        sys.exit("--workers must be at least 1")

    local_ip = get_local_ip()
    if args.target:
        try:
            network = ipaddress.ip_network(args.target, strict=False)
        except ValueError as e:
            sys.exit(f"Invalid --target: {e}")
    elif local_ip is None:
        sys.exit("Couldn't detect your network. Pass the range yourself, "
                 "e.g. --target 192.168.1.0/24")
    else:
        network = ipaddress.ip_network(f"{local_ip}/24", strict=False)
    ports = parse_ports(args.ports) if args.ports else sorted(COMMON_PORTS)

    print(f"Your IP : {local_ip or 'unknown'}")
    count = network.num_addresses
    print(f"Scanning: {network}  ({count} address{'es' if count != 1 else ''})")
    if network.num_addresses > 1024:
        print(f"Note: {network.num_addresses} addresses is a lot, this can take a while.")
    print()
    start = time.time()

    hosts = discover_hosts(network, workers=args.workers)
    if not hosts:
        print("No devices found.")
        return

    if not args.no_ports:
        print(f"Found {len(hosts)} device(s), checking ports...")
    open_ports = {}
    if not args.no_ports:
        tcp_jobs = [(ip, port) for ip in hosts for port in ports]
        open_ports = run_checks(tcp_jobs, lambda ip, p: check_port(ip, p, args.timeout),
                                args.workers, "TCP")
        if args.udp:
            udp_jobs = [(ip, port) for ip in hosts for port in sorted(UDP_PORTS)]
            udp_found = run_checks(udp_jobs, lambda ip, p: udp_probe(ip, p, max(args.timeout, 1.0)),
                                   args.workers, "UDP")
            for ip, found in udp_found.items():
                open_ports.setdefault(ip, [])
                open_ports[ip] = sorted(set(open_ports[ip]) | set(found))

    names = resolve_names(list(hosts), workers=args.workers)

    print(f"{'IP':<16} {'MAC':<18} {'Hostname':<28} Open ports")
    print("-" * 90)
    for ip, mac in hosts.items():
        found = open_ports.get(ip, [])
        desc = ", ".join(f"{p} ({COMMON_PORTS.get(p) or UDP_PORTS.get(p) or '?'})" for p in found) or "-"
        tag = "  <- you" if ip == local_ip else ""
        print(f"{ip:<16} {mac or '?':<18} {names.get(ip, '-')[:27]:<28} {desc}{tag}")

    print(f"\n{len(hosts)} device(s) found in {time.time() - start:.1f}s")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nStopped.")
        sys.exit(130)
