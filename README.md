A multithreaded Python network scanner that discovers devices on your local network and checks for open ports.

# Network Scanner

A simple Python tool that finds the devices connected to your local network
and shows which common ports are open on each one. Uses only the Python
standard library, so there is nothing to install.

## Features
- Detects the local network automatically (or takes a custom range)
- Fast multithreaded host discovery (ping + TCP probe + ARP table)
- Shows IP, MAC address, and hostname for each device
- Scans common TCP ports (SSH, HTTP, HTTPS, SMB, RDP, ...)
- Optional UDP probe for DNS (53) and UPnP (1900), which a TCP scan can never see
- Adjustable timeout and thread count for slow or firewalled networks

## Requirements
- Python 3.8 or newer
- No third-party packages, no admin/root rights
- Windows, macOS or Linux

The tool only opens normal TCP connections and calls the system `ping`
command, so it does not need raw sockets.

## Usage
    python network_scanner.py
    python network_scanner.py --target 192.168.1.0/24
    python network_scanner.py --ports 22,80,443
    python network_scanner.py --no-ports
    python network_scanner.py --udp --timeout 1 --workers 100

| Option | What it does |
| --- | --- |
| `--target` | CIDR range to scan. Default: detect your own network and scan its /24 |
| `--ports` | Comma-separated TCP ports. Default: the common ports in the code |
| `--udp` | Also probe UDP 53 (DNS) and 1900 (UPnP) |
| `--no-ports` | Only list devices, skip the port scan |
| `--timeout` | Seconds to wait for each port. Default: 0.5 |
| `--workers` | How many checks run at the same time. Default: 50 |

## Example output

    $ python network_scanner.py
    Your IP : 192.168.1.7
    Scanning: 192.168.1.0/24  (256 addresses)

    Found 4 device(s), checking ports...
    IP               MAC                Hostname                     Open ports
    ------------------------------------------------------------------------------------------
    192.168.1.1      a4:2b:8c:11:3f:02  router.lan                   80 (HTTP), 443 (HTTPS)
    192.168.1.7      3c:22:fb:9a:10:5d  habiba-laptop                22 (SSH), 8000 (HTTP-alt)  <- you
    192.168.1.12     00:1a:79:2e:44:1b  -                            9100 (Printer), 1900 (UPnP)
    192.168.1.20     b8:27:eb:4c:7a:11  raspberrypi                  22 (SSH), 8080 (HTTP-alt)

    4 device(s) found in 6.4s

A MAC of `?` and a hostname of `-` mean the device did not answer the ARP
table or reverse DNS. That is normal for phones and for devices that block it.

## How it works

1. **Host discovery.** Every address in the range is pinged, then probed on a
   few common TCP ports, and the ARP table is read. A device that blocks ping
   still shows up if it refuses a TCP connection or has an ARP entry, and all
   of this runs in a thread pool.
2. **Port scan.** Every (device, port) pair goes into one thread pool and is
   checked with `connect_ex`. A TCP port is open when the connection succeeds,
   closed when it is refused, and filtered when nothing answers before the
   timeout.
3. **UDP.** DNS and UPnP only answer over UDP, so `--udp` sends one real query
   to each. A port counts as open when something answers. UDP has no
   handshake, so silence means "open or filtered" and the two cannot be told
   apart.

## Limitations
- TCP only by default. UDP probing is best-effort and covers 53 and 1900.
- Auto-detection assumes a /24 network. Pass `--target` for anything else.
- No OS detection and no service version detection.
- A device behind a firewall can show no open ports even while it runs services.
- On Windows, ping is a system command; if it is blocked by policy, discovery
  falls back to the TCP probe and the ARP table.

## Legal notice
Only scan networks you own or have permission to test.

## License
MIT. See [LICENSE](LICENSE).

## About
Learning project, built with help from Claude (AI). I wrote the
host-discovery and threading part myself and am working through the rest.
