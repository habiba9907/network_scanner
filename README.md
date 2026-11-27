# Network Scanner

A simple Python tool that finds the devices connected to your local network
and shows which common ports are open on each one. Uses only the Python
standard library, so there is nothing to install.

## Features
- Detects the local network automatically (or takes a custom range)
- Fast multithreaded host discovery (ping + TCP probe + ARP table)
- Shows IP, MAC address, and hostname for each device
- Scans common ports (SSH, HTTP, HTTPS, SMB, RDP, ...)

## Usage
    python network_scanner.py
    python network_scanner.py --target 192.168.1.0/24
    python network_scanner.py --ports 22,80,443
    python network_scanner.py --no-ports

## Legal notice
Only scan networks you own or have permission to test.

## About
Learning project, built with help from Claude (AI). I wrote the
host-discovery and threading part myself and am working through the rest.
