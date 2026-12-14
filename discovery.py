# ============================================================
# NETMAP
# Version: 2.0 (Hacknet Edition)
# File: discovery.py
# ============================================================

from concurrent.futures import ThreadPoolExecutor
import ipaddress
import re
import shutil
import socket
import subprocess

from config import (
    DEFAULT_PROBE_PORTS,
    DIM,
    MAX_DISCOVERY_HOSTS,
    PING_TIMEOUT,
    PING_WORKERS,
    PROBE_TIMEOUT,
    PROBE_WORKERS,
    RESET,
)


def get_discovery_interfaces(interfaces, default_interface, include_upstream=False):
    """Select small IPv4 interfaces safe for active discovery."""
    discovery_interfaces = []

    for interface in interfaces:
        if not include_upstream and interface["name"] == default_interface:
            continue

        try:
            network = ipaddress.ip_network(interface["network"], strict=False)
        except ValueError:
            continue

        if network.num_addresses > MAX_DISCOVERY_HOSTS:
            continue

        discovery_interfaces.append(interface)

    return discovery_interfaces


def extract_latency(output):
    """Parse ping RTT latency in milliseconds."""
    match = re.search(r"time[=<]([\d.]+)\s*ms", output)
    if not match:
        return None
    try:
        return float(match.group(1))
    except ValueError:
        return None


def extract_ttl(output):
    """Parse IP TTL from ping output for OS fingerprinting hints."""
    match = re.search(r"ttl=(\d+)", output, re.IGNORECASE)
    if not match:
        return None
    try:
        return int(match.group(1))
    except ValueError:
        return None


def ping_host(ip):
    """Ping a single IPv4 host once and capture reachability, RTT, and TTL."""
    try:
        result = subprocess.run(
            ["ping", "-c", "1", "-W", str(PING_TIMEOUT), str(ip)],
            capture_output=True,
            text=True,
        )
    except FileNotFoundError:
        return {"ip": ip, "alive": False, "latency_ms": None, "ttl": None}

    alive = result.returncode == 0
    return {
        "ip": ip,
        "alive": alive,
        "latency_ms": extract_latency(result.stdout) if alive else None,
        "ttl": extract_ttl(result.stdout) if alive else None,
    }


def discover_interface(interface):
    """Sweep all host addresses on an interface subnet concurrently."""
    try:
        network = ipaddress.ip_network(interface["network"], strict=False)
    except ValueError:
        return []

    addresses = [
        str(addr)
        for addr in network.hosts()
        if str(addr) != interface["ip"]
    ]

    alive_hosts = []
    with ThreadPoolExecutor(max_workers=PING_WORKERS) as executor:
        for result in executor.map(ping_host, addresses):
            if result["alive"]:
                alive_hosts.append(result)

    return alive_hosts


def perform_discovery(interfaces, default_interface, quiet=False, include_upstream=False):
    """Run concurrent ICMP discovery across eligible interfaces."""
    discovery_interfaces = get_discovery_interfaces(
        interfaces, default_interface, include_upstream=include_upstream
    )
    discovered = {}

    for interface in discovery_interfaces:
        if not quiet:
            print(f"{DIM}[DISCOVERY]{RESET} {interface['name']} {interface['network']} ...")

        hosts = discover_interface(interface)
        discovered[interface["name"]] = hosts

        if not quiet:
            print(f"{DIM}[DISCOVERY]{RESET} {len(hosts)} host(s) responded")

    if discovery_interfaces and not quiet:
        print()

    return discovered


def _grab_banner(sock, port):
    """Attempt a short non-blocking banner read for common plaintext services."""
    try:
        sock.settimeout(0.25)
        if port in (80, 8080, 8180):
            sock.sendall(b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n")
        data = sock.recv(160)
        if not data:
            return ""
        text = data.decode("utf-8", errors="ignore")
        first_line = next((ln.strip() for ln in text.splitlines() if ln.strip()), "")
        return first_line[:60]
    except OSError:
        return ""


def _probe_single_port(args):
    """Check one TCP port on target IP and optionally capture banner."""
    ip, port, service, timeout = args
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            banner = _grab_banner(sock, port)
            return {"port": port, "service": service, "banner": banner}
    except OSError:
        return None


def probe_host(ip, ports=None, timeout=PROBE_TIMEOUT):
    """Fast Hacknet-style TCP port probe on common lab/service ports."""
    port_map = ports or DEFAULT_PROBE_PORTS
    tasks = [(ip, p, svc, timeout) for p, svc in sorted(port_map.items())]

    open_ports = []
    with ThreadPoolExecutor(max_workers=PROBE_WORKERS) as executor:
        for entry in executor.map(_probe_single_port, tasks):
            if entry is not None:
                open_ports.append(entry)

    open_ports.sort(key=lambda item: item["port"])
    return open_ports


def run_nmap_scan(ip):
    """Run a targeted nmap service probe on a host when nmap is installed."""
    if not shutil.which("nmap"):
        return None, "nmap not found in PATH"

    try:
        result = subprocess.run(
            ["nmap", "-sT", "-sV", "--top-ports", "100", "-T4", "--open", str(ip)],
            capture_output=True,
            text=True,
            timeout=45,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, f"nmap error: {exc}"

    ports = []
    for line in result.stdout.splitlines():
        match = re.match(r"^(\d+)/tcp\s+open\s+(\S+)\s*(.*)$", line.strip())
        if match:
            ports.append(
                {
                    "port": int(match.group(1)),
                    "service": match.group(2),
                    "banner": match.group(3).strip()[:60],
                }
            )
    return ports, None
